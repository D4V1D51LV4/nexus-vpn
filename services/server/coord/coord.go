// Package coord monta o netmap de cada dispositivo e implementa a sinalização por long-poll.
package coord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"nexusvpn/services/server/store"
	"nexusvpn/shared/protocol"
)

// Hub acorda os long-polls quando algo relevante muda.
type Hub struct {
	mu      sync.Mutex
	version int64
	ch      chan struct{}

	seenMu   sync.Mutex
	lastSeen map[string]time.Time // presença em memória (evita escrita a cada poll)
	online   map[string]bool
	dbWrite  map[string]time.Time
}

func NewHub() *Hub {
	return &Hub{ch: make(chan struct{}), lastSeen: map[string]time.Time{}, online: map[string]bool{}, dbWrite: map[string]time.Time{}}
}

func (h *Hub) Version() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.version
}

// Bump sinaliza mudança para todos os long-polls.
func (h *Hub) Bump() {
	h.mu.Lock()
	h.version++
	close(h.ch)
	h.ch = make(chan struct{})
	h.mu.Unlock()
}

func (h *Hub) changed() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ch
}

// Seen registra presença; devolve true se o dispositivo acabou de ficar online.
// persist indica se é hora de gravar last_seen no banco.
func (h *Hub) Seen(deviceID string, at time.Time) (cameOnline, persist bool) {
	h.seenMu.Lock()
	defer h.seenMu.Unlock()
	h.lastSeen[deviceID] = at
	if !h.online[deviceID] {
		h.online[deviceID] = true
		cameOnline = true
	}
	if at.Sub(h.dbWrite[deviceID]) > 30*time.Second {
		h.dbWrite[deviceID] = at
		persist = true
	}
	return
}

func (h *Hub) IsOnline(deviceID string, dbLastSeen time.Time) bool {
	h.seenMu.Lock()
	defer h.seenMu.Unlock()
	if on, ok := h.online[deviceID]; ok {
		return on
	}
	return time.Since(dbLastSeen) < store.OnlineWindowSec*time.Second
}

// Sweep marca como offline quem sumiu; devolve true se algo mudou.
func (h *Hub) Sweep(now time.Time) bool {
	h.seenMu.Lock()
	defer h.seenMu.Unlock()
	changed := false
	for id, t := range h.lastSeen {
		if h.online[id] && now.Sub(t) > store.OnlineWindowSec*time.Second {
			h.online[id] = false
			changed = true
		}
	}
	return changed
}

// ForgetDevice remove presença (revogação).
func (h *Hub) ForgetDevice(id string) {
	h.seenMu.Lock()
	delete(h.lastSeen, id)
	delete(h.online, id)
	h.seenMu.Unlock()
}

// Config do coordenador.
type Config struct {
	RelaySecret []byte
	Relays      []protocol.RelayInfo
	DNSSuffix   string
	MTU         int
	CacheTTL    time.Duration
}

type Coordinator struct {
	Store *store.Store
	Hub   *Hub
	Cfg   Config
}

// ErrRevoked: o dispositivo foi revogado/bloqueado durante o long-poll.
var ErrRevoked = errors.New("dispositivo revogado")

// Build gera o netmap do dispositivo e o hash do conteúdo estável (sem tokens).
func (c *Coordinator) Build(ctx context.Context, dev *store.DeviceRow) (*protocol.Netmap, string, error) {
	cur, err := c.Store.DeviceByID(ctx, dev.ID)
	if err != nil || cur.Revoked || cur.Blocked {
		return nil, "", ErrRevoked
	}
	dev = cur
	nets, rows, err := c.Store.NetmapData(ctx, dev.ID)
	if err != nil {
		return nil, "", err
	}
	if nets == nil {
		nets = []protocol.SelfNetwork{}
	}
	byDev := map[string]*protocol.Peer{}
	var order []string
	for _, r := range rows {
		p, ok := byDev[r.ID]
		if !ok {
			p = &protocol.Peer{DeviceID: r.ID, Name: r.Name, OS: r.OS, WGPublicKey: r.WGPublicKey, DiscoPublicKey: r.DiscoPublicKey,
				Endpoints: r.Endpoints, LastSeen: r.LastSeen, HomeRelay: r.HomeRelay, Online: c.Hub.IsOnline(r.ID, r.LastSeen)}
			if p.Endpoints == nil {
				p.Endpoints = []string{}
			}
			byDev[r.ID] = p
			order = append(order, r.ID)
		}
		p.IPs = append(p.IPs, protocol.PeerIP{NetworkID: r.NetworkID, IP: r.IP})
	}
	sort.Strings(order)
	nm := &protocol.Netmap{
		Version:     c.Hub.Version(),
		Self:        protocol.SelfInfo{DeviceID: dev.ID, Name: dev.Name, Networks: nets},
		Peers:       []protocol.Peer{},
		Relays:      c.Cfg.Relays,
		DNSSuffix:   c.Cfg.DNSSuffix,
		MTU:         c.Cfg.MTU,
		CacheTTLSec: int(c.Cfg.CacheTTL.Seconds()),
	}
	if nm.Relays == nil {
		nm.Relays = []protocol.RelayInfo{}
	}
	for _, id := range order {
		nm.Peers = append(nm.Peers, *byDev[id])
	}
	// hash sobre o conteúdo antes de tokens e carimbo de tempo
	b, _ := json.Marshal(nm.Self)
	b2, _ := json.Marshal(nm.Peers)
	b3, _ := json.Marshal(nm.Relays)
	sum := sha256.New()
	sum.Write(b)
	sum.Write(b2)
	sum.Write(b3)
	hash := hex.EncodeToString(sum.Sum(nil))[:32]
	nm.Hash = hash

	now := time.Now()
	exp := now.Add(protocol.RelayTokenTTL)
	if len(c.Cfg.RelaySecret) > 0 {
		nm.RelayToken = protocol.EncodeToken(protocol.SignDeviceToken(c.Cfg.RelaySecret, dev.WGPublicKey, exp))
		for i := range nm.Peers {
			nm.Peers[i].PairToken = protocol.EncodeToken(protocol.SignPairToken(c.Cfg.RelaySecret, dev.WGPublicKey, nm.Peers[i].WGPublicKey, exp))
		}
	}
	nm.GeneratedAt = now.UTC()
	return nm, hash, nil
}

// Poll espera até o netmap mudar em relação a lastHash ou até o timeout.
func (c *Coordinator) Poll(ctx context.Context, dev *store.DeviceRow, lastHash string, timeout time.Duration) (*protocol.Netmap, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		ch := c.Hub.changed() // obter antes de montar evita perder um Bump
		nm, h, err := c.Build(ctx, dev)
		if err != nil {
			return nil, err
		}
		if lastHash == "" || h != lastHash {
			return nm, nil
		}
		select {
		case <-ch:
		case <-deadline.C:
			return nm, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
