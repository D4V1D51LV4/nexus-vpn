// Package relay implementa o Relay UDP (pacotes WireGuard cifrados) e o servidor STUN.
// O relay nunca decifra o conteúdo: apenas encaminha entre chaves autorizadas pelo servidor.
package relay

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"nexusvpn/shared/protocol"
)

type Config struct {
	Secret       []byte        // compartilhado com o nexus-server
	MaxClients   int           // padrão 10000
	MaxPairs     int           // por cliente, padrão 1024
	RateBytes    float64       // bytes/s por cliente (padrão 2,5 MB/s ≈ 20 Mbit/s)
	BurstBytes   float64       // padrão 4× RateBytes
	IdleTimeout  time.Duration // padrão 90 s
	CookieWindow time.Duration // padrão 2 min
}

type client struct {
	key      protocol.Key
	addr     netip.AddrPort
	lastSeen time.Time
	pairs    map[protocol.Key]time.Time
	tokens   float64
	tokAt    time.Time
	rx, tx   uint64
}

type Server struct {
	cfg       Config
	log       *slog.Logger
	cookieKey []byte
	mu        sync.Mutex
	byKey     map[protocol.Key]*client
	byAddr    map[netip.AddrPort]*client
	conn      net.PacketConn
	now       func() time.Time

	mPktIn, mPktOut, mBytesRelayed, mDropAuth, mDropPair, mDropRate, mDropOffline, mDropMalformed, mSTUN atomic.Uint64
}

func New(cfg Config, log *slog.Logger) *Server {
	if cfg.MaxClients == 0 {
		cfg.MaxClients = 10000
	}
	if cfg.MaxPairs == 0 {
		cfg.MaxPairs = 1024
	}
	if cfg.RateBytes == 0 {
		cfg.RateBytes = 2.5e6
	}
	if cfg.BurstBytes == 0 {
		cfg.BurstBytes = 4 * cfg.RateBytes
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 90 * time.Second
	}
	if cfg.CookieWindow == 0 {
		cfg.CookieWindow = 2 * time.Minute
	}
	ck := make([]byte, 32)
	_, _ = rand.Read(ck)
	return &Server{cfg: cfg, log: log, cookieKey: ck, byKey: map[protocol.Key]*client{}, byAddr: map[netip.AddrPort]*client{}, now: time.Now}
}

// Serve processa pacotes do socket do relay até ctx terminar.
func (s *Server) Serve(ctx context.Context, conn net.PacketConn) error {
	s.conn = conn
	go func() { <-ctx.Done(); conn.Close() }()
	go s.janitor(ctx)
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		s.mPktIn.Add(1)
		s.handle(buf[:n], ua.AddrPort())
	}
}

// ServeSTUN responde Binding Requests em um socket dedicado.
func (s *Server) ServeSTUN(ctx context.Context, conn net.PacketConn) error {
	go func() { <-ctx.Done(); conn.Close() }()
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if ua, ok := from.(*net.UDPAddr); ok {
			if tx, err := protocol.ParseSTUNRequest(buf[:n]); err == nil {
				s.mSTUN.Add(1)
				conn.WriteTo(protocol.STUNBindingResponse(tx, ua.AddrPort()), from)
			}
		}
	}
}

func (s *Server) send(b []byte, to netip.AddrPort) {
	s.mPktOut.Add(1)
	_, _ = s.conn.WriteTo(b, net.UDPAddrFromAddrPort(to))
}

func (s *Server) sendErr(code byte, to netip.AddrPort) {
	s.send(append(protocol.RelayHeader(nil, protocol.RelayError), code), to)
}

func (s *Server) cookie(addr netip.AddrPort, w int64) []byte {
	return protocol.RelayCookie(s.cookieKey, addr.String(), w)
}

func (s *Server) handle(b []byte, from netip.AddrPort) {
	if protocol.IsSTUNPacket(b) {
		if tx, err := protocol.ParseSTUNRequest(b); err == nil {
			s.mSTUN.Add(1)
			s.send(protocol.STUNBindingResponse(tx, from), from)
		}
		return
	}
	if !protocol.IsRelayPacket(b) {
		s.mDropMalformed.Add(1)
		return
	}
	typ, body := b[4], b[protocol.RelayHeaderLen:]
	switch typ {
	case protocol.RelayPing:
		if len(body) == 8 { // resposta do mesmo tamanho: sem amplificação
			s.send(append(protocol.RelayHeader(nil, protocol.RelayPong), body...), from)
			s.mu.Lock()
			if c := s.byAddr[from]; c != nil {
				c.lastSeen = s.now()
			}
			s.mu.Unlock()
		}
	case protocol.RelayAuth:
		s.handleAuth(body, from)
	case protocol.RelayPair:
		s.handlePair(body, from)
	case protocol.RelaySend:
		s.handleSend(body, from)
	default:
		s.mDropMalformed.Add(1)
	}
}

func (s *Server) handleAuth(body []byte, from netip.AddrPort) {
	if len(body) < 32+protocol.DeviceTokenLen {
		s.mDropMalformed.Add(1)
		return
	}
	now := s.now()
	w := now.UnixNano() / int64(s.cfg.CookieWindow)
	ck := body[:32]
	valid := string(ck) == string(s.cookie(from, w)) || string(ck) == string(s.cookie(from, w-1))
	if !valid {
		// return-routability: o cliente precisa provar que recebe neste endereço
		s.send(append(protocol.RelayHeader(nil, protocol.RelayChallenge), s.cookie(from, w)...), from)
		return
	}
	key, err := protocol.VerifyDeviceToken(s.cfg.Secret, body[32:32+protocol.DeviceTokenLen], now)
	if err != nil {
		s.mDropAuth.Add(1)
		s.sendErr(protocol.RelayErrBadToken, from)
		return
	}
	s.mu.Lock()
	c := s.byKey[key]
	if c == nil {
		if len(s.byKey) >= s.cfg.MaxClients {
			s.mu.Unlock()
			s.sendErr(protocol.RelayErrRateLimited, from)
			return
		}
		c = &client{key: key, pairs: map[protocol.Key]time.Time{}, tokens: s.cfg.BurstBytes, tokAt: now}
		s.byKey[key] = c
	}
	if c.addr != from {
		delete(s.byAddr, c.addr)
		if old := s.byAddr[from]; old != nil && old != c {
			delete(s.byKey, old.key) // outro cliente estava neste endereço (NAT reutilizou a porta)
		}
		c.addr = from
		s.byAddr[from] = c
	}
	c.lastSeen = now
	s.mu.Unlock()
	s.send(protocol.RelayHeader(nil, protocol.RelayAuthOK), from)
}

func (s *Server) handlePair(body []byte, from netip.AddrPort) {
	if len(body) != protocol.PairTokenLen {
		s.mDropMalformed.Add(1)
		return
	}
	src, dst, exp, err := protocol.VerifyPairToken(s.cfg.Secret, body, s.now())
	if err != nil {
		s.mDropPair.Add(1)
		s.sendErr(protocol.RelayErrBadToken, from)
		return
	}
	s.mu.Lock()
	c := s.byAddr[from]
	if c == nil || c.key != src {
		s.mu.Unlock()
		s.mDropAuth.Add(1)
		s.sendErr(protocol.RelayErrUnauthenticated, from)
		return
	}
	if _, ok := c.pairs[dst]; !ok && len(c.pairs) >= s.cfg.MaxPairs {
		s.mu.Unlock()
		s.sendErr(protocol.RelayErrRateLimited, from)
		return
	}
	c.pairs[dst] = exp
	c.lastSeen = s.now()
	s.mu.Unlock()
	s.send(append(protocol.RelayHeader(nil, protocol.RelayPairOK), dst[:]...), from)
}

func (s *Server) handleSend(body []byte, from netip.AddrPort) {
	if len(body) <= 32 {
		s.mDropMalformed.Add(1)
		return
	}
	var dst protocol.Key
	copy(dst[:], body[:32])
	payload := body[32:]
	now := s.now()
	s.mu.Lock()
	c := s.byAddr[from]
	if c == nil {
		s.mu.Unlock()
		s.mDropAuth.Add(1)
		s.sendErr(protocol.RelayErrUnauthenticated, from)
		return
	}
	exp, ok := c.pairs[dst]
	if !ok || now.After(exp) {
		s.mu.Unlock()
		s.mDropPair.Add(1)
		s.sendErr(protocol.RelayErrPairDenied, from)
		return
	}
	// token bucket por cliente remetente
	c.tokens += now.Sub(c.tokAt).Seconds() * s.cfg.RateBytes
	if c.tokens > s.cfg.BurstBytes {
		c.tokens = s.cfg.BurstBytes
	}
	c.tokAt = now
	if c.tokens < float64(len(payload)) {
		s.mu.Unlock()
		s.mDropRate.Add(1)
		return // descarte silencioso (TCP dentro do túnel reage à perda)
	}
	c.tokens -= float64(len(payload))
	c.lastSeen = now
	c.tx += uint64(len(payload))
	d := s.byKey[dst]
	if d == nil {
		s.mu.Unlock()
		s.mDropOffline.Add(1)
		s.sendErr(protocol.RelayErrDstOffline, from)
		return
	}
	d.rx += uint64(len(payload))
	to := d.addr
	src := c.key
	s.mu.Unlock()
	out := make([]byte, 0, protocol.RelayDataHdr+len(payload))
	out = protocol.RelayHeader(out, protocol.RelayRecv)
	out = append(out, src[:]...)
	out = append(out, payload...)
	s.mBytesRelayed.Add(uint64(len(payload)))
	s.send(out, to)
}

func (s *Server) janitor(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.expire()
		}
	}
}

func (s *Server) expire() {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.byKey {
		if now.Sub(c.lastSeen) > s.cfg.IdleTimeout {
			delete(s.byKey, k)
			if s.byAddr[c.addr] == c {
				delete(s.byAddr, c.addr)
			}
			continue
		}
		for d, exp := range c.pairs {
			if now.After(exp) {
				delete(c.pairs, d)
			}
		}
	}
}

type Stats struct {
	Clients       int    `json:"clients"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
	PacketsIn     uint64 `json:"packets_in"`
	PacketsOut    uint64 `json:"packets_out"`
	DropAuth      uint64 `json:"drop_auth"`
	DropPair      uint64 `json:"drop_pair"`
	DropRate      uint64 `json:"drop_rate"`
	DropOffline   uint64 `json:"drop_offline"`
	DropMalformed uint64 `json:"drop_malformed"`
	STUNResponses uint64 `json:"stun_responses"`
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	n := len(s.byKey)
	s.mu.Unlock()
	b := s.mBytesRelayed.Load()
	return Stats{Clients: n, RxBytes: b, TxBytes: b, PacketsIn: s.mPktIn.Load(), PacketsOut: s.mPktOut.Load(),
		DropAuth: s.mDropAuth.Load(), DropPair: s.mDropPair.Load(), DropRate: s.mDropRate.Load(),
		DropOffline: s.mDropOffline.Load(), DropMalformed: s.mDropMalformed.Load(), STUNResponses: s.mSTUN.Load()}
}

// AdminHandler expõe /healthz, /stats (JSON) e /metrics (Prometheus). Deve ficar em rede interna.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.Stats())
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		st := s.Stats()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(w, "nexus_relay_clients %d\nnexus_relay_bytes_relayed_total %d\nnexus_relay_packets_in_total %d\nnexus_relay_packets_out_total %d\n",
			st.Clients, st.RxBytes, st.PacketsIn, st.PacketsOut)
		fmt.Fprintf(w, "nexus_relay_drops_total{reason=\"auth\"} %d\nnexus_relay_drops_total{reason=\"pair\"} %d\nnexus_relay_drops_total{reason=\"rate\"} %d\nnexus_relay_drops_total{reason=\"offline\"} %d\nnexus_relay_drops_total{reason=\"malformed\"} %d\nnexus_relay_stun_responses_total %d\n",
			st.DropAuth, st.DropPair, st.DropRate, st.DropOffline, st.DropMalformed, st.STUNResponses)
	})
	return mux
}
