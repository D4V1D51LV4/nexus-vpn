package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"nexusvpn/shared/protocol"
)

// Magicsock implementa conn.Bind do WireGuard usando UM socket UDP para:
// WireGuard direto, STUN, disco (sondagem P2P) e Relay. O WireGuard só enxerga
// "endpoints de peer"; o Magicsock decide, por peer, o caminho (direto ou relay).
type Magicsock struct {
	log  *slog.Logger
	conn *net.UDPConn
	port uint16

	discoPriv, discoPub protocol.Key

	mu          sync.Mutex
	peers       map[protocol.Key]*msPeer
	byDisco     map[protocol.Key]*msPeer
	byAddr      map[netip.AddrPort]*msPeer
	relays      map[string]*relayState
	relayByAddr map[netip.AddrPort]*relayState
	relayToken  []byte
	homeRelay   string
	stunPending map[protocol.STUNTxID]string
	reflexive   map[string]netip.AddrPort
	localEPs    []netip.AddrPort
	exclude     []netip.Prefix // sub-redes virtuais (não são endpoints)
	epSig       string

	// ForceRelay desativa o caminho direto (diagnóstico e testes de fallback).
	ForceRelay atomic.Bool
	// DisableRelay desativa o relay (testes).
	DisableRelay atomic.Bool

	OnEndpointsChanged func()

	recv     chan rxPacket
	bindMu   sync.Mutex
	bindDone chan struct{}
	closed   chan struct{}
	once     sync.Once

	rxBytes, txBytes atomic.Uint64
}

type rxPacket struct {
	b  []byte
	ep *peerEndpoint
}

type msPeer struct {
	key, disco  protocol.Key
	ep          *peerEndpoint
	candidates  []netip.AddrPort
	homeRelay   string
	pairToken   []byte
	online      bool
	fsm         *PathFSM
	pings       map[[12]byte]pingInfo
	lastRelayRx time.Time
	rx, tx      atomic.Uint64
}

type pingInfo struct {
	at   time.Time
	addr netip.AddrPort
}

type relayState struct {
	info        protocol.RelayInfo
	addr        netip.AddrPort
	stun        netip.AddrPort
	resolvedAt  time.Time
	authed      bool
	cookie      []byte
	lastAuthTry time.Time
	pairOK      map[protocol.Key]bool
	pairSent    map[protocol.Key]time.Time
	rtt         time.Duration
	lastPong    time.Time
	pingAt      time.Time
	pingTx      [8]byte
}

// peerEndpoint é o conn.Endpoint que o WireGuard vê para cada peer.
type peerEndpoint struct {
	key protocol.Key
}

func (e *peerEndpoint) ClearSrc()           {}
func (e *peerEndpoint) SrcToString() string { return "" }
func (e *peerEndpoint) DstToString() string { return "nexus:" + e.key.Short() }
func (e *peerEndpoint) DstToBytes() []byte  { return e.key[:] }
func (e *peerEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// DstIP: endereço sintético único por peer (usado pelo limitador de handshakes do WireGuard).
func (e *peerEndpoint) DstIP() netip.Addr {
	var a [16]byte
	a[0] = 0xfd
	copy(a[1:], e.key[:15])
	return netip.AddrFrom16(a)
}

type MagicsockConfig struct {
	Port    uint16
	Protect func(fd int) bool // Android: VpnService.protect para o socket não entrar no túnel
	Log     *slog.Logger
}

func NewMagicsock(cfg MagicsockConfig, discoPriv protocol.Key) (*Magicsock, error) {
	lc := net.ListenConfig{}
	if cfg.Protect != nil {
		lc.Control = func(network, address string, c syscall.RawConn) error {
			var perr error
			err := c.Control(func(fd uintptr) {
				if !cfg.Protect(int(fd)) {
					perr = errors.New("protect falhou")
				}
			})
			if err != nil {
				return err
			}
			return perr
		}
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort("0.0.0.0", itoa(int(cfg.Port))))
	if err != nil {
		return nil, err
	}
	uc := pc.(*net.UDPConn)
	_ = uc.SetReadBuffer(4 << 20)
	_ = uc.SetWriteBuffer(4 << 20)
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	ms := &Magicsock{
		log: log, conn: uc, port: uint16(uc.LocalAddr().(*net.UDPAddr).Port),
		discoPriv: discoPriv, discoPub: discoPriv.Public(),
		peers: map[protocol.Key]*msPeer{}, byDisco: map[protocol.Key]*msPeer{}, byAddr: map[netip.AddrPort]*msPeer{},
		relays: map[string]*relayState{}, relayByAddr: map[netip.AddrPort]*relayState{},
		stunPending: map[protocol.STUNTxID]string{}, reflexive: map[string]netip.AddrPort{},
		recv: make(chan rxPacket, 1024), closed: make(chan struct{}),
	}
	go ms.readLoop()
	go ms.maintain()
	return ms, nil
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [12]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

func (ms *Magicsock) Port() uint16 { return ms.port }

// Close encerra definitivamente o socket.
func (ms *Magicsock) Close() {
	ms.once.Do(func() {
		close(ms.closed)
		ms.conn.Close()
	})
}

// ======================= conn.Bind =======================

func (ms *Magicsock) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	ms.bindMu.Lock()
	defer ms.bindMu.Unlock()
	select {
	case <-ms.closed:
		return nil, 0, net.ErrClosed
	default:
	}
	done := make(chan struct{})
	ms.bindDone = done
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var p rxPacket
		select {
		case p = <-ms.recv:
		case <-done:
			return 0, net.ErrClosed
		case <-ms.closed:
			return 0, net.ErrClosed
		}
		n := 0
		for {
			sizes[n] = copy(packets[n], p.b)
			eps[n] = p.ep
			putBuf(p.b)
			n++
			if n == len(packets) {
				return n, nil
			}
			select {
			case p = <-ms.recv:
			default:
				return n, nil
			}
		}
	}
	return []conn.ReceiveFunc{fn}, ms.port, nil
}

// Close (conn.Bind) só interrompe as funções de recepção; o socket continua vivo.
func (ms *Magicsock) closeBind() error {
	ms.bindMu.Lock()
	defer ms.bindMu.Unlock()
	if ms.bindDone != nil {
		close(ms.bindDone)
		ms.bindDone = nil
	}
	return nil
}

func (ms *Magicsock) SetMark(uint32) error { return nil }
func (ms *Magicsock) BatchSize() int       { return 16 }

func (ms *Magicsock) ParseEndpoint(s string) (conn.Endpoint, error) {
	k, err := protocol.ParseHexKey(strings.TrimPrefix(s, "nexus:"))
	if err != nil {
		return nil, err
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if p := ms.peers[k]; p != nil {
		return p.ep, nil
	}
	return &peerEndpoint{key: k}, nil
}

// EndpointString é o valor de "endpoint=" na UAPI para um peer.
func EndpointString(k protocol.Key) string { return hex.EncodeToString(k[:]) }

func (ms *Magicsock) Send(bufs [][]byte, ep conn.Endpoint) error {
	pe, ok := ep.(*peerEndpoint)
	if !ok {
		return errors.New("endpoint desconhecido")
	}
	for _, b := range bufs {
		if err := ms.sendTo(pe.key, b); err != nil {
			return err
		}
	}
	return nil
}

// bindAdapter expõe Close() do Bind sem fechar o socket.
type bindAdapter struct{ *Magicsock }

func (b bindAdapter) Close() error { return b.Magicsock.closeBind() }

// Bind devolve a visão conn.Bind do Magicsock.
func (ms *Magicsock) Bind() conn.Bind { return bindAdapter{ms} }

// ======================= Envio =======================

func (ms *Magicsock) sendTo(k protocol.Key, b []byte) error {
	ms.mu.Lock()
	p := ms.peers[k]
	if p == nil {
		ms.mu.Unlock()
		return nil // peer removido: descarta
	}
	if p.fsm.State == PathDirect && !ms.ForceRelay.Load() {
		dst := p.fsm.BestAddr
		ms.mu.Unlock()
		p.tx.Add(uint64(len(b)))
		return ms.write(b, dst)
	}
	pkt, rdst, ok := ms.relayPacketLocked(p, b)
	var spray []netip.AddrPort
	if !ok && !ms.ForceRelay.Load() {
		spray = append(spray, p.candidates...)
	}
	ms.mu.Unlock()
	p.tx.Add(uint64(len(b)))
	if ok {
		return ms.write(pkt, rdst)
	}
	for _, a := range spray {
		_ = ms.write(b, a)
	}
	return nil
}

func (ms *Magicsock) write(b []byte, to netip.AddrPort) error {
	_, err := ms.conn.WriteToUDPAddrPort(b, to)
	if err == nil {
		ms.txBytes.Add(uint64(len(b)))
	}
	if err != nil && isTransient(err) {
		return nil // sem rota momentânea (troca de rede): o WireGuard retransmite
	}
	return err
}

func isTransient(err error) bool {
	s := err.Error()
	return strings.Contains(s, "unreachable") || strings.Contains(s, "no route") || strings.Contains(s, "permission denied") ||
		strings.Contains(s, "connection refused") || strings.Contains(s, "message too long") || strings.Contains(s, "network is down")
}

// relayPacketLocked monta SEND para o relay do destino, se pronto.
func (ms *Magicsock) relayPacketLocked(p *msPeer, b []byte) ([]byte, netip.AddrPort, bool) {
	if ms.DisableRelay.Load() || p.homeRelay == "" || len(ms.relayToken) == 0 {
		return nil, netip.AddrPort{}, false
	}
	r := ms.relays[p.homeRelay]
	if r == nil || !r.addr.IsValid() {
		return nil, netip.AddrPort{}, false
	}
	now := time.Now()
	if !r.authed {
		ms.authRelayLocked(r, now)
		return nil, netip.AddrPort{}, false
	}
	if !r.pairOK[p.key] {
		ms.pairRelayLocked(r, p, now)
		return nil, netip.AddrPort{}, false
	}
	out := make([]byte, 0, protocol.RelayDataHdr+len(b))
	out = protocol.RelayHeader(out, protocol.RelaySend)
	out = append(out, p.key[:]...)
	out = append(out, b...)
	return out, r.addr, true
}

func (ms *Magicsock) authRelayLocked(r *relayState, now time.Time) {
	if now.Sub(r.lastAuthTry) < time.Second || len(ms.relayToken) == 0 {
		return
	}
	r.lastAuthTry = now
	ck := r.cookie
	if ck == nil {
		ck = make([]byte, 32)
	}
	pkt := protocol.RelayHeader(nil, protocol.RelayAuth)
	pkt = append(pkt, ck...)
	pkt = append(pkt, ms.relayToken...)
	go ms.write(pkt, r.addr)
}

func (ms *Magicsock) pairRelayLocked(r *relayState, p *msPeer, now time.Time) {
	if len(p.pairToken) == 0 || now.Sub(r.pairSent[p.key]) < time.Second {
		return
	}
	r.pairSent[p.key] = now
	pkt := append(protocol.RelayHeader(nil, protocol.RelayPair), p.pairToken...)
	go ms.write(pkt, r.addr)
}

// ======================= Recepção =======================

var bufPool = sync.Pool{New: func() any { b := make([]byte, 2048); return &b }}

func getBuf(n int) []byte {
	if n > 2048 {
		return make([]byte, n)
	}
	return (*bufPool.Get().(*[]byte))[:n]
}

func putBuf(b []byte) {
	if cap(b) == 2048 {
		b = b[:2048]
		bufPool.Put(&b)
	}
}

func (ms *Magicsock) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, from, err := ms.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-ms.closed:
				return
			default:
			}
			if isTransient(err) || strings.Contains(err.Error(), "forcibly closed") {
				continue // ICMP port unreachable no Windows (WSAECONNRESET)
			}
			ms.log.Warn("leitura UDP", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		ms.rxBytes.Add(uint64(n))
		ms.handlePacket(buf[:n], from)
	}
}

func (ms *Magicsock) deliver(b []byte, p *msPeer) {
	pb := getBuf(len(b))
	copy(pb, b)
	p.rx.Add(uint64(len(b)))
	select {
	case ms.recv <- rxPacket{b: pb, ep: p.ep}:
	case <-ms.closed:
	}
}

func (ms *Magicsock) handlePacket(b []byte, from netip.AddrPort) {
	switch {
	case protocol.IsSTUNPacket(b):
		ms.handleSTUN(b, from)
	case protocol.IsDiscoPacket(b):
		ms.handleDisco(b, from)
	case protocol.IsRelayPacket(b):
		ms.handleRelay(b, from)
	default:
		ms.mu.Lock()
		p := ms.byAddr[from]
		ms.mu.Unlock()
		if p != nil {
			ms.deliver(b, p)
		}
		// origem não validada por disco: descartado
	}
}

func (ms *Magicsock) handleSTUN(b []byte, from netip.AddrPort) {
	tx, addr, err := protocol.ParseSTUNResponse(b)
	if err != nil {
		return
	}
	ms.mu.Lock()
	id, ok := ms.stunPending[tx]
	if ok {
		delete(ms.stunPending, tx)
		ms.reflexive[id] = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	}
	ms.mu.Unlock()
	if ok {
		ms.checkEndpointsChanged()
	}
}

func (ms *Magicsock) handleDisco(b []byte, from netip.AddrPort) {
	sender, _ := protocol.DiscoSender(b)
	ms.mu.Lock()
	p := ms.byDisco[sender]
	ms.mu.Unlock()
	if p == nil {
		return
	}
	m, err := protocol.OpenDisco(ms.discoPriv, sender, b)
	if err != nil {
		return
	}
	now := time.Now()
	switch m.Type {
	case protocol.DiscoPing:
		pong := protocol.SealDisco(ms.discoPriv, ms.discoPub, p.disco, protocol.DiscoMessage{Type: protocol.DiscoPong, TxID: m.TxID, Observed: from})
		ms.mu.Lock()
		ms.byAddr[from] = p
		needPing := p.fsm.State != PathDirect
		ms.mu.Unlock()
		_ = ms.write(pong, from)
		if needPing { // candidato "peer-reflexivo": acelera o hole punching
			ms.sendPings(p, []netip.AddrPort{from})
		}
	case protocol.DiscoPong:
		ms.mu.Lock()
		pi, ok := p.pings[m.TxID]
		if ok {
			delete(p.pings, m.TxID)
			ms.byAddr[from] = p
			if p.fsm.OnPong(now, from, now.Sub(pi.at)) {
				ms.log.Info("caminho direto (P2P) estabelecido", "peer", p.key.Short(), "addr", from.String(), "rtt_ms", now.Sub(pi.at).Milliseconds())
			}
		}
		ms.mu.Unlock()
	}
}

func (ms *Magicsock) handleRelay(b []byte, from netip.AddrPort) {
	ms.mu.Lock()
	r := ms.relayByAddr[from]
	if r == nil {
		ms.mu.Unlock()
		return
	}
	typ, body := b[4], b[protocol.RelayHeaderLen:]
	now := time.Now()
	switch typ {
	case protocol.RelayChallenge:
		if len(body) == 32 {
			r.cookie = append([]byte(nil), body...)
			r.lastAuthTry = time.Time{}
			ms.authRelayLocked(r, now)
		}
	case protocol.RelayAuthOK:
		if !r.authed {
			ms.log.Info("relay autenticado", "relay", r.info.ID)
		}
		r.authed, r.lastPong = true, now
		r.pairOK = map[protocol.Key]bool{}
		for _, p := range ms.peers {
			if p.homeRelay == r.info.ID {
				ms.pairRelayLocked(r, p, now)
			}
		}
	case protocol.RelayPairOK:
		if len(body) == 32 {
			r.pairOK[protocol.Key(body)] = true
		}
	case protocol.RelayPong:
		if len(body) == 8 && [8]byte(body) == r.pingTx {
			rtt := now.Sub(r.pingAt)
			if r.rtt == 0 {
				r.rtt = rtt
			} else {
				r.rtt = (r.rtt*3 + rtt) / 4
			}
			r.lastPong = now
		}
	case protocol.RelayError:
		if len(body) == 1 {
			switch body[0] {
			case protocol.RelayErrUnauthenticated, protocol.RelayErrBadToken:
				r.authed = false
				ms.authRelayLocked(r, now)
			case protocol.RelayErrPairDenied:
				r.pairOK = map[protocol.Key]bool{}
				r.pairSent = map[protocol.Key]time.Time{}
			}
		}
	case protocol.RelayRecv:
		if len(body) > 32 {
			p := ms.peers[protocol.Key(body[:32])]
			if p != nil {
				p.lastRelayRx = now
				ms.mu.Unlock()
				ms.deliver(body[32:], p)
				return
			}
		}
	}
	ms.mu.Unlock()
}

// ======================= Sondagem e manutenção =======================

func (ms *Magicsock) sendPings(p *msPeer, addrs []netip.AddrPort) {
	if ms.ForceRelay.Load() {
		return
	}
	now := time.Now()
	for _, a := range addrs {
		var tx [12]byte
		_, _ = rand.Read(tx[:])
		ms.mu.Lock()
		if len(p.pings) > 64 {
			for k, v := range p.pings {
				if now.Sub(v.at) > 10*time.Second {
					delete(p.pings, k)
				}
			}
		}
		p.pings[tx] = pingInfo{at: now, addr: a}
		ms.mu.Unlock()
		_ = ms.write(protocol.SealDisco(ms.discoPriv, ms.discoPub, p.disco, protocol.DiscoMessage{Type: protocol.DiscoPing, TxID: tx}), a)
	}
}

func (ms *Magicsock) maintain() {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var lastSTUN, lastLocal, lastRelayPing time.Time
	for {
		select {
		case <-ms.closed:
			return
		case now := <-tick.C:
			if now.Sub(lastLocal) > 5*time.Second {
				lastLocal = now
				ms.refreshLocalEndpoints()
			}
			if now.Sub(lastSTUN) > 30*time.Second {
				lastSTUN = now
				ms.sendSTUN()
			}
			if now.Sub(lastRelayPing) > 10*time.Second {
				lastRelayPing = now
				ms.relayKeepalive(now)
			}
			ms.tickPeers(now)
		}
	}
}

func (ms *Magicsock) tickPeers(now time.Time) {
	type job struct {
		p     *msPeer
		addrs []netip.AddrPort
	}
	var jobs []job
	ms.mu.Lock()
	for _, p := range ms.peers {
		before := p.fsm.State
		if p.fsm.OnTick(now) {
			ms.log.Info("caminho alterado", "peer", p.key.Short(), "de", before.String(), "para", p.fsm.State.String())
		}
		if len(p.candidates) == 0 || !p.fsm.PingDue(now) {
			continue
		}
		if p.fsm.State == PathDirect {
			jobs = append(jobs, job{p, []netip.AddrPort{p.fsm.BestAddr}})
		} else {
			jobs = append(jobs, job{p, append([]netip.AddrPort(nil), p.candidates...)})
		}
	}
	// mantém o relay "home" e os relays dos peers autenticados
	need := map[string]bool{ms.homeRelay: ms.homeRelay != ""}
	for _, p := range ms.peers {
		if p.homeRelay != "" {
			need[p.homeRelay] = true
		}
	}
	if !ms.DisableRelay.Load() {
		for id := range need {
			if r := ms.relays[id]; r != nil && r.addr.IsValid() {
				if r.authed && now.Sub(r.lastPong) > 45*time.Second {
					r.authed = false // relay reiniciou ou NAT mudou
				}
				if !r.authed {
					ms.authRelayLocked(r, now)
				}
			}
		}
	}
	ms.mu.Unlock()
	for _, j := range jobs {
		ms.sendPings(j.p, j.addrs)
	}
}

func (ms *Magicsock) relayKeepalive(now time.Time) {
	ms.mu.Lock()
	var pkts []struct {
		b  []byte
		to netip.AddrPort
	}
	best, bestRTT := "", time.Duration(0)
	for id, r := range ms.relays {
		if !r.addr.IsValid() {
			continue
		}
		_, _ = rand.Read(r.pingTx[:])
		r.pingAt = now
		pkts = append(pkts, struct {
			b  []byte
			to netip.AddrPort
		}{append(protocol.RelayHeader(nil, protocol.RelayPing), r.pingTx[:]...), r.addr})
		if r.rtt > 0 && now.Sub(r.lastPong) < 30*time.Second && (best == "" || r.rtt < bestRTT) {
			best, bestRTT = id, r.rtt
		}
	}
	if best == "" && ms.homeRelay == "" {
		ids := make([]string, 0, len(ms.relays))
		for id := range ms.relays {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if len(ids) > 0 {
			best = ids[0]
		}
	}
	changed := false
	if best != "" && best != ms.homeRelay {
		// histerese: só troca se o novo for 30% melhor
		if cur := ms.relays[ms.homeRelay]; cur == nil || cur.rtt == 0 || bestRTT*13/10 < cur.rtt || now.Sub(cur.lastPong) > 30*time.Second {
			ms.homeRelay, changed = best, true
		}
	}
	ms.mu.Unlock()
	for _, p := range pkts {
		_ = ms.write(p.b, p.to)
	}
	if changed {
		ms.log.Info("relay preferido", "relay", best)
		ms.checkEndpointsChanged()
	}
}

func (ms *Magicsock) sendSTUN() {
	ms.mu.Lock()
	var reqs []struct {
		b  []byte
		to netip.AddrPort
	}
	for id, r := range ms.relays {
		if !r.stun.IsValid() {
			continue
		}
		tx := protocol.NewSTUNTxID()
		ms.stunPending[tx] = id
		reqs = append(reqs, struct {
			b  []byte
			to netip.AddrPort
		}{protocol.STUNBindingRequest(tx), r.stun})
	}
	if len(ms.stunPending) > 256 {
		ms.stunPending = map[protocol.STUNTxID]string{}
	}
	ms.mu.Unlock()
	for _, r := range reqs {
		_ = ms.write(r.b, r.to)
	}
}

// ReSTUN força nova descoberta (usado após troca de rede).
func (ms *Magicsock) ReSTUN() { ms.sendSTUN() }

func (ms *Magicsock) refreshLocalEndpoints() {
	var eps []netip.AddrPort
	ifs, _ := net.Interfaces()
	ms.mu.Lock()
	excl := ms.exclude
	ms.mu.Unlock()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			skip := false
			for _, p := range excl {
				skip = skip || p.Contains(ip)
			}
			if !skip {
				eps = append(eps, netip.AddrPortFrom(ip, ms.port))
			}
		}
	}
	sort.Slice(eps, func(i, j int) bool { return eps[i].Addr().Less(eps[j].Addr()) })
	ms.mu.Lock()
	changed := len(eps) != len(ms.localEPs)
	for i := range eps {
		changed = changed || eps[i] != ms.localEPs[i]
	}
	first := ms.localEPs == nil
	ms.localEPs = eps
	if changed && !first {
		ms.networkChangedLocked()
	}
	ms.mu.Unlock()
	if changed {
		if !first {
			ms.log.Info("rede local mudou; refazendo descoberta de caminhos")
			ms.sendSTUN()
		}
		ms.checkEndpointsChanged()
	}
}

func (ms *Magicsock) networkChangedLocked() {
	now := time.Now()
	for _, p := range ms.peers {
		p.fsm.OnLocalNetworkChange(now)
	}
	for _, r := range ms.relays {
		r.authed = false // o NAT pode ter mudado: reautentica com o novo endereço
		r.lastAuthTry = time.Time{}
	}
	ms.reflexive = map[string]netip.AddrPort{}
}

// NetworkChanged é chamado pela plataforma (ex.: Android ConnectivityManager).
func (ms *Magicsock) NetworkChanged() {
	ms.mu.Lock()
	ms.networkChangedLocked()
	ms.mu.Unlock()
	ms.refreshLocalEndpoints()
	ms.sendSTUN()
	ms.checkEndpointsChanged()
}

// Endpoints publicados no servidor.
func (ms *Magicsock) Endpoints() ([]string, string) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, e := range ms.localEPs {
		s := "local:" + e.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	ids := make([]string, 0, len(ms.reflexive))
	for id := range ms.reflexive {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		s := "stun:" + ms.reflexive[id].String()
		if !seen["local:"+ms.reflexive[id].String()] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) > 16 {
		out = out[:16]
	}
	return out, ms.homeRelay
}

func (ms *Magicsock) checkEndpointsChanged() {
	eps, home := ms.Endpoints()
	sig := strings.Join(eps, ",") + "|" + home
	ms.mu.Lock()
	changed := sig != ms.epSig
	ms.epSig = sig
	cb := ms.OnEndpointsChanged
	ms.mu.Unlock()
	if changed && cb != nil {
		cb()
	}
}

// ======================= Netmap =======================

// SetExclusions informa as sub-redes virtuais (não anunciar como endpoint).
func (ms *Magicsock) SetExclusions(p []netip.Prefix) {
	ms.mu.Lock()
	ms.exclude = p
	ms.mu.Unlock()
}

func parseEndpoints(eps []string) []netip.AddrPort {
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	for _, e := range eps {
		_, a, ok := strings.Cut(e, ":")
		if !ok {
			continue
		}
		ap, err := netip.ParseAddrPort(a)
		if err != nil || !ap.Addr().Unmap().Is4() || seen[ap] {
			continue
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		seen[ap] = true
		out = append(out, ap)
	}
	return out
}

// SetNetmap atualiza peers, relays e tokens.
func (ms *Magicsock) SetNetmap(nm *protocol.Netmap) {
	// resolução de nomes fora do lock
	type res struct{ addr, stun netip.AddrPort }
	resolved := map[string]res{}
	ms.mu.Lock()
	for _, ri := range nm.Relays {
		if r := ms.relays[ri.ID]; r != nil && r.info == ri && r.addr.IsValid() && time.Since(r.resolvedAt) < 10*time.Minute {
			resolved[ri.ID] = res{r.addr, r.stun}
		}
	}
	ms.mu.Unlock()
	for _, ri := range nm.Relays {
		if _, ok := resolved[ri.ID]; ok {
			continue
		}
		var rs res
		if a, err := net.ResolveUDPAddr("udp4", ri.Addr); err == nil {
			rs.addr = a.AddrPort()
			rs.addr = netip.AddrPortFrom(rs.addr.Addr().Unmap(), rs.addr.Port())
		} else {
			ms.log.Warn("relay não resolvido", "relay", ri.ID, "err", err)
		}
		if a, err := net.ResolveUDPAddr("udp4", ri.STUNAddr); err == nil {
			rs.stun = a.AddrPort()
			rs.stun = netip.AddrPortFrom(rs.stun.Addr().Unmap(), rs.stun.Port())
		}
		resolved[ri.ID] = rs
	}

	ms.mu.Lock()
	newRelay := false
	tok, _ := protocol.DecodeToken(nm.RelayToken)
	ms.relayToken = tok
	keep := map[string]bool{}
	for _, ri := range nm.Relays {
		keep[ri.ID] = true
		rs := resolved[ri.ID]
		r := ms.relays[ri.ID]
		if r == nil {
			r = &relayState{pairOK: map[protocol.Key]bool{}, pairSent: map[protocol.Key]time.Time{}}
			ms.relays[ri.ID] = r
			newRelay = true
		}
		if r.addr != rs.addr {
			delete(ms.relayByAddr, r.addr)
			r.authed = false
		}
		r.info, r.addr, r.stun, r.resolvedAt = ri, rs.addr, rs.stun, time.Now()
		if r.addr.IsValid() {
			ms.relayByAddr[r.addr] = r
		}
	}
	for id, r := range ms.relays {
		if !keep[id] {
			delete(ms.relayByAddr, r.addr)
			delete(ms.relays, id)
			if ms.homeRelay == id {
				ms.homeRelay = ""
			}
		}
	}
	now := time.Now()
	present := map[protocol.Key]bool{}
	for _, pp := range nm.Peers {
		present[pp.WGPublicKey] = true
		p := ms.peers[pp.WGPublicKey]
		if p == nil {
			p = &msPeer{key: pp.WGPublicKey, ep: &peerEndpoint{key: pp.WGPublicKey}, fsm: NewPathFSM(now), pings: map[[12]byte]pingInfo{}}
			ms.peers[pp.WGPublicKey] = p
		}
		if p.disco != pp.DiscoPublicKey {
			delete(ms.byDisco, p.disco)
			p.disco = pp.DiscoPublicKey
		}
		ms.byDisco[p.disco] = p
		cands := parseEndpoints(pp.Endpoints)
		if !sameAddrs(cands, p.candidates) {
			p.candidates = cands
			p.fsm.OnPeerEndpointsChanged()
		}
		if p.homeRelay != pp.HomeRelay {
			p.homeRelay = pp.HomeRelay
		}
		newTok, _ := protocol.DecodeToken(pp.PairToken)
		if string(newTok) != string(p.pairToken) {
			p.pairToken = newTok
			if r := ms.relays[p.homeRelay]; r != nil && r.authed {
				r.pairSent[p.key] = time.Time{}
				ms.pairRelayLocked(r, p, now) // renova a autorização antes de expirar
			}
		}
		p.online = pp.Online
	}
	for k, p := range ms.peers {
		if !present[k] {
			delete(ms.peers, k)
			delete(ms.byDisco, p.disco)
			for a, q := range ms.byAddr {
				if q == p {
					delete(ms.byAddr, a)
				}
			}
		}
	}
	ms.mu.Unlock()
	if newRelay {
		ms.relayKeepalive(time.Now())
		ms.sendSTUN()
	}
}

func sameAddrs(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// PeerPath descreve o caminho atual de um peer para a interface.
type PeerPath struct {
	Path      string
	LatencyMS float64
	Addr      string
	Relay     string
	RxBytes   uint64
	TxBytes   uint64
}

func (ms *Magicsock) PeerPaths() map[protocol.Key]PeerPath {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	out := map[protocol.Key]PeerPath{}
	now := time.Now()
	for k, p := range ms.peers {
		pp := PeerPath{Path: p.fsm.State.String(), RxBytes: p.rx.Load(), TxBytes: p.tx.Load(), Relay: p.homeRelay}
		if ms.ForceRelay.Load() && p.fsm.State != PathDirect {
			pp.Path = "relay"
		}
		switch p.fsm.State {
		case PathDirect:
			if !ms.ForceRelay.Load() {
				pp.LatencyMS = float64(p.fsm.RTT.Microseconds()) / 1000
				pp.Addr = p.fsm.BestAddr.String()
			} else {
				pp.Path = "relay"
			}
		default:
			r := ms.relays[p.homeRelay]
			relayOK := r != nil && r.authed && r.pairOK[k]
			if !relayOK && now.Sub(p.lastRelayRx) > 30*time.Second {
				if p.fsm.State == PathRelay {
					pp.Path = "offline"
				}
			} else {
				pp.Path = "relay"
				if p.fsm.State == PathProbing && now.Sub(p.fsm.Since) < ProbeTimeout {
					pp.Path = "probing"
				}
				if r != nil && r.rtt > 0 {
					// aproximação: RTT local até o relay × 2 (ida e volta pelos dois trechos)
					pp.LatencyMS = float64((2 * r.rtt).Microseconds()) / 1000
				}
			}
		}
		out[k] = pp
	}
	return out
}

func (ms *Magicsock) Traffic() (rx, tx uint64) { return ms.rxBytes.Load(), ms.txBytes.Load() }
