package core

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
)

// netInfo descreve uma rede ativa no dispositivo.
type netInfo struct {
	id       string
	prefix   netip.Prefix
	selfIP   netip.Addr
	dnsIP    netip.Addr
	lan      bool
	lanPorts map[uint16]bool
	peers    []netip.Addr
}

// policy é um retrato imutável das regras (trocado atomicamente a cada netmap).
type policy struct {
	nets   map[string]*netInfo
	selfIP map[netip.Addr]*netInfo
	peerIP map[netip.Addr]*netInfo
	dnsIP  map[netip.Addr]*netInfo
	names  map[string]netip.Addr
	suffix string
}

// TunWrapper aplica isolamento, DNS interno e replicação de broadcast entre o SO e o WireGuard.
type TunWrapper struct {
	tun.Device
	pol                                          atomic.Pointer[policy]
	mu                                           sync.Mutex
	pending                                      [][]byte // réplicas de broadcast aguardando leitura
	bcast                                        map[string]*rateWin
	Forward                                      func(q []byte) ([]byte, error) // encaminhamento DNS não-.nexus (Android); nil = REFUSED
	dropIso, dropUnknown, dnsAnswered, bcastSent atomic.Uint64
}

type rateWin struct {
	start time.Time
	n     int
}

const bcastPerSec = 20

func NewTunWrapper(d tun.Device) *TunWrapper {
	w := &TunWrapper{Device: d, bcast: map[string]*rateWin{}}
	w.pol.Store(&policy{nets: map[string]*netInfo{}, selfIP: map[netip.Addr]*netInfo{}, peerIP: map[netip.Addr]*netInfo{}, dnsIP: map[netip.Addr]*netInfo{}, names: map[string]netip.Addr{}})
	return w
}

var accentRepl = strings.NewReplacer("á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a", "é", "e", "ê", "e", "è", "e", "í", "i", "î", "i",
	"ó", "o", "ô", "o", "õ", "o", "ö", "o", "ú", "u", "ü", "u", "ç", "c", "ñ", "n", " ", "-", "_", "-", ".", "-")

// DNSLabel normaliza um nome para rótulo DNS (ex.: "PC São Paulo" → "pc-sao-paulo").
func DNSLabel(s string) string {
	s = accentRepl.Replace(strings.ToLower(strings.TrimSpace(s)))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = out[:63]
	}
	return out
}

// PolicyNetwork e PolicyPeer alimentam SetPolicy.
type PolicyNetwork struct {
	ID, Name     string
	Prefix       netip.Prefix
	SelfIP       netip.Addr
	DNSIP        netip.Addr
	LANDiscovery bool
	LANPorts     []int
}

type PolicyPeer struct {
	Name      string
	NetworkID string
	IP        netip.Addr
}

func (w *TunWrapper) SetPolicy(selfName, suffix string, nets []PolicyNetwork, peers []PolicyPeer) {
	p := &policy{nets: map[string]*netInfo{}, selfIP: map[netip.Addr]*netInfo{}, peerIP: map[netip.Addr]*netInfo{}, dnsIP: map[netip.Addr]*netInfo{}, names: map[string]netip.Addr{}, suffix: suffix}
	netName := map[string]string{}
	for _, n := range nets {
		ni := &netInfo{id: n.ID, prefix: n.Prefix, selfIP: n.SelfIP, dnsIP: n.DNSIP, lan: n.LANDiscovery, lanPorts: map[uint16]bool{}}
		for _, x := range n.LANPorts {
			ni.lanPorts[uint16(x)] = true
		}
		p.nets[n.ID] = ni
		p.selfIP[n.SelfIP] = ni
		p.dnsIP[n.DNSIP] = ni
		netName[n.ID] = DNSLabel(n.Name)
		if l := DNSLabel(selfName); l != "" {
			p.names[l+"."+netName[n.ID]+"."+suffix] = n.SelfIP
			if _, ok := p.names[l+"."+suffix]; !ok {
				p.names[l+"."+suffix] = n.SelfIP
			}
		}
	}
	for _, pe := range peers {
		ni := p.nets[pe.NetworkID]
		if ni == nil {
			continue
		}
		ni.peers = append(ni.peers, pe.IP)
		p.peerIP[pe.IP] = ni
		if l := DNSLabel(pe.Name); l != "" {
			p.names[l+"."+netName[pe.NetworkID]+"."+suffix] = pe.IP
			if _, ok := p.names[l+"."+suffix]; !ok {
				p.names[l+"."+suffix] = pe.IP
			}
		}
	}
	w.pol.Store(p)
}

// ---------- leitura: SO → WireGuard ----------

func (w *TunWrapper) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		w.mu.Lock()
		if len(w.pending) > 0 {
			n := 0
			for n < len(bufs) && len(w.pending) > 0 {
				sizes[n] = copy(bufs[n][offset:], w.pending[0])
				w.pending = w.pending[1:]
				n++
			}
			w.mu.Unlock()
			return n, nil
		}
		w.mu.Unlock()
		n, err := w.Device.Read(bufs, sizes, offset)
		if err != nil {
			return n, err
		}
		out := 0
		for i := 0; i < n; i++ {
			pkt := bufs[i][offset : offset+sizes[i]]
			if !w.outbound(pkt, offset) {
				continue
			}
			if out != i {
				copy(bufs[out][offset:], pkt)
				sizes[out] = sizes[i]
			}
			out++
		}
		if out > 0 {
			return out, nil
		}
		w.mu.Lock()
		hasPending := len(w.pending) > 0
		w.mu.Unlock()
		if !hasPending {
			continue
		}
	}
}

// outbound decide o destino de um pacote vindo do SO; false = consumido/descartado.
func (w *TunWrapper) outbound(pkt []byte, offset int) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		w.dropUnknown.Add(1)
		return false // somente IPv4 na rede virtual
	}
	p := w.pol.Load()
	ihl := int(pkt[0]&0x0f) * 4
	src := netip.AddrFrom4([4]byte(pkt[12:16]))
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))
	proto := pkt[9]
	if ni := p.dnsIP[dst]; ni != nil && proto == 17 && len(pkt) >= ihl+8 && binary.BigEndian.Uint16(pkt[ihl+2:]) == 53 {
		w.handleDNS(p, pkt, ihl, offset)
		return false
	}
	if p.peerIP[dst] != nil {
		return true
	}
	if proto == 17 && (dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || dst.IsMulticast() || w.isNetBroadcast(p, dst)) {
		w.replicate(p, pkt, ihl, src, dst)
		return false
	}
	w.dropUnknown.Add(1)
	return false
}

func (w *TunWrapper) isNetBroadcast(p *policy, a netip.Addr) bool {
	for _, n := range p.nets {
		if n.prefix.Contains(a) && a == lastAddr(n.prefix) {
			return true
		}
	}
	return false
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	v := binary.BigEndian.Uint32(a[:]) | (uint32(1)<<(32-p.Bits()) - 1)
	var o [4]byte
	binary.BigEndian.PutUint32(o[:], v)
	return netip.AddrFrom4(o)
}

// replicate envia cópias unicast de um broadcast/multicast UDP aos peers da mesma rede.
func (w *TunWrapper) replicate(p *policy, pkt []byte, ihl int, src, dst netip.Addr) {
	ni := p.selfIP[src]
	if ni == nil {
		for _, n := range p.nets { // broadcast saindo com origem 0.0.0.0 ou outra: usa a rede do destino
			if n.prefix.Contains(dst) {
				ni = n
			}
		}
	}
	if ni == nil || !ni.lan || len(pkt) < ihl+8 {
		return
	}
	dport := binary.BigEndian.Uint16(pkt[ihl+2:])
	if len(ni.lanPorts) > 0 && !ni.lanPorts[dport] {
		return
	}
	key := ni.id + "/" + itoa(int(dport))
	now := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	rw := w.bcast[key]
	if rw == nil || now.Sub(rw.start) > time.Second {
		rw = &rateWin{start: now}
		w.bcast[key] = rw
	}
	for _, peer := range ni.peers {
		if rw.n >= bcastPerSec || len(w.pending) > 256 {
			return // limite contra tempestade de broadcast
		}
		rw.n++
		cp := append([]byte(nil), pkt...)
		if src != ni.selfIP { // normaliza a origem para o IP virtual
			setAddr(cp, 12, ni.selfIP)
		}
		setAddr(cp, 16, peer)
		fixChecksums(cp, ihl)
		w.pending = append(w.pending, cp)
		w.bcastSent.Add(1)
	}
}

func setAddr(pkt []byte, off int, a netip.Addr) { b := a.As4(); copy(pkt[off:off+4], b[:]) }

// ---------- escrita: WireGuard → SO ----------

func (w *TunWrapper) Write(bufs [][]byte, offset int) (int, error) {
	p := w.pol.Load()
	keep := bufs[:0:0]
	for _, b := range bufs {
		pkt := b[offset:]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			w.dropIso.Add(1)
			continue
		}
		src := netip.AddrFrom4([4]byte(pkt[12:16]))
		dst := netip.AddrFrom4([4]byte(pkt[16:20]))
		ni := p.peerIP[src]
		if ni == nil || dst != ni.selfIP {
			w.dropIso.Add(1) // isolamento: só entrega se origem e destino são da mesma rede
			continue
		}
		keep = append(keep, b)
	}
	if len(keep) > 0 {
		if _, err := w.Device.Write(keep, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// inject entrega ao SO um pacote gerado localmente (respostas DNS).
func (w *TunWrapper) inject(pkt []byte, offset int) {
	buf := make([]byte, offset+len(pkt))
	copy(buf[offset:], pkt)
	_, _ = w.Device.Write([][]byte{buf}, offset)
}

// ---------- DNS interno ----------

func (w *TunWrapper) handleDNS(p *policy, pkt []byte, ihl, offset int) {
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4:]))
	if udpLen < 8 || ihl+udpLen > len(pkt) {
		return
	}
	q := append([]byte(nil), pkt[ihl+8:ihl+udpLen]...)
	src := netip.AddrFrom4([4]byte(pkt[12:16]))
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))
	sport := binary.BigEndian.Uint16(pkt[ihl:])
	resp, forward := answerDNS(p, q)
	if forward && w.Forward != nil {
		go func() {
			r, err := w.Forward(q)
			if err == nil && len(r) > 0 {
				w.inject(buildUDP(dst, src, 53, sport, r), offset)
			}
		}()
		return
	}
	if resp != nil {
		w.dnsAnswered.Add(1)
		w.inject(buildUDP(dst, src, 53, sport, resp), offset)
	}
}

// answerDNS responde nomes .<suffix>; forward=true quando o nome é externo.
func answerDNS(p *policy, q []byte) (resp []byte, forward bool) {
	var parser dnsmessage.Parser
	h, err := parser.Start(q)
	if err != nil || h.Response {
		return nil, false
	}
	question, err := parser.Question()
	if err != nil {
		return nil, false
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	internal := p.suffix != "" && (name == p.suffix || strings.HasSuffix(name, "."+p.suffix))
	if !internal {
		rh.RCode, rh.Authoritative = dnsmessage.RCodeRefused, false
		b := dnsmessage.NewBuilder(nil, rh)
		b.StartQuestions()
		b.Question(question)
		out, _ := b.Finish()
		return out, true
	}
	ip, ok := p.names[name]
	if !ok {
		rh.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	b.StartQuestions()
	b.Question(question)
	if ok && question.Type == dnsmessage.TypeA {
		b.StartAnswers()
		b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip.As4()})
	}
	out, err := b.Finish()
	if err != nil {
		return nil, false
	}
	return out, false
}

// ---------- montagem de pacotes ----------

func buildUDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	pkt := make([]byte, 28+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	setAddr(pkt, 12, src)
	setAddr(pkt, 16, dst)
	binary.BigEndian.PutUint16(pkt[20:], sport)
	binary.BigEndian.PutUint16(pkt[22:], dport)
	binary.BigEndian.PutUint16(pkt[24:], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	fixChecksums(pkt, 20)
	return pkt
}

func csum(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}

// fixChecksums recalcula os checksums IPv4 e UDP/TCP após reescrever endereços.
func fixChecksums(pkt []byte, ihl int) {
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:], fold(csum(0, pkt[:ihl])))
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if total > len(pkt) || total < ihl {
		return
	}
	l4 := pkt[ihl:total]
	var off int
	switch pkt[9] {
	case 17:
		off = 6
	case 6:
		off = 16
	default:
		return
	}
	if len(l4) < off+2 {
		return
	}
	l4[off], l4[off+1] = 0, 0
	var ph [12]byte
	copy(ph[0:8], pkt[12:20])
	ph[9] = pkt[9]
	binary.BigEndian.PutUint16(ph[10:], uint16(len(l4)))
	c := fold(csum(csum(0, ph[:]), l4))
	if c == 0 && pkt[9] == 17 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(l4[off:], c)
}

// Counters para diagnóstico.
func (w *TunWrapper) Counters() map[string]uint64 {
	return map[string]uint64{"drop_isolation": w.dropIso.Load(), "drop_unknown": w.dropUnknown.Load(), "dns_answered": w.dnsAnswered.Load(), "broadcast_replicas": w.bcastSent.Load()}
}
