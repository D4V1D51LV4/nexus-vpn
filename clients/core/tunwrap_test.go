package core

import (
	"net/netip"
	"testing"
)

func lanPolicy(w *TunWrapper, lan bool, ports []int) {
	w.SetPolicy("pc-a", "nexus", []PolicyNetwork{
		{ID: "n1", Name: "Jogos", Prefix: netip.MustParsePrefix("10.10.0.0/24"), SelfIP: netip.MustParseAddr("10.10.0.2"), DNSIP: netip.MustParseAddr("10.10.0.1"), LANDiscovery: lan, LANPorts: ports},
		{ID: "n2", Name: "Outra", Prefix: netip.MustParsePrefix("10.20.0.0/24"), SelfIP: netip.MustParseAddr("10.20.0.2"), DNSIP: netip.MustParseAddr("10.20.0.1")},
	}, []PolicyPeer{
		{Name: "pc-b", NetworkID: "n1", IP: netip.MustParseAddr("10.10.0.3")},
		{Name: "pc-c", NetworkID: "n1", IP: netip.MustParseAddr("10.10.0.4")},
		{Name: "pc-x", NetworkID: "n2", IP: netip.MustParseAddr("10.20.0.9")},
	})
}

func udp(src, dst string, dport uint16) []byte {
	return buildUDP(netip.MustParseAddr(src), netip.MustParseAddr(dst), 40000, dport, []byte("descoberta"))
}

func drain(w *TunWrapper) []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []netip.Addr
	for _, p := range w.pending {
		out = append(out, netip.AddrFrom4([4]byte(p[16:20])))
	}
	w.pending = nil
	w.bcast = map[string]*rateWin{}
	return out
}

func TestLANBroadcastReplication(t *testing.T) {
	w := NewTunWrapper(nil)

	lanPolicy(w, false, nil)
	if w.outbound(udp("10.10.0.2", "255.255.255.255", 27015), 0) || len(drain(w)) != 0 {
		t.Fatal("descoberta LAN desligada não deve replicar broadcast")
	}

	lanPolicy(w, true, nil)
	for _, dst := range []string{"255.255.255.255", "10.10.0.255", "239.255.255.250"} {
		w.outbound(udp("10.10.0.2", dst, 27015), 0)
		got := drain(w)
		if len(got) != 2 || got[0].String() != "10.10.0.3" || got[1].String() != "10.10.0.4" {
			t.Fatalf("%s: réplicas %v, esperado só os 2 pares da rede Jogos", dst, got)
		}
	}
	// origem 0.0.0.0 (alguns jogos) é normalizada para o IP virtual
	w.outbound(udp("0.0.0.0", "10.10.0.255", 27015), 0)
	w.mu.Lock()
	src := netip.AddrFrom4([4]byte(w.pending[0][12:16]))
	w.mu.Unlock()
	drain(w)
	if src.String() != "10.10.0.2" {
		t.Fatalf("origem não normalizada: %v", src)
	}

	// filtro de portas
	lanPolicy(w, true, []int{27015})
	w.outbound(udp("10.10.0.2", "255.255.255.255", 7777), 0)
	if n := len(drain(w)); n != 0 {
		t.Fatalf("porta fora da lista replicou %d", n)
	}
	w.outbound(udp("10.10.0.2", "255.255.255.255", 27015), 0)
	if n := len(drain(w)); n != 2 {
		t.Fatalf("porta permitida: %d réplicas", n)
	}

	// limite contra tempestade: no máximo 20 réplicas por segundo por rede/porta
	for i := 0; i < 50; i++ {
		w.outbound(udp("10.10.0.2", "255.255.255.255", 27015), 0)
	}
	if n := len(drain(w)); n != bcastPerSec {
		t.Fatalf("limite de broadcast: %d réplicas, esperado %d", n, bcastPerSec)
	}
}

func TestIsolationOutbound(t *testing.T) {
	w := NewTunWrapper(nil)
	lanPolicy(w, true, nil)
	if !w.outbound(udp("10.10.0.2", "10.10.0.3", 80), 0) {
		t.Fatal("par da mesma rede deveria passar")
	}
	if w.outbound(udp("10.10.0.2", "10.10.0.77", 80), 0) {
		t.Fatal("IP que não é par conhecido deveria ser descartado")
	}
	if w.outbound(udp("10.10.0.2", "192.168.1.10", 80), 0) {
		t.Fatal("destino fora das redes NEXUS deveria ser descartado")
	}
	if w.Counters()["drop_unknown"] != 2 {
		t.Fatalf("contador: %v", w.Counters())
	}
}
