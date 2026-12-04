package core

import (
	"net/netip"
	"testing"
	"time"
)

var (
	t0 = time.Unix(1000, 0)
	a1 = netip.MustParseAddrPort("203.0.113.1:1000")
	a2 = netip.MustParseAddrPort("192.168.0.5:1000")
)

func TestFSMProbingToDirect(t *testing.T) {
	f := NewPathFSM(t0)
	if f.State != PathProbing {
		t.Fatal("estado inicial deve ser PROBING")
	}
	if !f.OnPong(t0.Add(time.Second), a1, 30*time.Millisecond) || f.State != PathDirect || f.BestAddr != a1 {
		t.Fatalf("PROBING→DIRECT falhou: %+v", f)
	}
}

func TestFSMProbingTimeoutToRelay(t *testing.T) {
	f := NewPathFSM(t0)
	if f.OnTick(t0.Add(ProbeTimeout - time.Millisecond)) {
		t.Fatal("transição antes do timeout")
	}
	if !f.OnTick(t0.Add(ProbeTimeout)) || f.State != PathRelay {
		t.Fatal("PROBING→RELAY após timeout falhou")
	}
}

func TestFSMDirectLostToRelay(t *testing.T) {
	f := NewPathFSM(t0)
	f.OnPong(t0, a1, 10*time.Millisecond)
	if f.OnTick(t0.Add(DirectTimeout - time.Second)) {
		t.Fatal("caiu cedo demais")
	}
	if !f.OnTick(t0.Add(DirectTimeout)) || f.State != PathRelay || f.BestAddr.IsValid() {
		t.Fatalf("DIRECT→RELAY falhou: %+v", f)
	}
}

func TestFSMRelayRecoversDirect(t *testing.T) {
	f := NewPathFSM(t0)
	f.OnTick(t0.Add(ProbeTimeout))
	if !f.OnPong(t0.Add(20*time.Second), a2, 5*time.Millisecond) || f.State != PathDirect || f.BestAddr != a2 {
		t.Fatal("RELAY→DIRECT falhou")
	}
}

func TestFSMNetworkChange(t *testing.T) {
	f := NewPathFSM(t0)
	f.OnPong(t0, a1, 10*time.Millisecond)
	if !f.OnLocalNetworkChange(t0.Add(time.Second)) || f.State != PathProbing || f.BestAddr.IsValid() {
		t.Fatal("DIRECT→PROBING na troca de rede falhou")
	}
	// em PROBING o relógio do timeout é reiniciado
	f.OnLocalNetworkChange(t0.Add(3 * time.Second))
	if f.OnTick(t0.Add(3*time.Second + ProbeTimeout - time.Millisecond)) {
		t.Fatal("timeout não foi reiniciado")
	}
}

func TestFSMBestPathSelection(t *testing.T) {
	f := NewPathFSM(t0)
	f.OnPong(t0, a1, 50*time.Millisecond)
	f.OnPong(t0.Add(time.Second), a2, 45*time.Millisecond) // só 10% melhor: mantém
	if f.BestAddr != a1 {
		t.Fatal("trocou de caminho sem ganho suficiente")
	}
	f.OnPong(t0.Add(2*time.Second), a2, 5*time.Millisecond) // LAN muito melhor
	if f.BestAddr != a2 {
		t.Fatal("não escolheu o caminho mais rápido")
	}
}

func TestFSMPingSchedule(t *testing.T) {
	f := NewPathFSM(t0)
	if !f.PingDue(t0) || f.PingDue(t0.Add(500*time.Millisecond)) || !f.PingDue(t0.Add(ProbeInterval)) {
		t.Fatal("agenda de PROBING errada")
	}
	f.OnPong(t0.Add(2*time.Second), a1, time.Millisecond)
	now := t0.Add(2 * time.Second)
	f.lastPing = now
	if f.PingDue(now.Add(HeartbeatInterval - time.Millisecond)) {
		t.Fatal("heartbeat cedo demais")
	}
	f.OnPeerEndpointsChanged()
	if !f.PingDue(now.Add(time.Millisecond)) {
		t.Fatal("sinalização deveria antecipar o ping")
	}
}
