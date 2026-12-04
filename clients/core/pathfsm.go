package core

import (
	"net/netip"
	"time"
)

// PathState é o caminho atual de dados até um peer (ver NETWORK_DESIGN.md §6).
type PathState int

const (
	PathProbing PathState = iota // sondando caminho direto; dados pelo relay, se houver
	PathDirect                   // P2P confirmado por PONG
	PathRelay                    // direto indisponível; dados pelo relay
)

func (p PathState) String() string {
	switch p {
	case PathDirect:
		return "direct"
	case PathRelay:
		return "relay"
	}
	return "probing"
}

// Parâmetros de tempo da máquina de estados.
var (
	ProbeTimeout      = 4 * time.Second  // PROBING → RELAY sem PONG
	DirectTimeout     = 12 * time.Second // DIRECT → RELAY sem PONG
	ProbeInterval     = 1 * time.Second  // pings em PROBING
	HeartbeatInterval = 5 * time.Second  // pings em DIRECT
	RelayProbeEvery   = 10 * time.Second // sondagem direta em RELAY
)

// PathFSM é uma máquina de estados pura (sem E/S), testável por transição.
type PathFSM struct {
	State    PathState
	Since    time.Time
	BestAddr netip.AddrPort
	RTT      time.Duration
	LastPong time.Time
	lastPing time.Time
}

func NewPathFSM(now time.Time) *PathFSM { return &PathFSM{State: PathProbing, Since: now} }

func (f *PathFSM) set(s PathState, now time.Time) bool {
	if f.State == s {
		return false
	}
	f.State, f.Since = s, now
	return true
}

// OnPong registra um PONG válido vindo de addr. Retorna true se o estado mudou.
func (f *PathFSM) OnPong(now time.Time, addr netip.AddrPort, rtt time.Duration) bool {
	switch {
	case !f.BestAddr.IsValid() || f.State != PathDirect:
		f.BestAddr, f.RTT = addr, rtt
	case addr == f.BestAddr:
		f.RTT = (f.RTT*3 + rtt) / 4 // média móvel
	case rtt+rtt/5 < f.RTT || now.Sub(f.LastPong) > 2*HeartbeatInterval:
		f.BestAddr, f.RTT = addr, rtt // caminho claramente melhor (>20%) ou atual parado
	}
	f.LastPong = now
	return f.set(PathDirect, now)
}

// OnTick avalia timeouts. Retorna true se o estado mudou.
func (f *PathFSM) OnTick(now time.Time) bool {
	switch f.State {
	case PathProbing:
		if now.Sub(f.Since) >= ProbeTimeout {
			return f.set(PathRelay, now)
		}
	case PathDirect:
		if now.Sub(f.LastPong) >= DirectTimeout {
			f.BestAddr = netip.AddrPort{}
			return f.set(PathRelay, now)
		}
	}
	return false
}

// OnLocalNetworkChange: nosso endereço mudou (troca Wi-Fi/dados); o direto pode ter morrido.
func (f *PathFSM) OnLocalNetworkChange(now time.Time) bool {
	f.BestAddr = netip.AddrPort{}
	f.lastPing = time.Time{}
	if f.State == PathProbing {
		f.Since = now
		return false
	}
	return f.set(PathProbing, now)
}

// OnPeerEndpointsChanged antecipa a próxima sondagem (sinalização recebida).
func (f *PathFSM) OnPeerEndpointsChanged() { f.lastPing = time.Time{} }

// PingDue indica se é hora de enviar pings e marca o envio.
func (f *PathFSM) PingDue(now time.Time) bool {
	iv := ProbeInterval
	switch f.State {
	case PathDirect:
		iv = HeartbeatInterval
	case PathRelay:
		iv = RelayProbeEvery
	}
	if now.Sub(f.lastPing) < iv {
		return false
	}
	f.lastPing = now
	return true
}
