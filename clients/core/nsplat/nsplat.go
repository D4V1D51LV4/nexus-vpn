// Package nsplat é uma plataforma em espaço de usuário (gVisor netstack): o túnel
// funciona sem driver nem privilégios. Usada nos testes de integração e no
// utilitário nexus-testpeer (nó de teste que publica serviços pelo IP virtual).
package nsplat

import (
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"nexusvpn/clients/core"
)

type Platform struct {
	mu      sync.Mutex
	net     *netstack.Net
	cfg     core.OSConfig
	ready   chan struct{}
	onReady func(*netstack.Net)
}

func New() *Platform { return &Platform{ready: make(chan struct{})} }

// OnNet é chamado sempre que uma nova pilha é criada (para reabrir listeners).
func (p *Platform) OnNet(f func(*netstack.Net)) { p.mu.Lock(); p.onReady = f; p.mu.Unlock() }

func (p *Platform) Configure(cfg core.OSConfig, cur tun.Device) (tun.Device, error) {
	var addrs []netip.Addr
	for _, a := range cfg.Addresses {
		addrs = append(addrs, a.Addr())
	}
	// a pilha netstack fixa endereços na criação: recria (como no Android)
	t, n, err := netstack.CreateNetTUN(addrs, cfg.DNS, cfg.MTU)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.net, p.cfg = n, cfg
	cb := p.onReady
	select {
	case <-p.ready:
	default:
		close(p.ready)
	}
	p.mu.Unlock()
	if cb != nil {
		cb(n)
	}
	return t, nil
}

func (p *Platform) Close() error { return nil }

// Net devolve a pilha atual (nil antes da primeira configuração).
func (p *Platform) Net() *netstack.Net {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.net
}

func (p *Platform) Ready() <-chan struct{} { return p.ready }

// MemStore guarda o estado em memória (testes).
type MemStore struct {
	mu sync.Mutex
	b  []byte
}

func (m *MemStore) Load() ([]byte, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.b, nil }
func (m *MemStore) Save(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.b = append([]byte(nil), b...)
	return nil
}
