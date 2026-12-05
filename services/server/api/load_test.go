package api

import (
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"nexusvpn/services/server/auth"
	"nexusvpn/shared/protocol"
)

// TestLoadNetmapFanout: N dispositivos aguardando no long-poll; uma mudança na rede
// precisa chegar a todos. Mede o tempo de propagação. Pule com -short.
func TestLoadNetmapFanout(t *testing.T) {
	if testing.Short() {
		t.Skip("teste de carga")
	}
	const N = 150
	e := newEnv(t)
	e.srv.loginIP = auth.NewLimiter(1e6, 1e6) // o limite por IP é testado em TestLoginSecurity
	a := e.user("dono@ex.com")
	var n protocol.Network
	e.call("POST", "/v1/networks", a, protocol.NetworkCreateRequest{Name: "CARGA"}, &n)
	var inv protocol.Invite
	e.call("POST", "/v1/networks/"+n.ID+"/invites", a, protocol.InviteCreateRequest{MaxUses: 0, ExpiresInHours: 1}, &inv)

	devs := make([]string, N)
	start := time.Now()
	for i := range devs {
		d, _ := e.device(a, fmt.Sprintf("dev-%03d", i))
		if code := e.call("POST", "/v1/device/join", d, protocol.JoinRequest{Code: inv.Code}, nil); code != 200 {
			t.Fatalf("join %d: %d", i, code)
		}
		devs[i] = d
	}
	t.Logf("%d dispositivos cadastrados e na rede em %v", N, time.Since(start).Round(time.Millisecond))

	hashes := make([]string, N)
	for i, d := range devs {
		var nm protocol.Netmap
		if code := e.call("GET", "/v1/device/netmap", d, nil, &nm); code != 200 {
			t.Fatalf("netmap inicial: %d", code)
		}
		if len(nm.Peers) != N-1 {
			t.Fatalf("dispositivo %d vê %d pares, esperado %d", i, len(nm.Peers), N-1)
		}
		hashes[i] = nm.Hash
	}

	var wg sync.WaitGroup
	lat := make([]time.Duration, N)
	ready := make(chan struct{}, N)
	var trigger time.Time
	var mu sync.Mutex
	for i, d := range devs {
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			ready <- struct{}{}
			var nm protocol.Netmap
			code := e.call("GET", "/v1/device/netmap?wait=20&hash="+hashes[i], d, nil, &nm)
			mu.Lock()
			lat[i] = time.Since(trigger)
			mu.Unlock()
			if code != 200 || len(nm.Peers) != N {
				t.Errorf("dispositivo %d: código %d, %d pares", i, code, len(nm.Peers))
			}
		}(i, d)
	}
	for range devs {
		<-ready
	}
	time.Sleep(500 * time.Millisecond) // todos parados no long-poll
	mu.Lock()
	trigger = time.Now()
	mu.Unlock()
	d, _ := e.device(a, "novo")
	if code := e.call("POST", "/v1/device/join", d, protocol.JoinRequest{Code: inv.Code}, nil); code != 200 {
		t.Fatalf("novo join: %d", code)
	}
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	t.Logf("propagação para %d dispositivos: mediana %v, p95 %v, máx %v", N, lat[N/2].Round(time.Millisecond), lat[N*95/100].Round(time.Millisecond), lat[N-1].Round(time.Millisecond))
	if lat[N-1] > 5*time.Second {
		t.Errorf("propagação lenta demais: %v", lat[N-1])
	}
}
