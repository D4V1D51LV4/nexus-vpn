// Testes de integração ponta a ponta: servidor + relay + clientes WireGuard reais
// (wireguard-go) sobre pilha TCP/IP de usuário. Nada aqui é simulado além do
// adaptador de rede (netstack no lugar do Wintun/VpnService).
package integration

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"nexusvpn/clients/core"
	"nexusvpn/clients/core/nsplat"
	"nexusvpn/database"
	"nexusvpn/services/relay"
	"nexusvpn/services/server/api"
	"nexusvpn/services/server/auth"
	"nexusvpn/services/server/coord"
	"nexusvpn/services/server/store"
	"nexusvpn/shared/protocol"
)

type cluster struct {
	t      *testing.T
	url    string
	relay  *relay.Server
	log    *slog.Logger
}

func logger() *slog.Logger {
	lvl := slog.LevelWarn
	if os.Getenv("NEXUS_TEST_VERBOSE") != "" {
		lvl = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

func startCluster(t *testing.T) *cluster {
	log := logger()
	secret, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	// relay (STUN no mesmo socket)
	rs := relay.New(relay.Config{Secret: secret}, log)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go rs.Serve(ctx, pc)
	raddr := pc.LocalAddr().String()

	db, d, err := database.Open("sqlite:" + t.TempDir() + "/e2e.db")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db, d)
	co := &coord.Coordinator{Store: st, Hub: coord.NewHub(), Cfg: coord.Config{
		RelaySecret: secret, DNSSuffix: "nexus", MTU: 1280, CacheTTL: time.Hour,
		Relays: []protocol.RelayInfo{{ID: "local", Region: "teste", Addr: raddr, STUNAddr: raddr}},
	}}
	srv := api.New(st, co, api.Config{OpenSignup: true, Version: "e2e", Argon2: auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1}}, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); db.Close() })
	return &cluster{t: t, url: ts.URL, relay: rs, log: log}
}

type node struct {
	e    *core.Engine
	plat *nsplat.Platform
	name string
}

func (c *cluster) node(name, email string, register bool) *node {
	plat := nsplat.New()
	e, err := core.NewEngine(core.Options{Store: &nsplat.MemStore{}, Platform: plat, Log: c.log.With("node", name), OS: "linux", Version: "e2e"})
	if err != nil {
		c.t.Fatal(err)
	}
	if err := e.Login(context.Background(), core.AuthRequest{ServerURL: c.url, Email: email, Password: "senha-bem-forte", Name: name, DeviceName: name, Register: register}); err != nil {
		c.t.Fatalf("login %s: %v", name, err)
	}
	c.t.Cleanup(e.Disconnect)
	return &node{e: e, plat: plat, name: name}
}

func (n *node) api(t *testing.T, method, path string, in, out any) int {
	t.Helper()
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	st, b, err := n.e.UserAPI(context.Background(), method, path, body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	if out != nil && st < 300 {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s %s: %v (%s)", method, path, err, b)
		}
	}
	return st
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("tempo esgotado aguardando: %s", what)
}

func peerPath(n *node, peerName string) string {
	for _, p := range n.e.Status().Peers {
		if p.Name == peerName {
			return p.Path
		}
	}
	return ""
}

// serve publica um HTTP simples no IP virtual do nó (recriado se a pilha mudar).
func serve(n *node) {
	n.plat.OnNet(func(tn *netstack.Net) {
		l, err := tn.ListenTCP(&net.TCPAddr{Port: 8080})
		if err != nil {
			return
		}
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "ola de %s", n.name)
		}))
	})
}

func httpGet(n *node, url string) (string, error) {
	tn := n.plat.Net()
	if tn == nil {
		return "", fmt.Errorf("sem pilha")
	}
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: tn.DialContext, DisableKeepAlives: true}}
	resp, err := cl.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

func TestEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("teste longo")
	}
	c := startCluster(t)
	a := c.node("pc-assis", "dono@exemplo.com", true)
	b := c.node("pc-sao-paulo", "dono@exemplo.com", false)
	x := c.node("intruso", "outro@exemplo.com", true)
	serve(b)
	serve(x)

	var net1 protocol.Network
	if st := a.api(t, "POST", "/v1/networks", protocol.NetworkCreateRequest{Name: "EMPRESA"}, &net1); st != 201 {
		t.Fatalf("criar rede: %d", st)
	}
	var inv protocol.Invite
	a.api(t, "POST", "/v1/networks/"+net1.ID+"/invites", protocol.InviteCreateRequest{ExpiresInHours: 1}, &inv)
	for _, n := range []*node{a, b} {
		if _, err := n.e.Join(context.Background(), inv.Code); err != nil {
			t.Fatalf("join %s: %v", n.name, err)
		}
	}
	// intruso em rede própria (isolamento)
	var net2 protocol.Network
	x.api(t, "POST", "/v1/networks", protocol.NetworkCreateRequest{Name: "OUTRA"}, &net2)
	var inv2 protocol.Invite
	x.api(t, "POST", "/v1/networks/"+net2.ID+"/invites", protocol.InviteCreateRequest{ExpiresInHours: 1}, &inv2)
	x.e.Join(context.Background(), inv2.Code)

	for _, n := range []*node{a, b, x} {
		if err := n.e.Connect(); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, 15*time.Second, "A conectado com peer B", func() bool {
		s := a.e.Status()
		return s.State == "connected" && len(s.Peers) == 1
	})

	// 1) P2P direto
	eventually(t, 20*time.Second, "caminho direto A→B", func() bool { return peerPath(a, "pc-sao-paulo") == "direct" })
	var body string
	eventually(t, 20*time.Second, "HTTP de A para B pelo IP virtual (P2P)", func() bool {
		var err error
		body, err = httpGet(a, "http://10.10.0.3:8080/")
		return err == nil
	})
	if body != "ola de pc-sao-paulo" {
		t.Fatalf("resposta inesperada %q", body)
	}
	t.Logf("P2P OK: %q latência=%.2fms", body, a.e.Status().Peers[0].LatencyMS)

	// 2) DNS interno
	tn := a.plat.Net()
	ips, err := tn.LookupContextHost(context.Background(), "pc-sao-paulo.empresa.nexus")
	if err != nil || len(ips) == 0 || ips[0] != "10.10.0.3" {
		t.Fatalf("DNS interno falhou: %v %v", ips, err)
	}
	if body, err := httpGet(a, "http://pc-sao-paulo.nexus:8080/"); err != nil || body != "ola de pc-sao-paulo" {
		t.Fatalf("HTTP por nome falhou: %v", err)
	}

	// 3) Isolamento: A não alcança o intruso (outra rede) e o intruso não vê ninguém
	if len(x.e.Status().Peers) != 0 {
		t.Fatal("intruso enxerga peers de outra rede")
	}
	xip := x.e.Status().Networks[0].IP
	if _, err := httpGet(a, "http://"+xip+":8080/"); err == nil {
		t.Fatal("isolamento violado: A alcançou rede alheia")
	}

	// 4) Fallback para Relay: bloqueia o caminho direto nos dois lados
	before := c.relay.Stats().RxBytes
	for _, n := range []*node{a, b} {
		s := n.e.Settings()
		s.ForceRelay = true
		n.e.SetSettings(s)
	}
	eventually(t, 20*time.Second, "HTTP de A para B via relay", func() bool {
		body, err = httpGet(a, "http://10.10.0.3:8080/")
		return err == nil && c.relay.Stats().RxBytes > before
	})
	if p := peerPath(a, "pc-sao-paulo"); p != "relay" {
		t.Fatalf("caminho deveria ser relay, é %q", p)
	}
	t.Logf("Relay OK: %q bytes no relay=%d", body, c.relay.Stats().RxBytes-before)

	// 5) Recuperação do caminho direto
	for _, n := range []*node{a, b} {
		s := n.e.Settings()
		s.ForceRelay = false
		n.e.SetSettings(s)
	}
	eventually(t, 25*time.Second, "volta ao P2P", func() bool { return peerPath(a, "pc-sao-paulo") == "direct" })

	// 6) Revogação: B é revogado → A remove o peer e B perde acesso
	bID := b.e.Status().DeviceID
	if st := a.api(t, "POST", "/v1/devices/"+bID+"/revoke", nil, nil); st != 204 {
		t.Fatalf("revogar: %d", st)
	}
	start := time.Now()
	eventually(t, 10*time.Second, "A remove B do túnel", func() bool { return len(a.e.Status().Peers) == 0 })
	t.Logf("revogação aplicada em %v", time.Since(start).Round(time.Millisecond))
	if _, err := httpGet(a, "http://10.10.0.3:8080/"); err == nil {
		t.Fatal("B ainda acessível após revogação")
	}
	eventually(t, 40*time.Second, "B entra em erro de revogação", func() bool {
		s := b.e.Status()
		return strings.Contains(s.Error, "revogado") || !s.LoggedIn
	})
}
