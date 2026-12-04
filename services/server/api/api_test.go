package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nexusvpn/database"
	"nexusvpn/services/server/auth"
	"nexusvpn/services/server/coord"
	"nexusvpn/services/server/store"
	"nexusvpn/shared/protocol"
)

type env struct {
	t   *testing.T
	ts  *httptest.Server
	srv *Server
}

func newEnv(t *testing.T) *env {
	db, d, err := database.Open("sqlite:" + t.TempDir() + "/api.db")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db, d)
	co := &coord.Coordinator{Store: st, Hub: coord.NewHub(), Cfg: coord.Config{
		RelaySecret: []byte("0123456789abcdef0123456789abcdef"), DNSSuffix: "nexus", MTU: 1280, CacheTTL: time.Hour,
		Relays: []protocol.RelayInfo{{ID: "r1", Region: "br", Addr: "127.0.0.1:3479", STUNAddr: "127.0.0.1:3478"}},
	}}
	srv := New(st, co, Config{OpenSignup: true, Version: "test", Argon2: auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.generalIP = auth.NewLimiter(100000, 100000)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); db.Close() })
	return &env{t, ts, srv}
}

// call faz a requisição; authz = "Bearer x" ou "Device y".
func (e *env) call(method, path, authz string, body, out any) int {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			e.t.Fatalf("%s %s: decode: %v", method, path, err)
		}
	}
	return resp.StatusCode
}

func (e *env) user(email string) string {
	var tr protocol.TokenResponse
	if c := e.call("POST", "/v1/auth/register", "", protocol.RegisterRequest{Email: email, Password: "senha-bem-forte", Name: "U"}, &tr); c != 201 {
		e.t.Fatalf("register %s: %d", email, c)
	}
	return "Bearer " + tr.AccessToken
}

func (e *env) device(user, name string) (string, string) {
	k, _ := protocol.NewPrivateKey()
	dk, _ := protocol.NewPrivateKey()
	var r protocol.DeviceRegisterResponse
	if c := e.call("POST", "/v1/devices", user, protocol.DeviceRegisterRequest{Name: name, OS: "windows", WGPublicKey: k.Public(), DiscoPublicKey: dk.Public()}, &r); c != 201 {
		e.t.Fatalf("device: %d", c)
	}
	return "Device " + r.DeviceToken, r.DeviceID
}

func (e *env) invite(user, netID string) string {
	var inv protocol.Invite
	if c := e.call("POST", "/v1/networks/"+netID+"/invites", user, protocol.InviteCreateRequest{MaxUses: 0, ExpiresInHours: 1}, &inv); c != 201 {
		e.t.Fatalf("invite: %d", c)
	}
	return inv.Code
}

func TestFullFlow(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice@exemplo.com")
	bob := e.user("bob@exemplo.com")
	mallory := e.user("mallory@exemplo.com")

	// Primeiro usuário vira administrador global; os demais não.
	var me protocol.User
	e.call("GET", "/v1/me", alice, nil, &me)
	if !me.IsAdmin {
		t.Fatal("primeiro usuário deveria ser admin")
	}
	if c := e.call("GET", "/v1/admin/stats", bob, nil, nil); c != 403 {
		t.Fatalf("bob não pode acessar admin: %d", c)
	}

	var net protocol.Network
	if c := e.call("POST", "/v1/networks", bob, protocol.NetworkCreateRequest{Name: "EMPRESA"}, &net); c != 201 {
		t.Fatalf("criar rede: %d", c)
	}
	var other protocol.Network
	e.call("POST", "/v1/networks", mallory, protocol.NetworkCreateRequest{Name: "OUTRA"}, &other)

	pcA, idA := e.device(bob, "PC-Assis")
	pcB, idB := e.device(bob, "PC-SaoPaulo")
	malDev, _ := e.device(mallory, "intruso")
	code := e.invite(bob, net.ID)
	if !strings.HasPrefix(code, "NXS-") {
		t.Fatalf("código inesperado %q", code)
	}

	// Mallory não enxerga nem administra a rede de Bob.
	if c := e.call("GET", "/v1/networks/"+net.ID, mallory, nil, nil); c != 404 {
		t.Fatalf("mallory vê rede alheia: %d", c)
	}
	if c := e.call("POST", "/v1/networks/"+net.ID+"/invites", mallory, protocol.InviteCreateRequest{}, nil); c != 404 {
		t.Fatalf("mallory cria convite alheio: %d", c)
	}

	var j1, j2 protocol.JoinResponse
	e.call("POST", "/v1/device/join", pcA, protocol.JoinRequest{Code: strings.ToLower(code)}, &j1)
	e.call("POST", "/v1/device/join", pcB, protocol.JoinRequest{Code: code}, &j2)
	if j1.IP != "10.10.0.2" || j2.IP != "10.10.0.3" || j1.Status != "active" {
		t.Fatalf("IPs inesperados: %+v %+v", j1, j2)
	}
	if c := e.call("POST", "/v1/device/join", malDev, protocol.JoinRequest{Code: "NXS-AAAAA-AAAAA-AAAAA-AAAAA"}, nil); c != 400 {
		t.Fatalf("convite falso aceito: %d", c)
	}

	// Netmap de A contém B, com tokens de relay.
	var nm protocol.Netmap
	if c := e.call("GET", "/v1/device/netmap?wait=0", pcA, nil, &nm); c != 200 {
		t.Fatalf("netmap: %d", c)
	}
	if len(nm.Peers) != 1 || nm.Peers[0].DeviceID != idB || nm.Peers[0].IPs[0].IP != "10.10.0.3" || nm.Peers[0].PairToken == "" || nm.RelayToken == "" {
		t.Fatalf("netmap inesperado: %+v", nm)
	}
	if nm.Self.Networks[0].DNSIP != "10.10.0.1" {
		t.Fatalf("DNS IP inesperado %s", nm.Self.Networks[0].DNSIP)
	}
	var nmMal protocol.Netmap
	e.call("GET", "/v1/device/netmap?wait=0", malDev, nil, &nmMal)
	if len(nmMal.Peers) != 0 {
		t.Fatal("isolamento violado: mallory vê peers")
	}

	// Sinalização: long-poll de A acorda quando B publica endpoints.
	done := make(chan protocol.Netmap, 1)
	go func() {
		var nm2 protocol.Netmap
		e.call("GET", "/v1/device/netmap?wait=20&hash="+nm.Hash, pcA, nil, &nm2)
		done <- nm2
	}()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	if c := e.call("POST", "/v1/device/status", pcB, protocol.EndpointsUpdate{Endpoints: []string{"stun:203.0.113.5:41641", "local:192.168.0.10:41641"}, HomeRelay: "r1"}, nil); c != 204 {
		t.Fatalf("status: %d", c)
	}
	select {
	case nm2 := <-done:
		if len(nm2.Peers) != 1 || len(nm2.Peers[0].Endpoints) != 2 || nm2.Peers[0].HomeRelay != "r1" {
			t.Fatalf("netmap após sinalização: %+v", nm2.Peers)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("sinalização lenta")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll não acordou")
	}
	if c := e.call("POST", "/v1/device/status", pcB, protocol.EndpointsUpdate{Endpoints: []string{"stun:lixo"}}, nil); c != 400 {
		t.Fatalf("endpoint inválido aceito: %d", c)
	}

	// Revogação: B perde acesso imediatamente e some do netmap de A.
	if c := e.call("POST", "/v1/devices/"+idB+"/revoke", mallory, nil, nil); c != 404 {
		t.Fatalf("mallory revogou dispositivo alheio: %d", c)
	}
	if c := e.call("POST", "/v1/devices/"+idB+"/revoke", bob, nil, nil); c != 204 {
		t.Fatalf("revogar: %d", c)
	}
	if c := e.call("GET", "/v1/device/netmap?wait=0", pcB, nil, nil); c != 401 {
		t.Fatalf("dispositivo revogado ainda acessa: %d", c)
	}
	e.call("GET", "/v1/device/netmap?wait=0", pcA, nil, &nm)
	if len(nm.Peers) != 0 {
		t.Fatal("revogado continua no netmap")
	}
	_ = idA

	// Exclusão exige confirmação e papel owner.
	if c := e.call("DELETE", "/v1/networks/"+net.ID, bob, nil, nil); c != 400 {
		t.Fatalf("exclusão sem confirmação: %d", c)
	}
	if c := e.call("DELETE", "/v1/networks/"+net.ID+"?confirm=true", bob, nil, nil); c != 204 {
		t.Fatalf("exclusão: %d", c)
	}
}

func TestLoginSecurity(t *testing.T) {
	e := newEnv(t)
	e.user("ana@exemplo.com")
	var tr protocol.TokenResponse
	if c := e.call("POST", "/v1/auth/login", "", protocol.LoginRequest{Email: "ana@exemplo.com", Password: "errada-errada"}, nil); c != 401 {
		t.Fatalf("senha errada: %d", c)
	}
	if c := e.call("POST", "/v1/auth/login", "", protocol.LoginRequest{Email: "naoexiste@exemplo.com", Password: "x"}, nil); c != 401 {
		t.Fatalf("usuário inexistente: %d", c)
	}
	if c := e.call("POST", "/v1/auth/login", "", protocol.LoginRequest{Email: "ANA@exemplo.com", Password: "senha-bem-forte"}, &tr); c != 200 {
		t.Fatalf("login: %d", c)
	}
	bearer := "Bearer " + tr.AccessToken

	// MFA
	var setup protocol.MFASetupResponse
	e.call("POST", "/v1/me/mfa/setup", bearer, nil, &setup)
	if c := e.call("POST", "/v1/me/mfa/enable", bearer, protocol.MFAConfirmRequest{Code: auth.TOTPCode(setup.Secret, time.Now())}, nil); c != 204 {
		t.Fatalf("ativar MFA: %d", c)
	}
	if c := e.call("POST", "/v1/auth/login", "", protocol.LoginRequest{Email: "ana@exemplo.com", Password: "senha-bem-forte"}, nil); c != 401 {
		t.Fatalf("login sem TOTP: %d", c)
	}
	// código da janela seguinte (o atual já foi consumido na ativação)
	code := auth.TOTPCode(setup.Secret, time.Now().Add(30*time.Second))
	if c := e.call("POST", "/v1/auth/login", "", protocol.LoginRequest{Email: "ana@exemplo.com", Password: "senha-bem-forte", TOTP: code}, &tr); c != 200 {
		t.Fatalf("login com TOTP: %d", c)
	}
	if c := e.call("POST", "/v1/auth/login", "", protocol.LoginRequest{Email: "ana@exemplo.com", Password: "senha-bem-forte", TOTP: code}, nil); c != 401 {
		t.Fatalf("replay de TOTP aceito: %d", c)
	}

	// Refresh com rotação e detecção de reuso.
	var tr2 protocol.TokenResponse
	if c := e.call("POST", "/v1/auth/refresh", "", protocol.RefreshRequest{RefreshToken: tr.RefreshToken}, &tr2); c != 200 {
		t.Fatalf("refresh: %d", c)
	}
	if c := e.call("POST", "/v1/auth/refresh", "", protocol.RefreshRequest{RefreshToken: tr.RefreshToken}, nil); c != 401 {
		t.Fatalf("reuso de refresh aceito: %d", c)
	}
	if c := e.call("GET", "/v1/me", "Bearer "+tr2.AccessToken, nil, nil); c != 401 {
		t.Fatalf("sessão deveria ter sido revogada após reuso: %d", c)
	}

	// Força bruta: rate limit por conta.
	limited := false
	for i := 0; i < 15; i++ {
		if e.call("POST", "/v1/auth/login", "", protocol.LoginRequest{Email: "ana@exemplo.com", Password: fmt.Sprint("x", i)}, nil) == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("rate limit de login não atuou")
	}
}

func TestPasswordNotLeaked(t *testing.T) {
	e := newEnv(t)
	admin := e.user("root@exemplo.com")
	req, _ := http.NewRequest("GET", e.ts.URL+"/v1/admin/users", nil)
	req.Header.Set("Authorization", admin)
	resp, _ := http.DefaultClient.Do(req)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if bytes.Contains(b, []byte("argon2")) || bytes.Contains(b, []byte("password")) || bytes.Contains(b, []byte("mfa_secret")) {
		t.Fatalf("dados sensíveis expostos: %s", b)
	}
}
