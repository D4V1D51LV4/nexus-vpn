package api

import (
	"strings"
	"testing"

	"nexusvpn/shared/protocol"
)

// TestAuthorizationBoundaries cobre acesso indevido entre usuários, papéis e tipos de token.
func TestAuthorizationBoundaries(t *testing.T) {
	e := newEnv(t)
	a := e.user("dono@ex.com") // primeiro usuário: administrador
	b := e.user("outro@ex.com")
	c := e.user("intruso@ex.com")
	aDev, aDevID := e.device(a, "pc-dono")
	bDev, bDevID := e.device(b, "pc-outro")

	var n protocol.Network
	if code := e.call("POST", "/v1/networks", a, protocol.NetworkCreateRequest{Name: "EMPRESA"}, &n); code != 201 {
		t.Fatalf("criar rede: %d", code)
	}
	var jr protocol.JoinResponse
	if code := e.call("POST", "/v1/device/join", aDev, protocol.JoinRequest{Code: e.invite(a, n.ID)}, &jr); code != 200 {
		t.Fatalf("dono entra: %d", code)
	}
	// convite de uso único: segundo uso falha
	var once protocol.Invite
	e.call("POST", "/v1/networks/"+n.ID+"/invites", a, protocol.InviteCreateRequest{MaxUses: 1, ExpiresInHours: 1}, &once)
	if code := e.call("POST", "/v1/device/join", bDev, protocol.JoinRequest{Code: once.Code}, nil); code != 200 {
		t.Fatalf("membro entra: %d", code)
	}
	cDev, cDevID := e.device(c, "pc-intruso")
	if code := e.call("POST", "/v1/device/join", cDev, protocol.JoinRequest{Code: once.Code}, nil); code < 400 {
		t.Fatalf("convite de uso único reutilizado: %d", code)
	}

	deny := func(what string, code int) {
		t.Helper()
		if code < 400 {
			t.Errorf("%s: esperado negar, veio %d", what, code)
		}
	}
	base := "/v1/networks/" + n.ID
	// usuário de fora da rede: nem sabe que ela existe
	for _, r := range []struct{ m, p string }{{"GET", base}, {"GET", base + "/members"}, {"GET", base + "/invites"}, {"POST", base + "/invites"}, {"PATCH", base}, {"DELETE", base + "?confirm=true"}} {
		var body any
		if r.m == "PATCH" || r.m == "POST" {
			body = map[string]any{"name": "x"}
		}
		if code := e.call(r.m, r.p, c, body, nil); code != 404 {
			t.Errorf("intruso %s %s: esperado 404, veio %d", r.m, r.p, code)
		}
	}
	// membro comum: vê a rede, mas não administra
	if code := e.call("GET", base, b, nil, nil); code != 200 {
		t.Errorf("membro deveria ver a rede: %d", code)
	}
	deny("membro cria convite", e.call("POST", base+"/invites", b, protocol.InviteCreateRequest{ExpiresInHours: 1}, nil))
	st := "blocked"
	deny("membro bloqueia o dono", e.call("PATCH", base+"/members/"+aDevID, b, protocol.MemberUpdateRequest{Status: &st}, nil))
	deny("membro exclui rede", e.call("DELETE", base+"?confirm=true", b, nil, nil))
	name := "hack"
	deny("membro renomeia rede", e.call("PATCH", base, b, protocol.NetworkUpdateRequest{Name: &name}, nil))
	// dispositivos de outro usuário
	deny("renomear dispositivo alheio", e.call("PATCH", "/v1/devices/"+aDevID, b, protocol.RenameRequest{Name: "x"}, nil))
	deny("revogar dispositivo alheio", e.call("POST", "/v1/devices/"+aDevID+"/revoke", b, nil, nil))
	deny("excluir dispositivo alheio", e.call("DELETE", "/v1/devices/"+aDevID, c, nil, nil))
	// administração exige is_admin
	for _, p := range []string{"/v1/admin/stats", "/v1/admin/users", "/v1/admin/devices", "/v1/admin/audit", "/v1/admin/sessions"} {
		if code := e.call("GET", p, b, nil, nil); code != 403 {
			t.Errorf("não-admin em %s: %d", p, code)
		}
	}
	if code := e.call("GET", "/v1/admin/stats", a, nil, nil); code != 200 {
		t.Errorf("admin em stats: %d", code)
	}
	// tipos de token não se misturam
	if code := e.call("GET", "/v1/networks", bDev, nil, nil); code != 401 {
		t.Errorf("token de dispositivo na API de usuário: %d", code)
	}
	if code := e.call("GET", "/v1/device/netmap", b, nil, nil); code != 401 {
		t.Errorf("token de usuário na API de dispositivo: %d", code)
	}
	for _, bad := range []string{"Bearer nxa_invalido", "Device nxd_invalido", "Bearer ", "Basic abc", strings.Repeat("A", 5000)} {
		if code := e.call("GET", "/v1/me", bad, nil, nil); code != 401 {
			t.Errorf("token inválido %.20q: %d", bad, code)
		}
	}
	// exclusão exige confirmação explícita
	if code := e.call("DELETE", base, a, nil, nil); code != 400 {
		t.Errorf("excluir sem confirm=true: %d", code)
	}
	// netmap do membro não contém o intruso e o dispositivo do membro não vê redes alheias
	var nm protocol.Netmap
	if code := e.call("GET", "/v1/device/netmap", bDev, nil, &nm); code != 200 {
		t.Fatalf("netmap: %d", code)
	}
	for _, p := range nm.Peers {
		if p.DeviceID == cDevID {
			t.Error("netmap vazou dispositivo de fora da rede")
		}
	}
	// revogação: dispositivo revogado perde o acesso imediatamente
	if code := e.call("POST", "/v1/devices/"+bDevID+"/revoke", b, nil, nil); code >= 300 {
		t.Fatalf("revogar próprio: %d", code)
	}
	if code := e.call("GET", "/v1/device/netmap", bDev, nil, nil); code < 400 {
		t.Errorf("dispositivo revogado ainda acessa netmap: %d", code)
	}
}

// TestInputLimits: corpo grande e JSON malformado são recusados sem erro interno.
func TestInputLimits(t *testing.T) {
	e := newEnv(t)
	a := e.user("dono@ex.com")
	big := strings.Repeat("x", 3<<20)
	if code := e.call("POST", "/v1/networks", a, map[string]string{"name": big}, nil); code < 400 || code >= 500 {
		t.Errorf("corpo de 3 MB: %d", code)
	}
	if code := e.call("POST", "/v1/networks", a, map[string]string{"name": "x", "cidr": "8.8.8.0/24"}, nil); code != 400 {
		t.Errorf("CIDR público aceito: %d", code)
	}
	var n protocol.Network
	if code := e.call("POST", "/v1/networks", a, protocol.NetworkCreateRequest{Name: "'; DROP TABLE users; --"}, &n); code != 201 || n.Name != "'; DROP TABLE users; --" {
		t.Errorf("nome com aspas deveria ser guardado literalmente: %d %q", code, n.Name)
	}
	if code := e.call("GET", "/v1/me", a, nil, nil); code != 200 {
		t.Errorf("banco íntegro após nome malicioso: %d", code)
	}
}
