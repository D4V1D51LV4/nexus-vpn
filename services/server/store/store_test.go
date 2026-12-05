package store

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"nexusvpn/database"
	"nexusvpn/services/server/auth"
	"nexusvpn/shared/protocol"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	db, dialect, err := database.Open("sqlite:" + t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db, dialect)
}

func mkDevice(t *testing.T, s *Store, userID, name string) *DeviceRow {
	t.Helper()
	k, _ := protocol.NewPrivateKey()
	dk, _ := protocol.NewPrivateKey()
	d, err := s.CreateDevice(context.Background(), userID, protocol.DeviceRegisterRequest{Name: name, OS: "windows", WGPublicKey: k.Public(), DiscoPublicKey: dk.Public()}, auth.HashToken(auth.NewToken("nxd_")))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCIDR(t *testing.T) {
	for _, ok := range []string{"10.10.0.0/24", "192.168.50.0/24", "172.20.0.0/16", "100.64.1.0/28"} {
		if _, err := ValidateCIDR(ok); err != nil {
			t.Errorf("%s deveria ser aceito: %v", ok, err)
		}
	}
	for _, bad := range []string{"8.8.8.0/24", "10.10.0.5/24", "10.0.0.0/8", "10.0.0.0/30", "fd00::/64", "lixo"} {
		if _, err := ValidateCIDR(bad); err == nil {
			t.Errorf("%s deveria ser recusado", bad)
		}
	}
	f, l := HostRange(netip.MustParsePrefix("10.10.0.0/24"))
	if f.String() != "10.10.0.2" || l.String() != "10.10.0.254" {
		t.Fatalf("faixa errada %s-%s", f, l)
	}
}

func TestNetworksAndIPAllocation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	u, err := s.CreateUser(ctx, "Dono@Exemplo.com", "Dono", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, "dono@exemplo.com", "x", "h", false); err != ErrConflict {
		t.Fatalf("e-mail duplicado deveria falhar: %v", err)
	}
	n1, err := s.CreateNetwork(ctx, u.ID, protocol.NetworkCreateRequest{Name: "EMPRESA"})
	if err != nil {
		t.Fatal(err)
	}
	n2, _ := s.CreateNetwork(ctx, u.ID, protocol.NetworkCreateRequest{Name: "LAB"})
	if n1.CIDR != "10.10.0.0/24" || n2.CIDR != "10.20.0.0/24" {
		t.Fatalf("sub-redes inesperadas: %s %s", n1.CIDR, n2.CIDR)
	}
	if _, err := s.CreateNetwork(ctx, u.ID, protocol.NetworkCreateRequest{Name: "X", CIDR: "10.10.0.0/25"}); err != ErrOverlap {
		t.Fatalf("sobreposição deveria falhar: %v", err)
	}
	if s.UserRole(ctx, n1.ID, u.ID) != "owner" {
		t.Fatal("criador deveria ser owner")
	}

	// Ingressos concorrentes não podem gerar IP duplicado.
	var wg sync.WaitGroup
	ips := make(chan string, 20)
	for i := 0; i < 20; i++ {
		d := mkDevice(t, s, u.ID, "dev")
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			ip, err := s.JoinNetwork(ctx, n1.ID, id, u.ID, "active")
			if err != nil {
				t.Error(err)
			}
			ips <- ip
		}(d.ID)
	}
	wg.Wait()
	close(ips)
	seen := map[string]bool{}
	for ip := range ips {
		if seen[ip] {
			t.Fatalf("IP duplicado: %s", ip)
		}
		seen[ip] = true
	}
	if !seen["10.10.0.2"] || !seen["10.10.0.21"] || len(seen) != 20 {
		t.Fatalf("alocação inesperada: %v", seen)
	}
}

func TestNetmapIsolation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	u, _ := s.CreateUser(ctx, "a@x.com", "A", "h", false)
	na, _ := s.CreateNetwork(ctx, u.ID, protocol.NetworkCreateRequest{Name: "A"})
	nb, _ := s.CreateNetwork(ctx, u.ID, protocol.NetworkCreateRequest{Name: "B"})
	d1, d2, d3 := mkDevice(t, s, u.ID, "d1"), mkDevice(t, s, u.ID, "d2"), mkDevice(t, s, u.ID, "d3")
	s.JoinNetwork(ctx, na.ID, d1.ID, u.ID, "active")
	s.JoinNetwork(ctx, na.ID, d2.ID, u.ID, "active")
	s.JoinNetwork(ctx, nb.ID, d3.ID, u.ID, "active")
	_, peers, err := s.NetmapData(ctx, d1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].ID != d2.ID {
		t.Fatalf("d1 deveria ver só d2: %+v", peers)
	}
	// bloqueio de membro remove do netmap
	s.SetMemberStatus(ctx, na.ID, d2.ID, "blocked")
	_, peers, _ = s.NetmapData(ctx, d1.ID)
	if len(peers) != 0 {
		t.Fatal("membro bloqueado ainda aparece")
	}
	s.SetMemberStatus(ctx, na.ID, d2.ID, "active")
	// revogação
	s.RevokeDevice(ctx, d2.ID)
	_, peers, _ = s.NetmapData(ctx, d1.ID)
	if len(peers) != 0 {
		t.Fatal("dispositivo revogado ainda aparece")
	}
}

func TestInviteUse(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	u, _ := s.CreateUser(ctx, "a@x.com", "A", "h", false)
	n, _ := s.CreateNetwork(ctx, u.ID, protocol.NetworkCreateRequest{Name: "A"})
	code := auth.NewInviteCode()
	if _, err := s.CreateInvite(ctx, n.ID, u.ID, auth.HashToken(code), code[:9], 2, time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if nid, _, err := s.UseInvite(ctx, auth.HashToken(code)); err != nil || nid != n.ID {
			t.Fatalf("uso %d falhou: %v", i, err)
		}
	}
	if _, _, err := s.UseInvite(ctx, auth.HashToken(code)); err != ErrInvite {
		t.Fatal("convite esgotado aceito")
	}
	exp := auth.NewInviteCode()
	s.CreateInvite(ctx, n.ID, u.ID, auth.HashToken(exp), "x", 0, time.Now().Add(-time.Second), false)
	if _, _, err := s.UseInvite(ctx, auth.HashToken(exp)); err != ErrInvite {
		t.Fatal("convite expirado aceito")
	}
}

func TestRefreshReuseRevokes(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	u, _ := s.CreateUser(ctx, "a@x.com", "A", "h", false)
	r1 := auth.NewToken("r")
	s.CreateSession(ctx, u.ID, auth.HashToken("a1"), auth.HashToken(r1), time.Now().Add(time.Minute), time.Now().Add(time.Hour), "", "")
	r2 := auth.NewToken("r")
	if _, err := s.RotateRefresh(ctx, auth.HashToken(r1), auth.HashToken("a2"), auth.HashToken(r2), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateRefresh(ctx, auth.HashToken(r1), auth.HashToken("a3"), auth.HashToken("r3"), time.Now().Add(time.Minute)); err != ErrReuse {
		t.Fatalf("reuso deveria ser detectado: %v", err)
	}
	if _, _, err := s.SessionByAccess(ctx, auth.HashToken("a2")); err == nil {
		t.Fatal("sessão deveria estar revogada após reuso")
	}
}

func TestAuditList(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	s.Audit(ctx, "", "user.login", "alvo-1", "ok", "10.0.0.1")
	s.Audit(ctx, "", "network.create", "alvo-2", "", "10.0.0.2")
	l, err := s.ListAudit(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 2 || l[0].Action != "network.create" || l[0].ID == "" {
		t.Fatalf("auditoria: %+v", l)
	}
	if l, _ := s.ListAudit(ctx, 10, 1); len(l) != 1 {
		t.Fatalf("offset: %d", len(l))
	}
}
