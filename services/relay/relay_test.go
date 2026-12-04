package relay

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"nexusvpn/shared/protocol"
)

var secret = []byte("segredo-compartilhado-de-teste-32b")

type tclient struct {
	t    *testing.T
	conn *net.UDPConn
	key  protocol.Key
	srv  *net.UDPAddr
}

func startRelay(t *testing.T, cfg Config) (*Server, *net.UDPAddr) {
	cfg.Secret = secret
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx, pc)
	return s, pc.LocalAddr().(*net.UDPAddr)
}

func newClient(t *testing.T, srv *net.UDPAddr) *tclient {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	k, _ := protocol.NewPrivateKey()
	return &tclient{t: t, conn: c, key: k.Public(), srv: srv}
}

func (c *tclient) send(typ byte, body ...[]byte) {
	b := protocol.RelayHeader(nil, typ)
	for _, x := range body {
		b = append(b, x...)
	}
	c.conn.WriteToUDP(b, c.srv)
}

func (c *tclient) recv() []byte {
	c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := c.conn.ReadFromUDP(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func (c *tclient) auth() {
	c.t.Helper()
	tok := protocol.SignDeviceToken(secret, c.key, time.Now().Add(time.Minute))
	c.send(protocol.RelayAuth, make([]byte, 32), tok)
	ch := c.recv()
	if len(ch) != 5+32 || ch[4] != protocol.RelayChallenge {
		c.t.Fatalf("esperava CHALLENGE, veio %v", ch)
	}
	c.send(protocol.RelayAuth, ch[5:], tok)
	if ok := c.recv(); len(ok) < 5 || ok[4] != protocol.RelayAuthOK {
		c.t.Fatalf("esperava AUTH_OK, veio %v", ok)
	}
}

func (c *tclient) pair(dst protocol.Key) {
	c.t.Helper()
	c.send(protocol.RelayPair, protocol.SignPairToken(secret, c.key, dst, time.Now().Add(time.Minute)))
	if r := c.recv(); len(r) < 5 || r[4] != protocol.RelayPairOK {
		c.t.Fatalf("esperava PAIR_OK, veio %v", r)
	}
}

func TestRelayForwarding(t *testing.T) {
	s, addr := startRelay(t, Config{})
	a, b := newClient(t, addr), newClient(t, addr)
	a.auth()
	b.auth()
	a.pair(b.key)
	payload := []byte("pacote-wireguard-cifrado")
	a.send(protocol.RelaySend, b.key[:], payload)
	got := b.recv()
	if len(got) < protocol.RelayDataHdr || got[4] != protocol.RelayRecv || !bytes.Equal(got[5:37], a.key[:]) || !bytes.Equal(got[37:], payload) {
		t.Fatalf("encaminhamento falhou: %v", got)
	}
	// B não tem token de par para A: envio negado.
	b.send(protocol.RelaySend, a.key[:], payload)
	if r := b.recv(); len(r) != 6 || r[4] != protocol.RelayError || r[5] != protocol.RelayErrPairDenied {
		t.Fatalf("esperava PAIR_DENIED, veio %v", r)
	}
	if s.Stats().Clients != 2 || s.Stats().RxBytes != uint64(len(payload)) {
		t.Fatalf("estatísticas inesperadas %+v", s.Stats())
	}
}

func TestRelayRejectsForgery(t *testing.T) {
	_, addr := startRelay(t, Config{})
	a, b, evil := newClient(t, addr), newClient(t, addr), newClient(t, addr)
	a.auth()
	b.auth()
	// sem autenticação
	evil.send(protocol.RelaySend, b.key[:], []byte("x"))
	if r := evil.recv(); len(r) != 6 || r[5] != protocol.RelayErrUnauthenticated {
		t.Fatalf("envio sem auth deveria falhar: %v", r)
	}
	// token assinado com segredo errado
	bad := protocol.SignDeviceToken([]byte("outro-segredo"), evil.key, time.Now().Add(time.Minute))
	evil.send(protocol.RelayAuth, make([]byte, 32), bad)
	ch := evil.recv()
	evil.send(protocol.RelayAuth, ch[5:], bad)
	if r := evil.recv(); len(r) != 6 || r[5] != protocol.RelayErrBadToken {
		t.Fatalf("token falso aceito: %v", r)
	}
	// evil autentica-se legitimamente mas usa token de par de A (src diferente)
	evil.auth()
	evil.send(protocol.RelayPair, protocol.SignPairToken(secret, a.key, b.key, time.Now().Add(time.Minute)))
	if r := evil.recv(); len(r) != 6 || r[5] != protocol.RelayErrUnauthenticated {
		t.Fatalf("token de par alheio aceito: %v", r)
	}
	// cookie forjado/ausente nunca gera resposta maior que a requisição
	evil.send(protocol.RelayAuth, make([]byte, 10))
	if r := evil.recv(); r != nil {
		t.Fatalf("pacote curto gerou resposta: %v", r)
	}
}

func TestRelayRateLimit(t *testing.T) {
	s, addr := startRelay(t, Config{RateBytes: 1000, BurstBytes: 2000})
	a, b := newClient(t, addr), newClient(t, addr)
	a.auth()
	b.auth()
	a.pair(b.key)
	for i := 0; i < 20; i++ {
		a.send(protocol.RelaySend, b.key[:], make([]byte, 500))
	}
	time.Sleep(300 * time.Millisecond)
	if st := s.Stats(); st.DropRate == 0 || st.RxBytes > 2600 {
		t.Fatalf("limite de banda não aplicado: %+v", st)
	}
}

func TestRelayExpiry(t *testing.T) {
	s, addr := startRelay(t, Config{IdleTimeout: time.Second})
	a := newClient(t, addr)
	a.auth()
	s.now = func() time.Time { return time.Now().Add(5 * time.Second) }
	s.expire()
	if s.Stats().Clients != 0 {
		t.Fatal("cliente ocioso não expirou")
	}
}

func TestSTUNOnRelayPort(t *testing.T) {
	_, addr := startRelay(t, Config{})
	c := newClient(t, addr)
	tx := protocol.NewSTUNTxID()
	c.conn.WriteToUDP(protocol.STUNBindingRequest(tx), addr)
	r := c.recv()
	gtx, ap, err := protocol.ParseSTUNResponse(r)
	if err != nil || gtx != tx || ap.Port() != uint16(c.conn.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatalf("STUN falhou: %v %v", ap, err)
	}
}
