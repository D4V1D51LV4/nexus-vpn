package protocol

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestKeyRoundTrip(t *testing.T) {
	priv, err := NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	k, err := ParseKey(pub.String())
	if err != nil || k != pub {
		t.Fatalf("round trip falhou: %v", err)
	}
	if _, err := ParseKey("curta"); err == nil {
		t.Fatal("esperava erro para chave inválida")
	}
	h, _ := ParseHexKey(pub.Hex())
	if h != pub {
		t.Fatal("hex round trip falhou")
	}
}

func TestDeviceToken(t *testing.T) {
	secret := []byte("segredo-de-teste-0123456789abcdef")
	priv, _ := NewPrivateKey()
	pub := priv.Public()
	now := time.Now()
	tok := SignDeviceToken(secret, pub, now.Add(time.Minute))
	k, err := VerifyDeviceToken(secret, tok, now)
	if err != nil || k != pub {
		t.Fatalf("token válido rejeitado: %v", err)
	}
	if _, err := VerifyDeviceToken(secret, tok, now.Add(2*time.Minute)); err != ErrTokenExpired {
		t.Fatalf("esperava expirado, veio %v", err)
	}
	tok[5] ^= 1
	if _, err := VerifyDeviceToken(secret, tok, now); err != ErrTokenInvalid {
		t.Fatalf("token adulterado aceito: %v", err)
	}
	if _, err := VerifyDeviceToken([]byte("outro"), SignDeviceToken(secret, pub, now.Add(time.Minute)), now); err == nil {
		t.Fatal("segredo errado aceito")
	}
}

func TestPairToken(t *testing.T) {
	secret := []byte("segredo")
	a, _ := NewPrivateKey()
	b, _ := NewPrivateKey()
	now := time.Now()
	tok := SignPairToken(secret, a.Public(), b.Public(), now.Add(time.Minute))
	src, dst, _, err := VerifyPairToken(secret, tok, now)
	if err != nil || src != a.Public() || dst != b.Public() {
		t.Fatalf("par inválido: %v", err)
	}
	tok[40] ^= 0xff // troca o destino
	if _, _, _, err := VerifyPairToken(secret, tok, now); err == nil {
		t.Fatal("token de par adulterado aceito")
	}
}

func TestDiscoSealOpen(t *testing.T) {
	a, _ := NewPrivateKey()
	b, _ := NewPrivateKey()
	m := DiscoMessage{Type: DiscoPong, Observed: netip.MustParseAddrPort("203.0.113.7:41641")}
	copy(m.TxID[:], "123456789012")
	pkt := SealDisco(a, a.Public(), b.Public(), m)
	if !IsDiscoPacket(pkt) {
		t.Fatal("não reconhecido como disco")
	}
	sender, _ := DiscoSender(pkt)
	if sender != a.Public() {
		t.Fatal("remetente errado")
	}
	got, err := OpenDisco(b, sender, pkt)
	if err != nil || got != m {
		t.Fatalf("decifragem falhou: %v %+v", err, got)
	}
	pkt[len(pkt)-1] ^= 1
	if _, err := OpenDisco(b, sender, pkt); err == nil {
		t.Fatal("disco adulterado aceito")
	}
	c, _ := NewPrivateKey()
	if _, err := OpenDisco(c, sender, SealDisco(a, a.Public(), b.Public(), m)); err == nil {
		t.Fatal("terceiro conseguiu decifrar")
	}
}

func TestSTUN(t *testing.T) {
	for _, s := range []string{"198.51.100.9:3478", "[2001:db8::5]:6000"} {
		tx := NewSTUNTxID()
		req := STUNBindingRequest(tx)
		if !IsSTUNPacket(req) {
			t.Fatal("requisição não reconhecida")
		}
		gtx, err := ParseSTUNRequest(req)
		if err != nil || gtx != tx {
			t.Fatal("parse da requisição falhou")
		}
		ap := netip.MustParseAddrPort(s)
		resp := STUNBindingResponse(tx, ap)
		rtx, got, err := ParseSTUNResponse(resp)
		if err != nil || rtx != tx || got != ap {
			t.Fatalf("%s: resposta errada %v %v", s, got, err)
		}
	}
	if _, err := ParseSTUNRequest([]byte("lixo")); err == nil {
		t.Fatal("lixo aceito")
	}
}

func TestPacketClassification(t *testing.T) {
	wg := []byte{1, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}
	if IsSTUNPacket(wg) || IsRelayPacket(wg) || IsDiscoPacket(wg) {
		t.Fatal("pacote WireGuard classificado errado")
	}
	r := RelayHeader(nil, RelayPing)
	if !IsRelayPacket(r) || !bytes.HasPrefix(r, []byte("NXR1")) {
		t.Fatal("relay não reconhecido")
	}
}
