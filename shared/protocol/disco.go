package protocol

import (
	"crypto/rand"
	"errors"
	"net/netip"

	"golang.org/x/crypto/nacl/box"
)

// Disco: pings cifrados para descoberta de caminho direto — ver NETWORK_DESIGN.md §4.2.
var DiscoMagic = [4]byte{'N', 'X', 'D', '1'}

const (
	DiscoPing byte = 1
	DiscoPong byte = 2

	discoHdr     = 4 + 32 + 24
	discoPingLen = 1 + 12
	discoPongLen = 1 + 12 + 16 + 2
)

type DiscoMessage struct {
	Type     byte
	TxID     [12]byte
	Observed netip.AddrPort // apenas PONG
}

var ErrDisco = errors.New("mensagem disco inválida")

func IsDiscoPacket(b []byte) bool {
	return len(b) >= discoHdr && b[0] == 'N' && b[1] == 'X' && b[2] == 'D' && b[3] == '1'
}

// SealDisco cifra a mensagem com box(priv, peerPub).
func SealDisco(priv, pub, peerPub Key, m DiscoMessage) []byte {
	pt := make([]byte, 0, discoPongLen)
	pt = append(pt, m.Type)
	pt = append(pt, m.TxID[:]...)
	if m.Type == DiscoPong {
		a := m.Observed.Addr().As16()
		pt = append(pt, a[:]...)
		pt = append(pt, byte(m.Observed.Port()>>8), byte(m.Observed.Port()))
	}
	var nonce [24]byte
	_, _ = rand.Read(nonce[:])
	out := make([]byte, 0, discoHdr+len(pt)+box.Overhead)
	out = append(out, DiscoMagic[:]...)
	out = append(out, pub[:]...)
	out = append(out, nonce[:]...)
	pk, sk := [32]byte(peerPub), [32]byte(priv)
	return box.Seal(out, pt, &nonce, &pk, &sk)
}

// DiscoSender devolve a chave disco do remetente sem decifrar.
func DiscoSender(b []byte) (Key, bool) {
	var k Key
	if !IsDiscoPacket(b) {
		return k, false
	}
	copy(k[:], b[4:36])
	return k, true
}

// OpenDisco decifra uma mensagem de senderPub.
func OpenDisco(priv, senderPub Key, b []byte) (DiscoMessage, error) {
	var m DiscoMessage
	if !IsDiscoPacket(b) {
		return m, ErrDisco
	}
	var nonce [24]byte
	copy(nonce[:], b[36:60])
	pk, sk := [32]byte(senderPub), [32]byte(priv)
	pt, ok := box.Open(nil, b[discoHdr:], &nonce, &pk, &sk)
	if !ok || len(pt) < discoPingLen {
		return m, ErrDisco
	}
	m.Type = pt[0]
	copy(m.TxID[:], pt[1:13])
	switch m.Type {
	case DiscoPing:
	case DiscoPong:
		if len(pt) != discoPongLen {
			return m, ErrDisco
		}
		ip := netip.AddrFrom16([16]byte(pt[13:29])).Unmap()
		m.Observed = netip.AddrPortFrom(ip, uint16(pt[29])<<8|uint16(pt[30]))
	default:
		return m, ErrDisco
	}
	return m, nil
}
