// Package protocol define os formatos compartilhados entre servidor, relay e clientes.
package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/curve25519"
)

// Key é uma chave Curve25519 de 32 bytes (WireGuard ou disco).
type Key [32]byte

var ErrBadKey = errors.New("chave inválida")

func (k Key) String() string               { return base64.StdEncoding.EncodeToString(k[:]) }
func (k Key) Hex() string                  { return hex.EncodeToString(k[:]) }
func (k Key) IsZero() bool                 { return k == Key{} }
func (k Key) Short() string                { return k.String()[:8] }
func (k Key) MarshalText() ([]byte, error) { return []byte(k.String()), nil }
func (k *Key) UnmarshalText(b []byte) error {
	p, err := ParseKey(string(b))
	if err != nil {
		return err
	}
	*k = p
	return nil
}

// ParseKey aceita base64 padrão (formato WireGuard).
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, ErrBadKey
	}
	copy(k[:], b)
	return k, nil
}

// ParseHexKey aceita hexadecimal (formato UAPI do WireGuard).
func ParseHexKey(s string) (Key, error) {
	var k Key
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, ErrBadKey
	}
	copy(k[:], b)
	return k, nil
}

// NewPrivateKey gera uma chave privada X25519 com clamping.
func NewPrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

// Public calcula a chave pública correspondente.
func (k Key) Public() Key {
	var p Key
	pub, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	copy(p[:], pub)
	return p
}
