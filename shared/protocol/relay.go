package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"
)

// Formato do Relay — ver docs/NETWORK_DESIGN.md §5.
var RelayMagic = [4]byte{'N', 'X', 'R', '1'}

const (
	RelayAuth      byte = 0x01
	RelayChallenge byte = 0x02
	RelayAuthOK    byte = 0x03
	RelayPair      byte = 0x04
	RelayPairOK    byte = 0x05
	RelaySend      byte = 0x06
	RelayRecv      byte = 0x07
	RelayPing      byte = 0x08
	RelayPong      byte = 0x09
	RelayError     byte = 0x0A

	RelayHeaderLen = 5                   // magic + tipo
	RelayDataHdr   = RelayHeaderLen + 32 // + chave
)

// Códigos de erro do relay.
const (
	RelayErrUnauthenticated byte = 1
	RelayErrPairDenied      byte = 2
	RelayErrDstOffline      byte = 3
	RelayErrRateLimited     byte = 4
	RelayErrBadToken        byte = 5
)

const (
	tokenVersion   = 1
	DeviceTokenLen = 1 + 32 + 8 + 32
	PairTokenLen   = 1 + 32 + 32 + 8 + 32
	RelayTokenTTL  = 30 * time.Minute
)

var (
	ErrTokenInvalid = errors.New("token de relay inválido")
	ErrTokenExpired = errors.New("token de relay expirado")
)

func IsRelayPacket(b []byte) bool {
	return len(b) >= RelayHeaderLen && b[0] == 'N' && b[1] == 'X' && b[2] == 'R' && b[3] == '1'
}

func RelayHeader(dst []byte, typ byte) []byte {
	dst = append(dst, RelayMagic[:]...)
	return append(dst, typ)
}

func mac(secret []byte, domain string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(domain))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// SignDeviceToken autoriza a chave WG a se registrar no relay até exp.
func SignDeviceToken(secret []byte, wg Key, exp time.Time) []byte {
	b := make([]byte, 0, DeviceTokenLen)
	b = append(b, tokenVersion)
	b = append(b, wg[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(exp.Unix()))
	return append(b, mac(secret, "nexus-relay-device-v1", b)...)
}

func VerifyDeviceToken(secret, tok []byte, now time.Time) (Key, error) {
	var k Key
	if len(tok) != DeviceTokenLen || tok[0] != tokenVersion {
		return k, ErrTokenInvalid
	}
	body := tok[:DeviceTokenLen-32]
	if !hmac.Equal(mac(secret, "nexus-relay-device-v1", body), tok[DeviceTokenLen-32:]) {
		return k, ErrTokenInvalid
	}
	exp := int64(binary.BigEndian.Uint64(body[33:41]))
	if now.Unix() > exp {
		return k, ErrTokenExpired
	}
	copy(k[:], body[1:33])
	return k, nil
}

// SignPairToken autoriza src a enviar para dst via relay até exp.
func SignPairToken(secret []byte, src, dst Key, exp time.Time) []byte {
	b := make([]byte, 0, PairTokenLen)
	b = append(b, tokenVersion)
	b = append(b, src[:]...)
	b = append(b, dst[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(exp.Unix()))
	return append(b, mac(secret, "nexus-relay-pair-v1", b)...)
}

func VerifyPairToken(secret, tok []byte, now time.Time) (src, dst Key, exp time.Time, err error) {
	if len(tok) != PairTokenLen || tok[0] != tokenVersion {
		err = ErrTokenInvalid
		return
	}
	body := tok[:PairTokenLen-32]
	if !hmac.Equal(mac(secret, "nexus-relay-pair-v1", body), tok[PairTokenLen-32:]) {
		err = ErrTokenInvalid
		return
	}
	exp = time.Unix(int64(binary.BigEndian.Uint64(body[65:73])), 0)
	if now.After(exp) {
		err = ErrTokenExpired
		return
	}
	copy(src[:], body[1:33])
	copy(dst[:], body[33:65])
	return
}

func EncodeToken(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func DecodeToken(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// RelayCookie é o desafio de return-routability (janela de 2 minutos).
func RelayCookie(secret []byte, addr string, window int64) []byte {
	var w [8]byte
	binary.BigEndian.PutUint64(w[:], uint64(window))
	return mac(secret, "nexus-relay-cookie-v1", []byte(addr), w[:])
}
