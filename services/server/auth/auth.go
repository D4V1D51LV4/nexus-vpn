// Package auth reúne hash de senhas (Argon2id), tokens opacos, TOTP e rate limiting.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Parâmetros Argon2id (mínimo recomendado pela OWASP: m=19 MiB, t=2, p=1).
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
}

var DefaultArgon2 = Argon2Params{Memory: 19 * 1024, Time: 2, Threads: 1}

var ErrWeakPassword = errors.New("a senha deve ter ao menos 10 caracteres")

func ValidatePassword(p string) error {
	if utf8.RuneCountInString(p) < 10 || len(p) > 256 {
		return ErrWeakPassword
	}
	return nil
}

// HashPassword gera um hash no formato PHC: $argon2id$v=19$m=..,t=..,p=..$salt$hash
func HashPassword(p string, prm Argon2Params) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := argon2.IDKey([]byte(p), salt, prm.Time, prm.Memory, prm.Threads, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, prm.Memory, prm.Time, prm.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(h)), nil
}

func VerifyPassword(p, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var prm Argon2Params
	var threads int
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &prm.Memory, &prm.Time, &threads); err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || threads < 1 || threads > 255 || prm.Memory > 1<<20 {
		return false
	}
	got := argon2.IDKey([]byte(p), salt, prm.Time, prm.Memory, uint8(threads), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// DummyVerify gasta o mesmo tempo de uma verificação (evita enumeração de e-mails por tempo).
var dummyHash, _ = HashPassword("nexus-dummy-password", DefaultArgon2)

func DummyVerify() { VerifyPassword("x", dummyHash) }

// NewToken gera um token opaco de 256 bits (base64url) com prefixo legível.
func NewToken(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// HashToken: só o SHA-256 do token é guardado no banco.
func HashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ---- Convites ----

const inviteAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // sem 0/O/1/I

// NewInviteCode gera 20 símbolos de 32 possibilidades = 100 bits de entropia.
// Formato: NXS-XXXXX-XXXXX-XXXXX-XXXXX
func NewInviteCode() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	var sb strings.Builder
	sb.WriteString("NXS")
	for i, x := range b {
		if i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(inviteAlphabet[int(x)%32]) // 256 é múltiplo de 32: sem viés
	}
	return sb.String()
}

// NormalizeInviteCode aceita minúsculas, espaços e hífens ausentes.
func NormalizeInviteCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.NewReplacer("-", "", " ", "").Replace(s)
	if len(s) == 23 && strings.HasPrefix(s, "NXS") {
		s = s[3:]
	}
	if len(s) != 20 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("NXS")
	for i := 0; i < 20; i++ {
		if !strings.ContainsRune(inviteAlphabet, rune(s[i])) {
			return ""
		}
		if i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// ---- TOTP (RFC 6238, SHA-1, 6 dígitos, 30 s) ----

func NewTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func TOTPURI(issuer, account, secret string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(account), secret, url.QueryEscape(issuer))
}

func totpAt(secret string, counter uint64) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000), nil
}

// TOTPCode devolve o código do instante t (usado em testes e em clientes).
func TOTPCode(secret string, t time.Time) string {
	c, _ := totpAt(secret, uint64(t.Unix()/30))
	return c
}

// VerifyTOTP aceita ±1 janela e recusa contadores já usados (anti-replay).
// Retorna o contador aceito.
func VerifyTOTP(secret, code string, now time.Time, lastCounter uint64) (uint64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	base := uint64(now.Unix() / 30)
	for _, d := range []int64{0, -1, 1} {
		c := uint64(int64(base) + d)
		if c <= lastCounter {
			continue
		}
		want, err := totpAt(secret, c)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return c, true
		}
	}
	return 0, false
}

// ---- Rate limiting (token bucket por chave) ----

type Limiter struct {
	mu      sync.Mutex
	rate    float64 // fichas por segundo
	burst   float64
	buckets map[string]*bucket
	last    time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func NewLimiter(perMinute, burst int) *Limiter {
	return &Limiter{rate: float64(perMinute) / 60, burst: float64(burst), buckets: map[string]*bucket{}}
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.last) > time.Minute { // limpeza periódica
		for k, b := range l.buckets {
			if now.Sub(b.at) > 10*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.last = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, at: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.at).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
