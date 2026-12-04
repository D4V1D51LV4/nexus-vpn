package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("senha-muito-forte-1", DefaultArgon2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$") {
		t.Fatalf("formato inesperado: %s", h)
	}
	if !VerifyPassword("senha-muito-forte-1", h) {
		t.Fatal("senha correta rejeitada")
	}
	if VerifyPassword("senha-errada", h) {
		t.Fatal("senha errada aceita")
	}
	h2, _ := HashPassword("senha-muito-forte-1", DefaultArgon2)
	if h == h2 {
		t.Fatal("sal não é aleatório")
	}
	if VerifyPassword("x", "$argon2id$lixo") {
		t.Fatal("hash malformado aceito")
	}
	if ValidatePassword("curta") == nil {
		t.Fatal("senha curta aceita")
	}
}

func TestInviteCodes(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		c := NewInviteCode()
		if len(c) != 3+4*6 {
			t.Fatalf("tamanho inesperado: %q", c)
		}
		if seen[c] {
			t.Fatal("código repetido")
		}
		seen[c] = true
		if NormalizeInviteCode(strings.ToLower(strings.ReplaceAll(c, "-", ""))) != c {
			t.Fatalf("normalização falhou para %s", c)
		}
	}
	if NormalizeInviteCode("NXS-ABC") != "" {
		t.Fatal("código curto aceito")
	}
}

func TestTOTP(t *testing.T) {
	// Vetor da RFC 6238 (segredo ASCII "12345678901234567890", t=59 → 94287082 → 6 dígitos 287082)
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	now := time.Unix(59, 0)
	if got := TOTPCode(secret, now); got != "287082" {
		t.Fatalf("vetor RFC: got %s", got)
	}
	c, ok := VerifyTOTP(secret, "287082", now, 0)
	if !ok {
		t.Fatal("código válido rejeitado")
	}
	if _, ok := VerifyTOTP(secret, "287082", now, c); ok {
		t.Fatal("replay aceito")
	}
	if _, ok := VerifyTOTP(secret, "000000", now, 0); ok {
		t.Fatal("código errado aceito")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(60, 3)
	n := 0
	for i := 0; i < 10; i++ {
		if l.Allow("ip") {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("esperava 3 permitidos, veio %d", n)
	}
	if !l.Allow("outro-ip") {
		t.Fatal("chaves devem ser independentes")
	}
}

func TestTokens(t *testing.T) {
	a, b := NewToken("nxa_"), NewToken("nxa_")
	if a == b || !strings.HasPrefix(a, "nxa_") || len(a) < 40 {
		t.Fatal("token fraco")
	}
	if HashToken(a) == HashToken(b) || len(HashToken(a)) != 64 {
		t.Fatal("hash de token inesperado")
	}
}
