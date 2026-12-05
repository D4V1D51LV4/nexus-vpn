package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestSignedUpdateFlow(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	pkg := []byte("instalador de teste")
	sum := sha256.Sum256(pkg)
	rel := Release{Version: "1.2.0", Notes: "teste", Packages: map[string]Package{}}
	var manifest Manifest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/update":
			json.NewEncoder(w).Encode(manifest)
		case "/pkg/setup.exe":
			w.Write(pkg)
		}
	}))
	defer srv.Close()
	rel.Packages[Platform()] = Package{URL: srv.URL + "/pkg/setup.exe", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(pkg))}
	PublicKey = base64.StdEncoding.EncodeToString(pub)
	defer func() { PublicKey = "" }()

	// assinatura válida
	manifest, _ = Sign(rel, priv)
	got, avail, err := Check(context.Background(), srv.URL, "1.0.0")
	if err != nil || !avail || got.Version != "1.2.0" {
		t.Fatalf("check: %v %v %+v", err, avail, got)
	}
	if _, avail, _ := Check(context.Background(), srv.URL, "1.2.0"); avail {
		t.Fatal("mesma versão não deveria ser oferecida")
	}
	dir := t.TempDir()
	path, err := Download(context.Background(), got.Packages[Platform()], dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != string(pkg) {
		t.Fatal("conteúdo")
	}
	// hash adulterado
	bad := got.Packages[Platform()]
	bad.SHA256 = hex.EncodeToString(make([]byte, 32))
	if _, err := Download(context.Background(), bad, dir); err == nil {
		t.Fatal("hash errado aceito")
	}
	// assinatura de outra chave
	manifest, _ = Sign(rel, otherPriv)
	if _, _, err := Check(context.Background(), srv.URL, "1.0.0"); err == nil {
		t.Fatal("assinatura de chave errada aceita")
	}
	// payload adulterado
	manifest, _ = Sign(rel, priv)
	rel.Version = "9.9.9"
	b, _ := json.Marshal(rel)
	manifest.Payload = base64.StdEncoding.EncodeToString(b)
	if _, _, err := Check(context.Background(), srv.URL, "1.0.0"); err == nil {
		t.Fatal("payload adulterado aceito")
	}
	// sem chave pública embutida
	PublicKey = ""
	if _, _, err := Check(context.Background(), srv.URL, "1.0.0"); err == nil {
		t.Fatal("deveria exigir chave pública")
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"1.0.1", "1.0.0", true}, {"1.0.0", "1.0.0", false}, {"v2.0.0", "1.9.9", true}, {"1.0.0", "1.0.0-dev", false}, {"0.9.0", "1.0.0", false}, {"1.10.0", "1.9.0", true}} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%s,%s)", c.a, c.b)
		}
	}
}
