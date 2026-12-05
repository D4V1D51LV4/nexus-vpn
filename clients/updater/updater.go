// Package updater implementa a atualização segura do cliente.
//
// O servidor publica um manifesto {payload, signature}: payload é o JSON de Release
// (codificado em base64) e signature é a assinatura Ed25519 desse payload, feita
// offline com a chave privada do mantenedor (cmd/nexus-sign). O cliente só confia na
// chave pública embutida na compilação (-ldflags "-X nexusvpn/clients/updater.PublicKey=…");
// sem ela a atualização automática fica desabilitada. Depois da assinatura, o pacote
// baixado é conferido por tamanho e SHA-256 antes de ser executado.
package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// PublicKey é a chave pública Ed25519 (base64) que assina os manifestos.
var PublicKey = ""

// Manifest é o que o servidor entrega em GET /v1/client/update.
type Manifest struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// Release é o conteúdo assinado.
type Release struct {
	Version   string             `json:"version"`
	Notes     string             `json:"notes"`
	Published time.Time          `json:"published"`
	Packages  map[string]Package `json:"packages"` // chave: "windows-amd64", "android-arm64"…
}

// Package descreve um instalador.
type Package struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Sign gera um manifesto assinado (usado pela ferramenta offline).
func Sign(rel Release, priv ed25519.PrivateKey) (Manifest, error) {
	b, err := json.Marshal(rel)
	if err != nil {
		return Manifest{}, err
	}
	return Manifest{Payload: base64.StdEncoding.EncodeToString(b), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))}, nil
}

// Verify confere a assinatura e devolve o Release.
func Verify(m Manifest, pubB64 string) (Release, error) {
	var rel Release
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return rel, errors.New("atualização automática não configurada nesta compilação (sem chave pública de assinatura)")
	}
	payload, err := base64.StdEncoding.DecodeString(m.Payload)
	if err != nil {
		return rel, errors.New("manifesto inválido")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), payload, sig) {
		return rel, errors.New("assinatura do manifesto de atualização inválida — atualização recusada")
	}
	if err := json.Unmarshal(payload, &rel); err != nil {
		return rel, errors.New("manifesto inválido")
	}
	return rel, nil
}

// Newer diz se a versão a é maior que b (semver simplificado: x.y.z[-sufixo]).
func Newer(a, b string) bool {
	pa, pb := parts(a), parts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parts(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var r [3]int
	for i, s := range strings.SplitN(v, ".", 3) {
		r[i], _ = strconv.Atoi(s)
	}
	return r
}

// Platform identifica o pacote deste binário.
func Platform() string { return runtime.GOOS + "-" + runtime.GOARCH }

// Check consulta o servidor. Devolve o Release e se há versão mais nova para esta plataforma.
func Check(ctx context.Context, serverURL, current string) (Release, bool, error) {
	var rel Release
	if PublicKey == "" {
		return rel, false, errors.New("atualização automática não configurada nesta compilação (sem chave pública de assinatura)")
	}
	if serverURL == "" {
		return rel, false, errors.New("entre na conta primeiro: o manifesto vem do servidor NEXUS")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(serverURL, "/")+"/v1/client/update", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return rel, false, fmt.Errorf("servidor inacessível: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return Release{Version: current}, false, nil
	}
	if resp.StatusCode != 200 {
		return rel, false, fmt.Errorf("servidor respondeu %d", resp.StatusCode)
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return rel, false, errors.New("manifesto ilegível")
	}
	rel, err = Verify(m, PublicKey)
	if err != nil {
		return rel, false, err
	}
	_, has := rel.Packages[Platform()]
	return rel, has && Newer(rel.Version, current), nil
}

// Download baixa o pacote para dir e confere tamanho e SHA-256. Só aceita HTTPS
// (ou loopback, para testes).
func Download(ctx context.Context, p Package, dir string) (string, error) {
	u, err := url.Parse(p.URL)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"))) {
		return "", errors.New("URL do pacote precisa ser HTTPS")
	}
	want, err := hex.DecodeString(p.SHA256)
	if err != nil || len(want) != 32 || p.Size <= 0 {
		return "", errors.New("manifesto sem hash/tamanho válidos")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", p.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download respondeu %d", resp.StatusCode)
	}
	name := filepath.Base(u.Path)
	if name == "" || name == "." || name == "/" {
		name = "nexus-update.bin"
	}
	dst := filepath.Join(dir, name)
	f, err := os.OpenFile(dst+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, p.Size+1))
	f.Close()
	if err == nil && n != p.Size {
		err = fmt.Errorf("tamanho inesperado (%d de %d bytes)", n, p.Size)
	}
	if err == nil && !equal(h.Sum(nil), want) {
		err = errors.New("SHA-256 do pacote não confere — atualização recusada")
	}
	if err != nil {
		os.Remove(dst + ".part")
		return "", err
	}
	os.Remove(dst)
	return dst, os.Rename(dst+".part", dst)
}

func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
