// nexus-sign: ferramenta OFFLINE do mantenedor para assinar manifestos de atualização.
//
//	nexus-sign keygen -out C:\cofre\nexus-update.key      (gera par; imprime a pública)
//	nexus-sign sign -key C:\cofre\nexus-update.key -version 1.1.0 -notes "…" \
//	    -pkg windows-amd64=https://…/NEXUS-VPN_1.1.0_x64-setup.exe=C:\dist\NEXUS-VPN_1.1.0_x64-setup.exe \
//	    -out update.json
//
// A chave privada NUNCA deve ir para o repositório, para o servidor ou para o pacote.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"nexusvpn/clients/updater"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		out := fs.String("out", "", "arquivo da chave privada (fora do repositório)")
		fs.Parse(os.Args[2:])
		if *out == "" {
			usage()
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		check(err)
		_, err = f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n")
		check(err)
		check(f.Close())
		fmt.Println("chave privada gravada em", *out, "(guarde offline; não versione)")
		fmt.Println("chave pública (use em -ldflags \"-X nexusvpn/clients/updater.PublicKey=...\"):")
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		key := fs.String("key", "", "arquivo da chave privada")
		ver := fs.String("version", "", "versão publicada")
		notes := fs.String("notes", "", "notas da versão")
		out := fs.String("out", "update.json", "manifesto de saída")
		var pkgs multi
		fs.Var(&pkgs, "pkg", "plataforma=URL=arquivo-local (repetível)")
		fs.Parse(os.Args[2:])
		if *key == "" || *ver == "" || len(pkgs) == 0 {
			usage()
		}
		raw, err := os.ReadFile(*key)
		check(err)
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			check(fmt.Errorf("chave privada inválida"))
		}
		rel := updater.Release{Version: *ver, Notes: *notes, Published: time.Now().UTC(), Packages: map[string]updater.Package{}}
		for _, p := range pkgs {
			parts := strings.SplitN(p, "=", 3)
			if len(parts) != 3 {
				check(fmt.Errorf("-pkg inválido: %s", p))
			}
			f, err := os.Open(parts[2])
			check(err)
			h := sha256.New()
			n, err := io.Copy(h, f)
			f.Close()
			check(err)
			rel.Packages[parts[0]] = updater.Package{URL: parts[1], SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}
		}
		m, err := updater.Sign(rel, ed25519.NewKeyFromSeed(seed))
		check(err)
		b, _ := json.MarshalIndent(m, "", "  ")
		check(os.WriteFile(*out, b, 0o644))
		fmt.Println("manifesto assinado:", *out, "— configure NEXUS_UPDATE_MANIFEST no servidor")
	default:
		usage()
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "uso: nexus-sign keygen -out ARQ | nexus-sign sign -key ARQ -version X -pkg plat=URL=arquivo [-notes T] [-out update.json]")
	os.Exit(2)
}
