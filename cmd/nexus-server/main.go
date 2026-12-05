// nexus-server: API, autenticação, coordenação, sinalização e painel administrativo.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nexusvpn/admin-web"
	"nexusvpn/database"
	"nexusvpn/services/server/api"
	"nexusvpn/services/server/coord"
	"nexusvpn/services/server/store"
	"nexusvpn/shared/protocol"
)

var Version = "1.0.0-dev"

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// envSecret lê o valor direto ou de um arquivo (<VAR>_FILE, compatível com Docker secrets).
// dbDSN: NEXUS_DB ou NEXUS_DB_FILE (DSN com senha fora da linha de comando).
func dbDSN() string {
	if v := envSecret("NEXUS_DB"); v != "" {
		return v
	}
	return "sqlite:nexus.db"
}

func envSecret(k string) string {
	if f := os.Getenv(k + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return os.Getenv(k)
}

func decodeSecret(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) >= 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) >= 32 {
		return b, nil
	}
	return nil, errors.New("NEXUS_RELAY_SECRET deve ter ao menos 32 bytes em hex ou base64 (gere com: openssl rand -hex 32)")
}

// parseRelays: "id|regiao|host:porta_relay|host:porta_stun|http://admin:9090" separados por vírgula.
func parseRelays(s string) ([]api.RelayTarget, error) {
	var out []api.RelayTarget
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		f := strings.Split(item, "|")
		if len(f) < 4 {
			return nil, fmt.Errorf("relay inválido %q (formato id|regiao|relay|stun|admin_url)", item)
		}
		t := api.RelayTarget{Info: protocol.RelayInfo{ID: f[0], Region: f[1], Addr: f[2], STUNAddr: f[3]}}
		if len(f) > 4 {
			t.AdminURL = strings.TrimRight(f[4], "/")
		}
		out = append(out, t)
	}
	return out, nil
}

func main() {
	promote := flag.String("promote", "", "torna administrador o usuário com este e-mail e sai")
	health := flag.Bool("healthcheck", false, "consulta /healthz local e sai (para o Docker)")
	flag.Parse()
	if *health {
		addr := env("NEXUS_LISTEN", ":8080")
		if strings.HasPrefix(addr, ":") {
			addr = "127.0.0.1" + addr
		}
		c := http.Client{Timeout: 4 * time.Second}
		resp, err := c.Get("http://" + addr + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			os.Exit(1)
		}
		os.Exit(0)
	}

	level := slog.LevelInfo
	if env("NEXUS_LOG_LEVEL", "info") == "debug" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	db, dialect, err := database.Open(dbDSN())
	if err != nil {
		log.Error("banco", "err", err)
		os.Exit(1)
	}
	st := store.New(db, dialect)

	if *promote != "" {
		u, err := st.UserByEmail(context.Background(), *promote)
		if err != nil {
			fmt.Fprintln(os.Stderr, "usuário não encontrado:", *promote)
			os.Exit(1)
		}
		t := true
		if err := st.SetUserFlags(context.Background(), u.ID, nil, &t); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		st.Audit(context.Background(), "", "admin.promote_cli", u.ID, u.Email, "local")
		fmt.Println("administrador:", u.Email)
		return
	}

	var secret []byte
	if s := envSecret("NEXUS_RELAY_SECRET"); s != "" {
		if secret, err = decodeSecret(s); err != nil {
			log.Error("config", "err", err)
			os.Exit(1)
		}
	} else {
		log.Warn("NEXUS_RELAY_SECRET ausente: relays desativados (somente P2P)")
	}
	relays, err := parseRelays(env("NEXUS_RELAYS", ""))
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	infos := make([]protocol.RelayInfo, 0, len(relays))
	for _, r := range relays {
		infos = append(infos, r.Info)
	}
	if len(secret) == 0 {
		infos = nil
	}
	mtu, _ := strconv.Atoi(env("NEXUS_MTU", "1280"))
	if mtu < 1200 || mtu > 1420 {
		mtu = 1280
	}
	hub := coord.NewHub()
	co := &coord.Coordinator{Store: st, Hub: hub, Cfg: coord.Config{
		RelaySecret: secret, Relays: infos, DNSSuffix: env("NEXUS_DNS_SUFFIX", "nexus"), MTU: mtu, CacheTTL: 24 * time.Hour,
	}}
	var manifest []byte
	if p := env("NEXUS_UPDATE_MANIFEST", ""); p != "" {
		manifest, _ = os.ReadFile(p)
	}
	cfg := api.Config{
		PublicURL:      env("NEXUS_PUBLIC_URL", "http://localhost:8080"),
		OpenSignup:     env("NEXUS_OPEN_SIGNUP", "true") == "true",
		BootstrapAdmin: strings.ToLower(env("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "")),
		TrustProxy:     env("NEXUS_TRUST_PROXY", "false") == "true",
		MetricsToken:   envSecret("NEXUS_METRICS_TOKEN"),
		Version:        Version,
		SMTPAddr:       env("NEXUS_SMTP_ADDR", ""),
		SMTPUser:       env("NEXUS_SMTP_USER", ""),
		SMTPPass:       envSecret("NEXUS_SMTP_PASS"),
		SMTPFrom:       env("NEXUS_SMTP_FROM", "nexus@localhost"),
		UpdateManifest: manifest,
		AdminFS:        adminweb.Handler(),
	}
	srv := api.New(st, co, cfg, log)
	srv.Relays = api.NewRelayMonitor(relays)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.Relays.Run(ctx, 30*time.Second)
	go func() { // presença e limpeza
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		n := 0
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if hub.Sweep(now) {
					hub.Bump()
				}
				if n++; n%240 == 0 { // ~1 h
					days, _ := strconv.Atoi(env("NEXUS_AUDIT_RETENTION_DAYS", "180"))
					if err := st.PurgeExpired(ctx, time.Duration(days)*24*time.Hour); err != nil {
						log.Warn("limpeza", "err", err)
					}
				}
			}
		}
	}()

	addr := env("NEXUS_LISTEN", ":8080")
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(sh)
	}()
	log.Info("nexus-server iniciado", "addr", addr, "db", dialect, "relays", len(infos), "version", Version)
	var lerr error
	if cert, key := env("NEXUS_TLS_CERT", ""), env("NEXUS_TLS_KEY", ""); cert != "" {
		lerr = hs.ListenAndServeTLS(cert, key)
	} else {
		lerr = hs.ListenAndServe()
	}
	if lerr != nil && lerr != http.ErrServerClosed {
		log.Error("servidor", "err", lerr)
		os.Exit(1)
	}
	db.Close()
	log.Info("encerrado")
}
