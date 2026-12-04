// nexus-relay: Relay UDP + STUN. Pode haver vários, em regiões diferentes.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nexusvpn/services/relay"
)

var Version = "1.0.0-dev"

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func secret(log *slog.Logger) []byte {
	s := os.Getenv("NEXUS_RELAY_SECRET")
	if f := os.Getenv("NEXUS_RELAY_SECRET_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err == nil {
			s = strings.TrimSpace(string(b))
		}
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) >= 32 {
		return b
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) >= 32 {
		return b
	}
	log.Error("NEXUS_RELAY_SECRET ausente ou curto (mín. 32 bytes em hex/base64; gere com: openssl rand -hex 32)")
	os.Exit(1)
	return nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	maxClients, _ := strconv.Atoi(env("RELAY_MAX_CLIENTS", "10000"))
	mbps, _ := strconv.ParseFloat(env("RELAY_RATE_MBPS", "20"), 64)
	srv := relay.New(relay.Config{Secret: secret(log), MaxClients: maxClients, RateBytes: mbps * 1e6 / 8}, log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rl, err := net.ListenPacket("udp", env("RELAY_LISTEN", ":3479"))
	if err != nil {
		log.Error("relay", "err", err)
		os.Exit(1)
	}
	sl, err := net.ListenPacket("udp", env("STUN_LISTEN", ":3478"))
	if err != nil {
		log.Error("stun", "err", err)
		os.Exit(1)
	}
	go func() {
		if err := srv.ServeSTUN(ctx, sl); err != nil {
			log.Error("stun", "err", err)
		}
	}()
	admin := &http.Server{Addr: env("RELAY_ADMIN_LISTEN", "127.0.0.1:9090"), Handler: srv.AdminHandler(), ReadHeaderTimeout: 5 * time.Second}
	go admin.ListenAndServe()
	go func() { <-ctx.Done(); admin.Close() }()
	log.Info("nexus-relay iniciado", "relay", rl.LocalAddr().String(), "stun", sl.LocalAddr().String(), "admin", admin.Addr, "version", Version)
	if err := srv.Serve(ctx, rl); err != nil {
		log.Error("relay", "err", err)
		os.Exit(1)
	}
	log.Info("encerrado")
}
