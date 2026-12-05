package daemon

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"nexusvpn/clients/core"
)

// Run executa o serviço até ctx terminar. A plataforma é criada por newPlatform.
func Run(ctx context.Context, version, osName string, console io.Writer, newPlatform func(*slog.Logger) core.Platform, newStore func(dir string) core.SecretStore) error {
	dir, err := DataDir()
	if err != nil {
		return err
	}
	logPath := filepath.Join(dir, "logs", "nexus.log")
	lf, err := NewRotatingFile(logPath, 5<<20, 3)
	if err != nil {
		return err
	}
	lf.Mirror = console
	level := slog.LevelInfo
	if os.Getenv("NEXUS_LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(lf, &slog.HandlerOptions{Level: level}))
	log.Info("serviço NEXUS VPN iniciando", "version", version, "data", dir)

	eng, err := core.NewEngine(core.Options{Store: newStore(dir), Platform: newPlatform(log), Log: log, OS: osName, Version: version})
	if err != nil {
		log.Error("estado local", "err", err)
		return err
	}
	l, err := Listen()
	if err != nil {
		log.Error("IPC", "err", err)
		return err
	}
	ipc := &IPCHandler{Engine: eng, LogFile: logPath, Version: version, DataDir: dir}
	hs := &http.Server{Handler: ipc.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go hs.Serve(l)

	if eng.WantConnected() {
		log.Info("reconectando automaticamente (VPN estava ligada)")
		go func() {
			for i := 0; i < 30 && ctx.Err() == nil; i++ {
				if err := eng.Connect(); err == nil {
					return
				} else {
					log.Warn("reconexão automática", "err", err)
				}
				time.Sleep(5 * time.Second)
			}
		}()
	}
	<-ctx.Done()
	log.Info("serviço encerrando")
	sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hs.Shutdown(sh)
	eng.Shutdown()
	return nil
}
