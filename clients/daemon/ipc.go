// Package daemon implementa o serviço local: IPC para a interface, logs e armazenamento.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nexusvpn/clients/core"
	"nexusvpn/clients/updater"
)

// IPCHandler expõe o Engine para a interface gráfica e o nexusctl.
// O transporte (named pipe com ACL no Windows, socket Unix 0660 no Linux) é a fronteira
// de autorização: só usuários locais permitidos conseguem abrir a conexão.
type IPCHandler struct {
	Engine  *core.Engine
	LogFile string
	Version string
	DataDir string // onde os pacotes de atualização são baixados
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	status := 400
	var ae *core.APIError
	if errors.As(err, &ae) {
		status = ae.Status
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func decode(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

// userAPIAllowed restringe o proxy às rotas de que a interface precisa.
func userAPIAllowed(path string) bool {
	for _, p := range []string{"/v1/networks", "/v1/devices", "/v1/me"} {
		if path == p || strings.HasPrefix(path, p+"/") || strings.HasPrefix(path, p+"?") {
			return !strings.Contains(path, "..")
		}
	}
	return false
}

func (h *IPCHandler) Handler() http.Handler {
	mux := http.NewServeMux()
	e := h.Engine
	ok := func(w http.ResponseWriter) { writeJSON(w, 200, map[string]string{"status": "ok"}) }
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, e.Status()) })
	mux.HandleFunc("GET /diagnostics", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, e.Diagnostics()) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var req core.AuthRequest
		if err := decode(r, &req); err != nil {
			fail(w, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		if err := e.Login(ctx, req); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if err := e.Logout(ctx); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /connect", func(w http.ResponseWriter, r *http.Request) {
		if err := e.Connect(); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /disconnect", func(w http.ResponseWriter, r *http.Request) { e.Disconnect(); ok(w) })
	mux.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		if err := decode(r, &req); err != nil {
			fail(w, err)
			return
		}
		jr, err := e.Join(r.Context(), req.Code)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, jr)
	})
	mux.HandleFunc("POST /leave", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			NetworkID string `json:"network_id"`
		}
		if err := decode(r, &req); err != nil {
			fail(w, err)
			return
		}
		if err := e.Leave(r.Context(), req.NetworkID); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("GET /settings", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, e.Settings()) })
	mux.HandleFunc("PUT /settings", func(w http.ResponseWriter, r *http.Request) {
		var s core.Settings
		if err := decode(r, &s); err != nil {
			fail(w, err)
			return
		}
		if err := e.SetSettings(s); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, e.Settings())
	})
	mux.HandleFunc("POST /rotate-keys", func(w http.ResponseWriter, r *http.Request) {
		if err := e.RotateKeys(r.Context()); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /network-changed", func(w http.ResponseWriter, r *http.Request) { e.NetworkChanged(); ok(w) })
	mux.HandleFunc("GET /logs", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		if n <= 0 || n > 5000 {
			n = 300
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(TailFile(h.LogFile, n)))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"version": h.Version})
	})
	// Atualização segura: manifesto assinado (Ed25519) + SHA-256 do pacote
	mux.HandleFunc("GET /update/check", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		rel, avail, err := updater.Check(ctx, e.Status().ServerURL, h.Version)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"available": avail, "current": h.Version, "version": rel.Version, "notes": rel.Notes})
	})
	mux.HandleFunc("POST /update/apply", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
		defer cancel()
		rel, avail, err := updater.Check(ctx, e.Status().ServerURL, h.Version)
		if err != nil {
			fail(w, err)
			return
		}
		if !avail {
			fail(w, errors.New("nenhuma versão mais nova disponível"))
			return
		}
		path, err := updater.Download(ctx, rel.Packages[updater.Platform()], filepath.Join(h.DataDir, "updates"))
		if err != nil {
			fail(w, err)
			return
		}
		if err := launchInstaller(path); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "installing", "version": rel.Version})
	})
	// Proxy autenticado para a API do servidor (redes, convites, dispositivos)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.RequestURI(), "/api")
		if !userAPIAllowed(path) {
			writeJSON(w, 403, map[string]string{"error": "rota não permitida pelo serviço local"})
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		st, b, err := e.UserAPI(ctx, r.Method, path, body)
		if err != nil {
			writeJSON(w, 502, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(st)
		w.Write(b)
	})
	return mux
}
