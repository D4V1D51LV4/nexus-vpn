// Package api expõe a API REST do plano de controle.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"sync/atomic"
	"time"

	"nexusvpn/services/server/auth"
	"nexusvpn/services/server/coord"
	"nexusvpn/services/server/store"
	"nexusvpn/shared/protocol"
)

const (
	AccessTTL  = 15 * time.Minute
	RefreshTTL = 30 * 24 * time.Hour
	PollMax    = 25 * time.Second
)

type Config struct {
	PublicURL          string
	OpenSignup         bool
	BootstrapAdmin     string // e-mail que vira administrador ao se cadastrar
	TrustProxy         bool   // confiar em X-Forwarded-For (atrás do Caddy)
	MetricsToken       string
	Version            string
	SMTPAddr           string // host:porta; vazio = sem envio de e-mail
	SMTPUser, SMTPPass string
	SMTPFrom           string
	UpdateManifest     []byte // manifesto de atualização assinado (JSON), opcional
	AdminFS            http.Handler
	Argon2             auth.Argon2Params
}

type Server struct {
	Store   *store.Store
	Coord   *coord.Coordinator
	Cfg     Config
	Log     *slog.Logger
	Relays  *RelayMonitor
	started time.Time

	loginIP    *auth.Limiter
	loginUser  *auth.Limiter
	generalIP  *auth.Limiter
	recoveryIP *auth.Limiter

	mReq, mReq4xx, mReq5xx, mLoginOK, mLoginFail, mPolls, mRateLimited atomic.Int64
}

func New(st *store.Store, c *coord.Coordinator, cfg Config, log *slog.Logger) *Server {
	if cfg.Argon2.Memory == 0 {
		cfg.Argon2 = auth.DefaultArgon2
	}
	return &Server{
		Store: st, Coord: c, Cfg: cfg, Log: log, started: time.Now(),
		loginIP:    auth.NewLimiter(20, 10),
		loginUser:  auth.NewLimiter(10, 5),
		generalIP:  auth.NewLimiter(600, 120),
		recoveryIP: auth.NewLimiter(5, 3),
	}
}

// ---------- utilidades HTTP ----------

type apiError struct {
	status int
	msg    string
	code   string
}

func (e *apiError) Error() string { return e.msg }

func errf(status int, code, msg string) error { return &apiError{status, msg, code} }

var (
	errUnauthorized = errf(401, "unauthorized", "não autenticado")
	errForbidden    = errf(403, "forbidden", "sem permissão")
	errNotFound     = errf(404, "not_found", "não encontrado")
	errRateLimited  = errf(429, "rate_limited", "muitas tentativas; aguarde e tente novamente")
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	switch {
	case errors.As(err, &ae):
	case errors.Is(err, store.ErrNotFound):
		ae = errNotFound.(*apiError)
	case errors.Is(err, store.ErrConflict):
		ae = &apiError{409, "já existe", "conflict"}
	case errors.Is(err, store.ErrBadCIDR), errors.Is(err, store.ErrOverlap), errors.Is(err, store.ErrNoFreeIP), errors.Is(err, store.ErrInvite):
		ae = &apiError{400, err.Error(), "invalid"}
	case errors.Is(err, context.Canceled):
		return
	default:
		s.Log.Error("erro interno", "path", r.URL.Path, "err", err)
		ae = &apiError{500, "erro interno", "internal"}
	}
	writeJSON(w, ae.status, protocol.ErrorResponse{Error: ae.msg, Code: ae.code})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errf(400, "bad_json", "JSON inválido: "+err.Error())
	}
	return nil
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			return strings.TrimSpace(strings.Split(xf, ",")[0])
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

type ctxKey int

const (
	keyUser ctxKey = iota
	keySession
	keyDevice
)

func userFrom(r *http.Request) *store.UserRow {
	u, _ := r.Context().Value(keyUser).(*store.UserRow)
	return u
}
func sessionFrom(r *http.Request) string { s, _ := r.Context().Value(keySession).(string); return s }
func deviceFrom(r *http.Request) *store.DeviceRow {
	d, _ := r.Context().Value(keyDevice).(*store.DeviceRow)
	return d
}

type handler func(w http.ResponseWriter, r *http.Request) error

func (s *Server) wrap(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			s.fail(w, r, err)
		}
	}
}

// requireUser valida "Authorization: Bearer <access token>".
func (s *Server) requireUser(h handler) http.HandlerFunc {
	return s.wrap(func(w http.ResponseWriter, r *http.Request) error {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tok == "" {
			return errUnauthorized
		}
		sess, u, err := s.Store.SessionByAccess(r.Context(), auth.HashToken(tok))
		if err != nil || u.Disabled {
			return errUnauthorized
		}
		ctx := context.WithValue(r.Context(), keyUser, u)
		ctx = context.WithValue(ctx, keySession, sess.ID)
		return h(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAdmin(h handler) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) error {
		if !userFrom(r).IsAdmin {
			return errForbidden
		}
		return h(w, r)
	})
}

// requireDevice valida "Authorization: Device <token>".
func (s *Server) requireDevice(h handler) http.HandlerFunc {
	return s.wrap(func(w http.ResponseWriter, r *http.Request) error {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Device ")
		if !ok || tok == "" {
			return errUnauthorized
		}
		d, err := s.Store.DeviceByToken(r.Context(), auth.HashToken(tok))
		if err != nil || d.Revoked {
			return errf(401, "device_revoked", "dispositivo não autorizado ou revogado")
		}
		u, err := s.Store.UserByID(r.Context(), d.UserID)
		if err != nil || u.Disabled {
			return errf(401, "user_disabled", "conta desativada")
		}
		if d.Blocked {
			return errf(403, "device_blocked", "dispositivo bloqueado pelo administrador")
		}
		if online, persist := s.Coord.Hub.Seen(d.ID, time.Now()); online || persist {
			_ = s.Store.TouchDevice(r.Context(), d.ID, time.Now(), r.Header.Get("X-Nexus-Version"))
			if online {
				s.Coord.Hub.Bump()
			}
		}
		ctx := context.WithValue(r.Context(), keyDevice, d)
		ctx = context.WithValue(ctx, keyUser, u)
		return h(w, r.WithContext(ctx))
	})
}

// Handler monta as rotas.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// públicas
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("POST /v1/auth/register", s.wrap(s.register))
	mux.HandleFunc("POST /v1/auth/login", s.wrap(s.login))
	mux.HandleFunc("POST /v1/auth/refresh", s.wrap(s.refresh))
	mux.HandleFunc("POST /v1/auth/recover", s.wrap(s.recover))
	mux.HandleFunc("POST /v1/auth/reset", s.wrap(s.reset))
	mux.HandleFunc("GET /v1/client/update", s.updateManifest)
	// usuário
	mux.HandleFunc("POST /v1/auth/logout", s.requireUser(s.logout))
	mux.HandleFunc("GET /v1/me", s.requireUser(s.me))
	mux.HandleFunc("POST /v1/me/password", s.requireUser(s.changePassword))
	mux.HandleFunc("POST /v1/me/mfa/setup", s.requireUser(s.mfaSetup))
	mux.HandleFunc("POST /v1/me/mfa/enable", s.requireUser(s.mfaEnable))
	mux.HandleFunc("POST /v1/me/mfa/disable", s.requireUser(s.mfaDisable))
	mux.HandleFunc("GET /v1/me/sessions", s.requireUser(s.mySessions))
	mux.HandleFunc("DELETE /v1/me/sessions/{id}", s.requireUser(s.deleteMySession))
	mux.HandleFunc("POST /v1/devices", s.requireUser(s.registerDevice))
	mux.HandleFunc("GET /v1/devices", s.requireUser(s.listMyDevices))
	mux.HandleFunc("PATCH /v1/devices/{id}", s.requireUser(s.renameDevice))
	mux.HandleFunc("POST /v1/devices/{id}/revoke", s.requireUser(s.revokeMyDevice))
	mux.HandleFunc("DELETE /v1/devices/{id}", s.requireUser(s.deleteMyDevice))
	mux.HandleFunc("GET /v1/networks", s.requireUser(s.listNetworks))
	mux.HandleFunc("POST /v1/networks", s.requireUser(s.createNetwork))
	mux.HandleFunc("GET /v1/networks/{id}", s.requireUser(s.getNetwork))
	mux.HandleFunc("PATCH /v1/networks/{id}", s.requireUser(s.updateNetwork))
	mux.HandleFunc("DELETE /v1/networks/{id}", s.requireUser(s.deleteNetwork))
	mux.HandleFunc("GET /v1/networks/{id}/members", s.requireUser(s.listMembers))
	mux.HandleFunc("PATCH /v1/networks/{id}/members/{dev}", s.requireUser(s.updateMember))
	mux.HandleFunc("DELETE /v1/networks/{id}/members/{dev}", s.requireUser(s.removeMember))
	mux.HandleFunc("POST /v1/networks/{id}/users/{uid}/role", s.requireUser(s.setUserRole))
	mux.HandleFunc("GET /v1/networks/{id}/invites", s.requireUser(s.listInvites))
	mux.HandleFunc("POST /v1/networks/{id}/invites", s.requireUser(s.createInvite))
	mux.HandleFunc("DELETE /v1/networks/{id}/invites/{inv}", s.requireUser(s.revokeInvite))
	// dispositivo
	mux.HandleFunc("GET /v1/device/info", s.requireDevice(s.deviceInfo))
	mux.HandleFunc("POST /v1/device/join", s.requireDevice(s.deviceJoin))
	mux.HandleFunc("POST /v1/device/leave/{id}", s.requireDevice(s.deviceLeave))
	mux.HandleFunc("GET /v1/device/netmap", s.requireDevice(s.netmap))
	mux.HandleFunc("POST /v1/device/status", s.requireDevice(s.deviceStatus))
	mux.HandleFunc("POST /v1/device/rotate", s.requireDevice(s.deviceRotate))
	// administração
	mux.HandleFunc("GET /v1/admin/stats", s.requireAdmin(s.adminStats))
	mux.HandleFunc("GET /v1/admin/users", s.requireAdmin(s.adminUsers))
	mux.HandleFunc("PATCH /v1/admin/users/{id}", s.requireAdmin(s.adminUpdateUser))
	mux.HandleFunc("POST /v1/admin/users/{id}/reset-link", s.requireAdmin(s.adminResetLink))
	mux.HandleFunc("GET /v1/admin/networks", s.requireAdmin(s.adminNetworks))
	mux.HandleFunc("PATCH /v1/admin/networks/{id}", s.requireAdmin(s.adminUpdateNetwork))
	mux.HandleFunc("DELETE /v1/admin/networks/{id}", s.requireAdmin(s.adminDeleteNetwork))
	mux.HandleFunc("GET /v1/admin/networks/{id}/members", s.requireAdmin(s.adminMembers))
	mux.HandleFunc("GET /v1/admin/devices", s.requireAdmin(s.adminDevices))
	mux.HandleFunc("POST /v1/admin/devices/{id}/revoke", s.requireAdmin(s.adminRevokeDevice))
	mux.HandleFunc("POST /v1/admin/devices/{id}/block", s.requireAdmin(s.adminBlockDevice))
	mux.HandleFunc("GET /v1/admin/sessions", s.requireAdmin(s.adminSessions))
	mux.HandleFunc("DELETE /v1/admin/sessions/{id}", s.requireAdmin(s.adminDeleteSession))
	mux.HandleFunc("GET /v1/admin/audit", s.requireAdmin(s.adminAudit))
	mux.HandleFunc("GET /v1/admin/relays", s.requireAdmin(s.adminRelays))
	if s.Cfg.AdminFS != nil {
		mux.Handle("GET /admin/", http.StripPrefix("/admin/", s.Cfg.AdminFS))
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/admin/", http.StatusFound) })
	}
	return s.middleware(mux)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/admin") {
			h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		}
		if r.URL.Path != "/healthz" && r.URL.Path != "/metrics" && !s.generalIP.Allow(s.clientIP(r)) {
			s.mRateLimited.Add(1)
			writeJSON(w, 429, protocol.ErrorResponse{Error: errRateLimited.Error(), Code: "rate_limited"})
			return
		}
		sw := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		next.ServeHTTP(sw, r)
		s.mReq.Add(1)
		switch {
		case sw.status >= 500:
			s.mReq5xx.Add(1)
		case sw.status >= 400:
			s.mReq4xx.Add(1)
		}
		// Nunca registrar cabeçalhos/corpos: podem conter tokens e senhas.
		if r.URL.Path != "/v1/device/netmap" || sw.status != 200 {
			s.Log.Debug("http", "m", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
		}
	})
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.Store.DB.PingContext(ctx); err != nil {
		writeJSON(w, 503, map[string]string{"status": "db_down"})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok", "version": s.Cfg.Version})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.MetricsToken != "" && r.Header.Get("Authorization") != "Bearer "+s.Cfg.MetricsToken {
		http.Error(w, "unauthorized", 401)
		return
	}
	total, online, _ := s.Store.CountDevices(r.Context())
	users, _ := s.Store.CountUsers(r.Context())
	nets, _ := s.Store.CountNetworks(r.Context())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# TYPE nexus_http_requests_total counter\nnexus_http_requests_total %d\n", s.mReq.Load())
	fmt.Fprintf(w, "nexus_http_requests_4xx_total %d\nnexus_http_requests_5xx_total %d\n", s.mReq4xx.Load(), s.mReq5xx.Load())
	fmt.Fprintf(w, "nexus_logins_total{result=\"ok\"} %d\nnexus_logins_total{result=\"fail\"} %d\n", s.mLoginOK.Load(), s.mLoginFail.Load())
	fmt.Fprintf(w, "nexus_rate_limited_total %d\nnexus_netmap_polls_total %d\n", s.mRateLimited.Load(), s.mPolls.Load())
	fmt.Fprintf(w, "# TYPE nexus_devices gauge\nnexus_devices %d\nnexus_devices_online %d\nnexus_users %d\nnexus_networks %d\n", total, online, users, nets)
	fmt.Fprintf(w, "nexus_uptime_seconds %d\n", int64(time.Since(s.started).Seconds()))
}

func (s *Server) updateManifest(w http.ResponseWriter, r *http.Request) {
	if len(s.Cfg.UpdateManifest) == 0 {
		writeJSON(w, 404, protocol.ErrorResponse{Error: "nenhuma atualização publicada", Code: "no_update"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(s.Cfg.UpdateManifest)
}

func (s *Server) sendMail(to, subject, body string) error {
	if s.Cfg.SMTPAddr == "" {
		return errors.New("SMTP não configurado")
	}
	host, _, _ := net.SplitHostPort(s.Cfg.SMTPAddr)
	var a smtp.Auth
	if s.Cfg.SMTPUser != "" {
		a = smtp.PlainAuth("", s.Cfg.SMTPUser, s.Cfg.SMTPPass, host)
	}
	msg := "From: " + s.Cfg.SMTPFrom + "\r\nTo: " + to + "\r\nSubject: " + subject +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body
	return smtp.SendMail(s.Cfg.SMTPAddr, a, s.Cfg.SMTPFrom, []string{to}, []byte(msg))
}
