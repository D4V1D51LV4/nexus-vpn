package api

import (
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"nexusvpn/services/server/auth"
	"nexusvpn/services/server/store"
	"nexusvpn/shared/protocol"
)

const (
	maxFailedLogins = 10
	lockDuration    = 15 * time.Minute
)

func validEmail(e string) bool {
	a, err := mail.ParseAddress(e)
	return err == nil && a.Address == e && len(e) <= 254
}

func validName(n string, max int) bool {
	n = strings.TrimSpace(n)
	return n != "" && utf8.RuneCountInString(n) <= max && !strings.ContainsAny(n, "\x00\r\n\t<>")
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) error {
	var req protocol.RegisterRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if !validEmail(req.Email) {
		return errf(400, "invalid_email", "e-mail inválido")
	}
	if !validName(req.Name, 80) {
		return errf(400, "invalid_name", "nome inválido (1 a 80 caracteres)")
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		return errf(400, "weak_password", err.Error())
	}
	if !s.loginIP.Allow("reg:" + s.clientIP(r)) {
		return errRateLimited
	}
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		return err
	}
	isAdmin := false
	if s.Cfg.BootstrapAdmin != "" {
		isAdmin = strings.EqualFold(req.Email, s.Cfg.BootstrapAdmin)
	} else {
		isAdmin = n == 0 // sem e-mail de bootstrap: o primeiro cadastro administra
	}
	if !s.Cfg.OpenSignup && n > 0 && !isAdmin {
		return errf(403, "signup_closed", "cadastro fechado; peça um acesso ao administrador")
	}
	hash, err := auth.HashPassword(req.Password, s.Cfg.Argon2)
	if err != nil {
		return err
	}
	u, err := s.Store.CreateUser(r.Context(), req.Email, strings.TrimSpace(req.Name), hash, isAdmin)
	if err == store.ErrConflict {
		return errf(409, "email_taken", "e-mail já cadastrado")
	}
	if err != nil {
		return err
	}
	s.Store.Audit(r.Context(), u.ID, "user.register", u.ID, map[bool]string{true: "admin", false: ""}[isAdmin], s.clientIP(r))
	_ = s.Store.RecordLoginSuccess(r.Context(), u.ID)
	return s.issueSession(w, r, u, 201)
}

func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, u *store.UserRow, status int) error {
	access, refresh := auth.NewToken("nxa_"), auth.NewToken("nxr_")
	if _, err := s.Store.CreateSession(r.Context(), u.ID, auth.HashToken(access), auth.HashToken(refresh),
		time.Now().Add(AccessTTL), time.Now().Add(RefreshTTL), r.UserAgent(), s.clientIP(r)); err != nil {
		return err
	}
	writeJSON(w, status, protocol.TokenResponse{AccessToken: access, RefreshToken: refresh, ExpiresIn: int(AccessTTL.Seconds()), User: u.User})
	return nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var req protocol.LoginRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !s.loginIP.Allow(s.clientIP(r)) || !s.loginUser.Allow(email) {
		s.mLoginFail.Add(1)
		return errRateLimited
	}
	bad := errf(401, "invalid_credentials", "e-mail ou senha incorretos")
	u, err := s.Store.UserByEmail(r.Context(), email)
	if err == store.ErrNotFound {
		auth.DummyVerify()
		s.mLoginFail.Add(1)
		return bad
	}
	if err != nil {
		return err
	}
	if u.LockedUntil > time.Now().Unix() {
		s.mLoginFail.Add(1)
		return errf(429, "locked", "conta temporariamente bloqueada por excesso de tentativas")
	}
	if !auth.VerifyPassword(req.Password, u.PasswordHash) {
		failed := u.FailedLogins + 1
		var lock int64
		if failed >= maxFailedLogins {
			lock, failed = time.Now().Add(lockDuration).Unix(), 0
			s.Store.Audit(r.Context(), u.ID, "user.locked", u.ID, "excesso de tentativas", s.clientIP(r))
		}
		_ = s.Store.RecordLoginFailure(r.Context(), u.ID, failed, lock)
		s.mLoginFail.Add(1)
		return bad
	}
	if u.Disabled {
		return errf(403, "user_disabled", "conta desativada")
	}
	if u.MFAEnabled {
		if req.TOTP == "" {
			return errf(401, "mfa_required", "informe o código do autenticador")
		}
		c, ok := auth.VerifyTOTP(u.MFASecret, req.TOTP, time.Now(), u.MFALastCounter)
		if !ok {
			s.mLoginFail.Add(1)
			return errf(401, "mfa_invalid", "código do autenticador inválido")
		}
		_ = s.Store.SetMFACounter(r.Context(), u.ID, c)
	}
	_ = s.Store.RecordLoginSuccess(r.Context(), u.ID)
	s.mLoginOK.Add(1)
	s.Store.Audit(r.Context(), u.ID, "user.login", u.ID, "", s.clientIP(r))
	return s.issueSession(w, r, u, 200)
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) error {
	var req protocol.RefreshRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if !s.loginIP.Allow("refresh:" + s.clientIP(r)) {
		return errRateLimited
	}
	access, refresh := auth.NewToken("nxa_"), auth.NewToken("nxr_")
	uid, err := s.Store.RotateRefresh(r.Context(), auth.HashToken(req.RefreshToken), auth.HashToken(access), auth.HashToken(refresh), time.Now().Add(AccessTTL))
	if err == store.ErrReuse {
		s.Store.Audit(r.Context(), "", "session.refresh_reuse", "", "possível roubo de token; sessão revogada", s.clientIP(r))
		return errUnauthorized
	}
	if err != nil {
		return errUnauthorized
	}
	u, err := s.Store.UserByID(r.Context(), uid)
	if err != nil || u.Disabled {
		return errUnauthorized
	}
	writeJSON(w, 200, protocol.TokenResponse{AccessToken: access, RefreshToken: refresh, ExpiresIn: int(AccessTTL.Seconds()), User: u.User})
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	_ = s.Store.RevokeSession(r.Context(), sessionFrom(r), "")
	w.WriteHeader(204)
	return nil
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, 200, userFrom(r).User)
	return nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) error {
	var req protocol.ChangePasswordRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	u := userFrom(r)
	if !s.loginUser.Allow(u.Email) {
		return errRateLimited
	}
	if !auth.VerifyPassword(req.OldPassword, u.PasswordHash) {
		return errf(403, "invalid_credentials", "senha atual incorreta")
	}
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		return errf(400, "weak_password", err.Error())
	}
	h, err := auth.HashPassword(req.NewPassword, s.Cfg.Argon2)
	if err != nil {
		return err
	}
	if err := s.Store.SetPassword(r.Context(), u.ID, h); err != nil {
		return err
	}
	_ = s.Store.RevokeUserSessions(r.Context(), u.ID, sessionFrom(r))
	s.Store.Audit(r.Context(), u.ID, "user.password_changed", u.ID, "demais sessões revogadas", s.clientIP(r))
	w.WriteHeader(204)
	return nil
}

func (s *Server) mfaSetup(w http.ResponseWriter, r *http.Request) error {
	u := userFrom(r)
	if u.MFAEnabled {
		return errf(409, "mfa_enabled", "MFA já está ativo")
	}
	secret := auth.NewTOTPSecret()
	if err := s.Store.SetMFA(r.Context(), u.ID, secret, false); err != nil {
		return err
	}
	writeJSON(w, 200, protocol.MFASetupResponse{Secret: secret, URI: auth.TOTPURI("NEXUS VPN", u.Email, secret)})
	return nil
}

func (s *Server) mfaEnable(w http.ResponseWriter, r *http.Request) error {
	var req protocol.MFAConfirmRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	u := userFrom(r)
	if u.MFASecret == "" {
		return errf(400, "mfa_not_setup", "execute a configuração do MFA primeiro")
	}
	c, ok := auth.VerifyTOTP(u.MFASecret, req.Code, time.Now(), 0)
	if !ok {
		return errf(400, "mfa_invalid", "código inválido")
	}
	if err := s.Store.SetMFA(r.Context(), u.ID, u.MFASecret, true); err != nil {
		return err
	}
	_ = s.Store.SetMFACounter(r.Context(), u.ID, c)
	s.Store.Audit(r.Context(), u.ID, "user.mfa_enabled", u.ID, "", s.clientIP(r))
	w.WriteHeader(204)
	return nil
}

func (s *Server) mfaDisable(w http.ResponseWriter, r *http.Request) error {
	var req protocol.MFAConfirmRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	u := userFrom(r)
	if u.MFAEnabled {
		if _, ok := auth.VerifyTOTP(u.MFASecret, req.Code, time.Now(), u.MFALastCounter); !ok {
			return errf(400, "mfa_invalid", "código inválido")
		}
	}
	if err := s.Store.SetMFA(r.Context(), u.ID, "", false); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), u.ID, "user.mfa_disabled", u.ID, "", s.clientIP(r))
	w.WriteHeader(204)
	return nil
}

func (s *Server) mySessions(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Store.ListSessions(r.Context(), userFrom(r).ID)
	if err != nil {
		return err
	}
	for i := range list {
		list[i].Current = list[i].ID == sessionFrom(r)
	}
	writeJSON(w, 200, list)
	return nil
}

func (s *Server) deleteMySession(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.RevokeSession(r.Context(), r.PathValue("id"), userFrom(r).ID); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}

// recover sempre responde igual (não revela se o e-mail existe).
func (s *Server) recover(w http.ResponseWriter, r *http.Request) error {
	var req protocol.RecoveryRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if !s.recoveryIP.Allow(s.clientIP(r)) {
		return errRateLimited
	}
	if u, err := s.Store.UserByEmail(r.Context(), req.Email); err == nil && !u.Disabled && s.Cfg.SMTPAddr != "" {
		tok := auth.NewToken("nxk_")
		if err := s.Store.CreateRecoveryToken(r.Context(), u.ID, auth.HashToken(tok), time.Now().Add(time.Hour)); err == nil {
			link := strings.TrimRight(s.Cfg.PublicURL, "/") + "/admin/#reset=" + tok
			go func() {
				if err := s.sendMail(u.Email, "NEXUS VPN — redefinição de senha",
					"Para redefinir sua senha, abra o link abaixo em até 1 hora:\n\n"+link+"\n\nSe não foi você, ignore esta mensagem."); err != nil {
					s.Log.Warn("falha ao enviar e-mail de recuperação", "err", err)
				}
			}()
			s.Store.Audit(r.Context(), u.ID, "user.recovery_requested", u.ID, "", s.clientIP(r))
		}
	}
	writeJSON(w, 202, map[string]string{"status": "se o e-mail estiver cadastrado, enviaremos instruções"})
	return nil
}

func (s *Server) reset(w http.ResponseWriter, r *http.Request) error {
	var req protocol.RecoveryResetRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if !s.recoveryIP.Allow(s.clientIP(r)) {
		return errRateLimited
	}
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		return errf(400, "weak_password", err.Error())
	}
	uid, err := s.Store.UseRecoveryToken(r.Context(), auth.HashToken(req.Token))
	if err != nil {
		return errf(400, "invalid_token", "link de redefinição inválido ou expirado")
	}
	h, err := auth.HashPassword(req.NewPassword, s.Cfg.Argon2)
	if err != nil {
		return err
	}
	if err := s.Store.SetPassword(r.Context(), uid, h); err != nil {
		return err
	}
	_ = s.Store.RevokeUserSessions(r.Context(), uid, "")
	s.Store.Audit(r.Context(), uid, "user.password_reset", uid, "todas as sessões revogadas", s.clientIP(r))
	w.WriteHeader(204)
	return nil
}
