// Package store concentra o acesso ao banco (SQL portátil PostgreSQL/SQLite).
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"nexusvpn/services/server/auth"
	"nexusvpn/shared/protocol"
)

var (
	ErrNotFound = errors.New("não encontrado")
	ErrConflict = errors.New("já existe")
	ErrNoFreeIP = errors.New("sub-rede sem endereços livres")
	ErrBadCIDR  = errors.New("sub-rede inválida: use faixa privada (10/8, 172.16/12, 192.168/16 ou 100.64/10) com prefixo entre /16 e /28")
	ErrOverlap  = errors.New("sub-rede sobreposta a outra rede existente")
	ErrInvite   = errors.New("convite inválido, expirado ou esgotado")
	ErrReuse    = errors.New("refresh token reutilizado: sessão revogada")
)

type Store struct {
	DB      *sql.DB
	Dialect string
}

func New(db *sql.DB, dialect string) *Store { return &Store{DB: db, Dialect: dialect} }

func now() int64 { return time.Now().Unix() }

func tm(u int64) time.Time {
	if u == 0 {
		return time.Time{}
	}
	return time.Unix(u, 0).UTC()
}

func isUnique(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "unique") || strings.Contains(s, "duplicate key") || strings.Contains(s, "23505")
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ======================= Usuários =======================

type UserRow struct {
	protocol.User
	PasswordHash   string
	MFASecret      string
	MFALastCounter uint64
	FailedLogins   int
	LockedUntil    int64
}

const userCols = `id, email, name, password_hash, is_admin, mfa_secret, mfa_enabled, mfa_last_counter, disabled, failed_logins, locked_until, created_at, last_login_at`

func scanUser(sc interface{ Scan(...any) error }) (*UserRow, error) {
	var u UserRow
	var created, last int64
	var counter int64
	err := sc.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.IsAdmin, &u.MFASecret, &u.MFAEnabled, &counter,
		&u.Disabled, &u.FailedLogins, &u.LockedUntil, &created, &last)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.MFALastCounter = uint64(counter)
	u.CreatedAt, u.LastLoginAt = tm(created), tm(last)
	return &u, nil
}

func (s *Store) CreateUser(ctx context.Context, email, name, hash string, admin bool) (*UserRow, error) {
	id := auth.NewID()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO users(id, email, name, password_hash, is_admin, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		id, strings.ToLower(email), name, hash, admin, now())
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

func (s *Store) UserByEmail(ctx context.Context, email string) (*UserRow, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE email = $1`, strings.ToLower(email)))
}

func (s *Store) UserByID(ctx context.Context, id string) (*UserRow, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = $1`, id))
}

func (s *Store) ListUsers(ctx context.Context) ([]protocol.User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u.User)
	}
	return out, rows.Err()
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) RecordLoginFailure(ctx context.Context, id string, failed int, lockedUntil int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET failed_logins=$1, locked_until=$2 WHERE id=$3`, failed, lockedUntil, id)
	return err
}

func (s *Store) RecordLoginSuccess(ctx context.Context, id string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET failed_logins=0, locked_until=0, last_login_at=$1 WHERE id=$2`, now(), id)
	return err
}

func (s *Store) SetPassword(ctx context.Context, id, hash string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET password_hash=$1, failed_logins=0, locked_until=0 WHERE id=$2`, hash, id)
	return err
}

func (s *Store) SetMFA(ctx context.Context, id, secret string, enabled bool) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET mfa_secret=$1, mfa_enabled=$2, mfa_last_counter=0 WHERE id=$3`, secret, enabled, id)
	return err
}

func (s *Store) SetMFACounter(ctx context.Context, id string, c uint64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET mfa_last_counter=$1 WHERE id=$2`, int64(c), id)
	return err
}

func (s *Store) SetUserFlags(ctx context.Context, id string, disabled, admin *bool) error {
	if disabled != nil {
		if _, err := s.DB.ExecContext(ctx, `UPDATE users SET disabled=$1 WHERE id=$2`, *disabled, id); err != nil {
			return err
		}
	}
	if admin != nil {
		if _, err := s.DB.ExecContext(ctx, `UPDATE users SET is_admin=$1 WHERE id=$2`, *admin, id); err != nil {
			return err
		}
	}
	return nil
}

// ======================= Sessões =======================

type SessionRow struct {
	ID             string
	UserID         string
	AccessExpires  int64
	RefreshExpires int64
	CreatedAt      int64
	UserAgent, IP  string
	Revoked        bool
}

func (s *Store) CreateSession(ctx context.Context, userID, accessHash, refreshHash string, accessExp, refreshExp time.Time, ua, ip string) (string, error) {
	id := auth.NewID()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO sessions(id, user_id, access_hash, refresh_hash, access_expires, refresh_expires, created_at, user_agent, ip)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, userID, accessHash, refreshHash, accessExp.Unix(), refreshExp.Unix(), now(), trunc(ua, 200), ip)
	return id, err
}

// SessionByAccess valida o access token e devolve sessão e usuário.
func (s *Store) SessionByAccess(ctx context.Context, accessHash string) (*SessionRow, *UserRow, error) {
	var sr SessionRow
	err := s.DB.QueryRowContext(ctx, `SELECT id, user_id, access_expires, refresh_expires, revoked FROM sessions WHERE access_hash=$1`, accessHash).
		Scan(&sr.ID, &sr.UserID, &sr.AccessExpires, &sr.RefreshExpires, &sr.Revoked)
	if err == sql.ErrNoRows {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if sr.Revoked || sr.AccessExpires < now() {
		return nil, nil, ErrNotFound
	}
	u, err := s.UserByID(ctx, sr.UserID)
	if err != nil {
		return nil, nil, err
	}
	return &sr, u, nil
}

// RotateRefresh troca o par de tokens. Reuso de um refresh antigo revoga a sessão (roubo).
func (s *Store) RotateRefresh(ctx context.Context, refreshHash, newAccess, newRefresh string, accessExp time.Time) (string, error) {
	var userID string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var id string
		var rexp int64
		var revoked bool
		err := tx.QueryRowContext(ctx, `SELECT id, user_id, refresh_expires, revoked FROM sessions WHERE refresh_hash=$1`, refreshHash).Scan(&id, &userID, &rexp, &revoked)
		if err == sql.ErrNoRows {
			var sid string
			if tx.QueryRowContext(ctx, `SELECT id FROM sessions WHERE prev_refresh_hash=$1`, refreshHash).Scan(&sid) == nil {
				return ErrReuse // revogação feita após o rollback, abaixo
			}
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revoked || rexp < now() {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `UPDATE sessions SET access_hash=$1, refresh_hash=$2, prev_refresh_hash=$3, access_expires=$4 WHERE id=$5`,
			newAccess, newRefresh, refreshHash, accessExp.Unix(), id)
		return err
	})
	if err == ErrReuse {
		_, _ = s.DB.ExecContext(ctx, `UPDATE sessions SET revoked=TRUE WHERE prev_refresh_hash=$1`, refreshHash)
	}
	return userID, err
}

func (s *Store) RevokeSession(ctx context.Context, id, userID string) error {
	q, args := `UPDATE sessions SET revoked=TRUE WHERE id=$1`, []any{id}
	if userID != "" {
		q, args = q+` AND user_id=$2`, append(args, userID)
	}
	r, err := s.DB.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RevokeUserSessions(ctx context.Context, userID, exceptID string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE sessions SET revoked=TRUE WHERE user_id=$1 AND id<>$2`, userID, exceptID)
	return err
}

func (s *Store) ListSessions(ctx context.Context, userID string) ([]protocol.Session, error) {
	q := `SELECT s.id, s.created_at, s.refresh_expires, s.user_agent, s.ip, u.email FROM sessions s JOIN users u ON u.id=s.user_id
	WHERE s.revoked=FALSE AND s.refresh_expires>$1`
	args := []any{now()}
	if userID != "" {
		q += ` AND s.user_id=$2`
		args = append(args, userID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY s.created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Session{}
	for rows.Next() {
		var x protocol.Session
		var c, e int64
		if err := rows.Scan(&x.ID, &c, &e, &x.UserAgent, &x.IP, &x.UserEmail); err != nil {
			return nil, err
		}
		x.CreatedAt, x.ExpiresAt = tm(c), tm(e)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) CountActiveSessions(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE revoked=FALSE AND refresh_expires>$1`, now()).Scan(&n)
	return n, err
}

// PurgeExpired remove sessões e tokens vencidos (retenção mínima).
func (s *Store) PurgeExpired(ctx context.Context, auditRetention time.Duration) error {
	n := now()
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE refresh_expires<$1 OR (revoked=TRUE AND created_at<$2)`, n, n-7*86400); err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM recovery_tokens WHERE expires_at<$1`, n); err != nil {
		return err
	}
	if auditRetention > 0 {
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM audit_log WHERE at<$1`, n-int64(auditRetention.Seconds())); err != nil {
			return err
		}
	}
	_, err := s.DB.ExecContext(ctx, `DELETE FROM invites WHERE expires_at<$1`, n-30*86400)
	return err
}

// ======================= Recuperação de conta =======================

func (s *Store) CreateRecoveryToken(ctx context.Context, userID, hash string, exp time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO recovery_tokens(token_hash, user_id, expires_at) VALUES ($1,$2,$3)`, hash, userID, exp.Unix())
	return err
}

// UseRecoveryToken consome o token (uso único) e devolve o usuário.
func (s *Store) UseRecoveryToken(ctx context.Context, hash string) (string, error) {
	var uid string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT user_id FROM recovery_tokens WHERE token_hash=$1 AND used=FALSE AND expires_at>$2`, hash, now()).Scan(&uid)
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE recovery_tokens SET used=TRUE WHERE token_hash=$1`, hash)
		return err
	})
	return uid, err
}

// ======================= Auditoria =======================

func (s *Store) Audit(ctx context.Context, actorID, action, target, detail, ip string) {
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO audit_log(id, at, actor_id, action, target, detail, ip) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		auth.NewID(), time.Now().UnixMicro(), actorID, action, target, trunc(detail, 500), ip)
}

func (s *Store) ListAudit(ctx context.Context, limit, offset int) ([]protocol.AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT a.id, a.at, a.actor_id, COALESCE(u.email, ''), a.action, a.target, a.detail, a.ip
		FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.AuditEntry{}
	for rows.Next() {
		var e protocol.AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.ActorID, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP); err != nil {
			return nil, err
		}
		e.At = time.UnixMicro(at).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// ======================= Validação de sub-redes =======================

var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// ValidateCIDR exige faixa privada, prefixo 16–28 e endereço de rede canônico.
func ValidateCIDR(c string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(c))
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 28 || p.Masked() != p {
		return netip.Prefix{}, ErrBadCIDR
	}
	for _, r := range privateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return p, nil
		}
	}
	return netip.Prefix{}, ErrBadCIDR
}

// HostRange devolve os IPs utilizáveis por dispositivos: .2 … broadcast-1 (.1 é o DNS virtual).
func HostRange(p netip.Prefix) (first, last netip.Addr) {
	a := p.Addr().As4()
	base := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	size := uint32(1) << (32 - p.Bits())
	return u32(base + 2), u32(base + size - 2)
}

func DNSIP(p netip.Prefix) netip.Addr { return p.Addr().Next() }

func u32(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func fmtErr(format string, a ...any) error { return fmt.Errorf(format, a...) }
