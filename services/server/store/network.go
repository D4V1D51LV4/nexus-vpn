package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"time"

	"nexusvpn/services/server/auth"
	"nexusvpn/shared/protocol"
)

// ======================= Dispositivos =======================

type DeviceRow struct {
	protocol.Device
	DiscoPublicKey protocol.Key
}

const deviceCols = `d.id, d.user_id, COALESCE(u.email,''), d.name, d.os, d.client_version, d.wg_pubkey, d.disco_pubkey, d.blocked, d.revoked, d.created_at, d.last_seen, d.endpoints, d.home_relay, d.stats`

func scanDevice(sc interface{ Scan(...any) error }) (*DeviceRow, error) {
	var d DeviceRow
	var wg, disco, eps, stats string
	var created, seen int64
	err := sc.Scan(&d.ID, &d.UserID, &d.UserEmail, &d.Name, &d.OS, &d.ClientVersion, &wg, &disco, &d.Blocked, &d.Revoked, &created, &seen, &eps, &d.HomeRelay, &stats)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.WGPublicKey, _ = protocol.ParseKey(wg)
	d.DiscoPublicKey, _ = protocol.ParseKey(disco)
	d.CreatedAt, d.LastSeen = tm(created), tm(seen)
	_ = json.Unmarshal([]byte(eps), &d.Endpoints)
	if stats != "" {
		var st protocol.DeviceStats
		if json.Unmarshal([]byte(stats), &st) == nil {
			d.Stats = &st
		}
	}
	return &d, nil
}

func (s *Store) CreateDevice(ctx context.Context, userID string, r protocol.DeviceRegisterRequest, tokenHash string) (*DeviceRow, error) {
	id := auth.NewID()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO devices(id, user_id, name, os, client_version, wg_pubkey, disco_pubkey, token_hash, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, userID, r.Name, r.OS, r.ClientVersion, r.WGPublicKey.String(), r.DiscoPublicKey.String(), tokenHash, now())
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return s.DeviceByID(ctx, id)
}

func (s *Store) DeviceByID(ctx context.Context, id string) (*DeviceRow, error) {
	return scanDevice(s.DB.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices d LEFT JOIN users u ON u.id=d.user_id WHERE d.id=$1`, id))
}

func (s *Store) DeviceByToken(ctx context.Context, hash string) (*DeviceRow, error) {
	return scanDevice(s.DB.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices d LEFT JOIN users u ON u.id=d.user_id WHERE d.token_hash=$1`, hash))
}

func (s *Store) DeviceByWGKey(ctx context.Context, k protocol.Key) (*DeviceRow, error) {
	return scanDevice(s.DB.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices d LEFT JOIN users u ON u.id=d.user_id WHERE d.wg_pubkey=$1`, k.String()))
}

// ListDevices: userID vazio lista todos (admin).
func (s *Store) ListDevices(ctx context.Context, userID string) ([]*DeviceRow, error) {
	q := `SELECT ` + deviceCols + ` FROM devices d LEFT JOIN users u ON u.id=d.user_id`
	var args []any
	if userID != "" {
		q += ` WHERE d.user_id=$1`
		args = append(args, userID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY d.created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DeviceRow
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, d := range out {
		d.Memberships, _ = s.DeviceMemberships(ctx, d.ID)
	}
	return out, nil
}

func (s *Store) RenameDevice(ctx context.Context, id, name string) error {
	return s.exec1(ctx, `UPDATE devices SET name=$1 WHERE id=$2`, name, id)
}

func (s *Store) SetDeviceBlocked(ctx context.Context, id string, blocked bool) error {
	return s.exec1(ctx, `UPDATE devices SET blocked=$1 WHERE id=$2`, blocked, id)
}

// RevokeDevice invalida o token e marca o dispositivo como revogado (irreversível).
func (s *Store) RevokeDevice(ctx context.Context, id string) error {
	return s.exec1(ctx, `UPDATE devices SET revoked=TRUE, token_hash=$1 WHERE id=$2`, "revoked:"+auth.NewID(), id)
}

func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	return s.exec1(ctx, `DELETE FROM devices WHERE id=$1`, id)
}

// RotateDeviceKeys troca chaves públicas e token (rotação de credenciais).
func (s *Store) RotateDeviceKeys(ctx context.Context, id string, wg, disco protocol.Key, tokenHash string) error {
	err := s.exec1(ctx, `UPDATE devices SET wg_pubkey=$1, disco_pubkey=$2, token_hash=$3 WHERE id=$4 AND revoked=FALSE`, wg.String(), disco.String(), tokenHash, id)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

func (s *Store) UpdateDeviceStatus(ctx context.Context, id string, eps []string, homeRelay string, stats *protocol.DeviceStats) error {
	st := ""
	if stats != nil {
		st = jsonString(stats)
	}
	if eps == nil {
		eps = []string{}
	}
	return s.exec1(ctx, `UPDATE devices SET endpoints=$1, home_relay=$2, stats=$3, last_seen=$4 WHERE id=$5`, jsonString(eps), homeRelay, st, now(), id)
}

func (s *Store) TouchDevice(ctx context.Context, id string, at time.Time, version string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE devices SET last_seen=$1, client_version=CASE WHEN $2 = '' THEN client_version ELSE $2 END WHERE id=$3`, at.Unix(), version, id)
	return err
}

func (s *Store) exec1(ctx context.Context, q string, args ...any) error {
	r, err := s.DB.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ======================= Redes =======================

func scanNetwork(sc interface{ Scan(...any) error }, extra ...any) (*protocol.Network, error) {
	var n protocol.Network
	var ports string
	var created int64
	dst := []any{&n.ID, &n.Name, &n.Description, &n.CIDR, &n.OwnerID, &n.LANDiscovery, &ports, &n.RequireApproval, &n.Disabled, &created}
	err := sc.Scan(append(dst, extra...)...)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	n.CreatedAt = tm(created)
	_ = json.Unmarshal([]byte(ports), &n.LANPorts)
	if n.LANPorts == nil {
		n.LANPorts = []int{}
	}
	return &n, nil
}

const netCols = `n.id, n.name, n.description, n.cidr, n.owner_id, n.lan_discovery, n.lan_ports, n.require_approval, n.disabled, n.created_at`

func (s *Store) allCIDRs(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]netip.Prefix, error) {
	rows, err := q.QueryContext(ctx, `SELECT cidr FROM networks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netip.Prefix
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

func overlaps(p netip.Prefix, list []netip.Prefix) bool {
	for _, q := range list {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// nextCIDR escolhe 10.10.0.0/24, 10.20.0.0/24, … e depois 10.X.Y.0/24 livres.
func nextCIDR(used []netip.Prefix) (netip.Prefix, bool) {
	try := func(a, b byte) (netip.Prefix, bool) {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, a, b, 0}), 24)
		return p, !overlaps(p, used)
	}
	for a := 10; a <= 250; a += 10 {
		if p, ok := try(byte(a), 0); ok {
			return p, true
		}
	}
	for a := 10; a <= 250; a++ {
		for b := 0; b < 256; b++ {
			if p, ok := try(byte(a), byte(b)); ok {
				return p, true
			}
		}
	}
	return netip.Prefix{}, false
}

func (s *Store) CreateNetwork(ctx context.Context, ownerID string, r protocol.NetworkCreateRequest) (*protocol.Network, error) {
	id := auth.NewID()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		used, err := s.allCIDRs(ctx, tx)
		if err != nil {
			return err
		}
		var p netip.Prefix
		if r.CIDR != "" {
			if p, err = ValidateCIDR(r.CIDR); err != nil {
				return err
			}
			if overlaps(p, used) {
				return ErrOverlap
			}
		} else {
			var ok bool
			if p, ok = nextCIDR(used); !ok {
				return ErrNoFreeIP
			}
		}
		ports := r.LANPorts
		if ports == nil {
			ports = []int{}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO networks(id, name, description, cidr, owner_id, lan_discovery, lan_ports, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			id, r.Name, r.Description, p.String(), ownerID, r.LANDiscovery, jsonString(ports), now()); err != nil {
			if isUnique(err) {
				return ErrOverlap
			}
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO network_users(network_id, user_id, role) VALUES ($1,$2,'owner')`, id, ownerID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.NetworkByID(ctx, id)
}

func (s *Store) NetworkByID(ctx context.Context, id string) (*protocol.Network, error) {
	n, err := scanNetwork(s.DB.QueryRowContext(ctx, `SELECT `+netCols+` FROM networks n WHERE n.id=$1`, id))
	if err != nil {
		return nil, err
	}
	s.fillCounts(ctx, n)
	return n, nil
}

func (s *Store) fillCounts(ctx context.Context, n *protocol.Network) {
	cut := now() - OnlineWindowSec
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN d.last_seen > $2 THEN 1 ELSE 0 END),0)
		FROM network_devices nd JOIN devices d ON d.id=nd.device_id WHERE nd.network_id=$1 AND d.revoked=FALSE`, n.ID, cut).Scan(&n.DeviceCount, &n.OnlineCount)
}

// OnlineWindowSec: dispositivo é considerado online se falou com o servidor nesse intervalo.
const OnlineWindowSec = 60

// ListNetworks: userID vazio lista todas (admin), senão as redes do usuário com o papel dele.
func (s *Store) ListNetworks(ctx context.Context, userID string) ([]*protocol.Network, error) {
	var rows *sql.Rows
	var err error
	if userID == "" {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+netCols+`, 'admin' FROM networks n ORDER BY n.created_at`)
	} else {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+netCols+`, nu.role FROM networks n JOIN network_users nu ON nu.network_id=n.id WHERE nu.user_id=$1 ORDER BY n.created_at`, userID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*protocol.Network
	for rows.Next() {
		var role string
		n, err := scanNetwork(rows, &role)
		if err != nil {
			return nil, err
		}
		n.Role = role
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, n := range out {
		s.fillCounts(ctx, n)
	}
	return out, nil
}

func (s *Store) CountNetworks(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM networks`).Scan(&n)
	return n, err
}

func (s *Store) UpdateNetwork(ctx context.Context, id string, r protocol.NetworkUpdateRequest) error {
	set := func(col string, v any) error {
		_, err := s.DB.ExecContext(ctx, `UPDATE networks SET `+col+`=$1 WHERE id=$2`, v, id)
		return err
	}
	if r.Name != nil {
		if err := set("name", *r.Name); err != nil {
			return err
		}
	}
	if r.Description != nil {
		if err := set("description", *r.Description); err != nil {
			return err
		}
	}
	if r.LANDiscovery != nil {
		if err := set("lan_discovery", *r.LANDiscovery); err != nil {
			return err
		}
	}
	if r.LANPorts != nil {
		if err := set("lan_ports", jsonString(r.LANPorts)); err != nil {
			return err
		}
	}
	if r.RequireApproval != nil {
		if err := set("require_approval", *r.RequireApproval); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SetNetworkDisabled(ctx context.Context, id string, disabled bool) error {
	return s.exec1(ctx, `UPDATE networks SET disabled=$1 WHERE id=$2`, disabled, id)
}

func (s *Store) DeleteNetwork(ctx context.Context, id string) error {
	return s.exec1(ctx, `DELETE FROM networks WHERE id=$1`, id)
}

// UserRole devolve owner|admin|member ou "" se o usuário não pertence à rede.
func (s *Store) UserRole(ctx context.Context, networkID, userID string) string {
	var r string
	_ = s.DB.QueryRowContext(ctx, `SELECT role FROM network_users WHERE network_id=$1 AND user_id=$2`, networkID, userID).Scan(&r)
	return r
}

func (s *Store) SetUserRole(ctx context.Context, networkID, userID, role string) error {
	return s.exec1(ctx, `UPDATE network_users SET role=$1 WHERE network_id=$2 AND user_id=$3 AND role<>'owner'`, role, networkID, userID)
}

func (s *Store) Members(ctx context.Context, networkID string) ([]protocol.NetworkMember, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, d.os, u.id, u.email, COALESCE(nu.role,''), nd.ip, nd.status, d.last_seen, d.stats
		FROM network_devices nd JOIN devices d ON d.id=nd.device_id JOIN users u ON u.id=d.user_id
		LEFT JOIN network_users nu ON nu.network_id=nd.network_id AND nu.user_id=u.id
		WHERE nd.network_id=$1 AND d.revoked=FALSE ORDER BY nd.joined_at`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.NetworkMember{}
	cut := now() - OnlineWindowSec
	for rows.Next() {
		var m protocol.NetworkMember
		var seen int64
		var stats string
		if err := rows.Scan(&m.DeviceID, &m.DeviceName, &m.OS, &m.UserID, &m.UserEmail, &m.UserRole, &m.IP, &m.Status, &seen, &stats); err != nil {
			return nil, err
		}
		m.LastSeen, m.Online = tm(seen), seen > cut
		if stats != "" {
			var st protocol.DeviceStats
			if json.Unmarshal([]byte(stats), &st) == nil {
				m.Stats = &st
			}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeviceMemberships(ctx context.Context, deviceID string) ([]protocol.Membership, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT n.id, n.name, nd.ip, nd.status FROM network_devices nd JOIN networks n ON n.id=nd.network_id WHERE nd.device_id=$1 ORDER BY nd.joined_at`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Membership{}
	for rows.Next() {
		var m protocol.Membership
		if err := rows.Scan(&m.NetworkID, &m.NetworkName, &m.IP, &m.Status); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetMemberStatus: active | blocked | pending.
func (s *Store) SetMemberStatus(ctx context.Context, networkID, deviceID, status string) error {
	return s.exec1(ctx, `UPDATE network_devices SET status=$1 WHERE network_id=$2 AND device_id=$3`, status, networkID, deviceID)
}

// SetMemberIP fixa manualmente o IP (deve estar na faixa e livre).
func (s *Store) SetMemberIP(ctx context.Context, networkID, deviceID, ip string) error {
	n, err := s.NetworkByID(ctx, networkID)
	if err != nil {
		return err
	}
	p, _ := netip.ParsePrefix(n.CIDR)
	a, err := netip.ParseAddr(ip)
	first, last := HostRange(p)
	if err != nil || a.Less(first) || last.Less(a) {
		return fmtErr("IP fora da faixa utilizável %s–%s", first, last)
	}
	err = s.exec1(ctx, `UPDATE network_devices SET ip=$1 WHERE network_id=$2 AND device_id=$3`, a.String(), networkID, deviceID)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

func (s *Store) RemoveMember(ctx context.Context, networkID, deviceID string) error {
	return s.exec1(ctx, `DELETE FROM network_devices WHERE network_id=$1 AND device_id=$2`, networkID, deviceID)
}

// JoinNetwork adiciona o dispositivo à rede alocando o menor IP livre.
func (s *Store) JoinNetwork(ctx context.Context, networkID, deviceID, userID, status string) (string, error) {
	var ip string
	for attempt := 0; attempt < 5; attempt++ {
		err := s.tx(ctx, func(tx *sql.Tx) error {
			var existing string
			if tx.QueryRowContext(ctx, `SELECT ip FROM network_devices WHERE network_id=$1 AND device_id=$2`, networkID, deviceID).Scan(&existing) == nil {
				ip = existing
				return nil
			}
			var cidr string
			if err := tx.QueryRowContext(ctx, `SELECT cidr FROM networks WHERE id=$1`, networkID).Scan(&cidr); err != nil {
				if err == sql.ErrNoRows {
					return ErrNotFound
				}
				return err
			}
			p := netip.MustParsePrefix(cidr)
			// sobreposição com outras redes do mesmo dispositivo
			rows, err := tx.QueryContext(ctx, `SELECT n.cidr FROM network_devices nd JOIN networks n ON n.id=nd.network_id WHERE nd.device_id=$1`, deviceID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var c string
				rows.Scan(&c)
				if q, err := netip.ParsePrefix(c); err == nil && q.Overlaps(p) {
					rows.Close()
					return ErrOverlap
				}
			}
			rows.Close()
			used := map[netip.Addr]bool{}
			rows, err = tx.QueryContext(ctx, `SELECT ip FROM network_devices WHERE network_id=$1`, networkID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var c string
				rows.Scan(&c)
				if a, err := netip.ParseAddr(c); err == nil {
					used[a] = true
				}
			}
			rows.Close()
			first, last := HostRange(p)
			var pick netip.Addr
			for a := first; !last.Less(a); a = a.Next() {
				if !used[a] {
					pick = a
					break
				}
			}
			if !pick.IsValid() {
				return ErrNoFreeIP
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO network_devices(network_id, device_id, ip, status, joined_at) VALUES ($1,$2,$3,$4,$5)`,
				networkID, deviceID, pick.String(), status, now()); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO network_users(network_id, user_id, role) VALUES ($1,$2,'member') ON CONFLICT DO NOTHING`, networkID, userID); err != nil {
				return err
			}
			ip = pick.String()
			return nil
		})
		if isUnique(err) {
			continue // corrida com outro ingresso: tenta de novo
		}
		return ip, err
	}
	return "", ErrNoFreeIP
}

// ======================= Convites =======================

func (s *Store) CreateInvite(ctx context.Context, networkID, createdBy, codeHash, prefix string, maxUses int, exp time.Time, approval bool) (*protocol.Invite, error) {
	id := auth.NewID()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO invites(id, network_id, code_hash, prefix, max_uses, expires_at, require_approval, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, networkID, codeHash, prefix, maxUses, exp.Unix(), approval, createdBy, now())
	if err != nil {
		return nil, err
	}
	return &protocol.Invite{ID: id, NetworkID: networkID, Prefix: prefix, MaxUses: maxUses, ExpiresAt: exp.UTC().Truncate(time.Second), RequireApproval: approval, CreatedAt: time.Now().UTC().Truncate(time.Second)}, nil
}

func (s *Store) ListInvites(ctx context.Context, networkID string) ([]protocol.Invite, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, network_id, prefix, max_uses, uses, expires_at, revoked, require_approval, created_at FROM invites WHERE network_id=$1 ORDER BY created_at DESC`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Invite{}
	for rows.Next() {
		var i protocol.Invite
		var exp, c int64
		if err := rows.Scan(&i.ID, &i.NetworkID, &i.Prefix, &i.MaxUses, &i.Uses, &exp, &i.Revoked, &i.RequireApproval, &c); err != nil {
			return nil, err
		}
		i.ExpiresAt, i.CreatedAt = tm(exp), tm(c)
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) RevokeInvite(ctx context.Context, networkID, id string) error {
	return s.exec1(ctx, `UPDATE invites SET revoked=TRUE WHERE id=$1 AND network_id=$2`, id, networkID)
}

// UseInvite consome atomicamente um uso do convite.
func (s *Store) UseInvite(ctx context.Context, codeHash string) (networkID string, approval bool, err error) {
	err = s.DB.QueryRowContext(ctx, `UPDATE invites SET uses = uses + 1
		WHERE code_hash=$1 AND revoked=FALSE AND expires_at>$2 AND (max_uses=0 OR uses<max_uses)
		RETURNING network_id, require_approval`, codeHash, now()).Scan(&networkID, &approval)
	if err == sql.ErrNoRows {
		err = ErrInvite
	}
	return
}

// ======================= Dados do netmap =======================

type NetmapNet struct {
	protocol.SelfNetwork
}

type NetmapPeer struct {
	DeviceRow
	NetworkID string
	IP        string
}

// NetmapData devolve as redes ativas do dispositivo e os peers autorizados em cada uma.
func (s *Store) NetmapData(ctx context.Context, deviceID string) ([]protocol.SelfNetwork, []NetmapPeer, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+netCols+`, nd.ip, nd.status FROM network_devices nd JOIN networks n ON n.id=nd.network_id
		WHERE nd.device_id=$1 ORDER BY nd.joined_at`, deviceID)
	if err != nil {
		return nil, nil, err
	}
	var nets []protocol.SelfNetwork
	var active []string
	for rows.Next() {
		var ip, status string
		n, err := scanNetwork(rows, &ip, &status)
		if err != nil {
			rows.Close()
			return nil, nil, err
		}
		if n.Disabled {
			status = "disabled"
		}
		p, _ := netip.ParsePrefix(n.CIDR)
		nets = append(nets, protocol.SelfNetwork{ID: n.ID, Name: n.Name, CIDR: n.CIDR, IP: ip, DNSIP: DNSIP(p).String(),
			Status: status, LANDiscovery: n.LANDiscovery, LANPorts: n.LANPorts})
		if status == "active" {
			active = append(active, n.ID)
		}
	}
	rows.Close()
	var peers []NetmapPeer
	for _, nid := range active {
		rows, err := s.DB.QueryContext(ctx, `SELECT `+deviceCols+`, nd.ip FROM network_devices nd JOIN devices d ON d.id=nd.device_id LEFT JOIN users u ON u.id=d.user_id
			WHERE nd.network_id=$1 AND nd.status='active' AND d.id<>$2 AND d.revoked=FALSE AND d.blocked=FALSE AND (u.disabled IS NULL OR u.disabled=FALSE)`, nid, deviceID)
		if err != nil {
			return nil, nil, err
		}
		for rows.Next() {
			var ip string
			var d DeviceRow
			var wg, disco, eps, stats string
			var created, seen int64
			if err := rows.Scan(&d.ID, &d.UserID, &d.UserEmail, &d.Name, &d.OS, &d.ClientVersion, &wg, &disco, &d.Blocked, &d.Revoked, &created, &seen, &eps, &d.HomeRelay, &stats, &ip); err != nil {
				rows.Close()
				return nil, nil, err
			}
			d.WGPublicKey, _ = protocol.ParseKey(wg)
			d.DiscoPublicKey, _ = protocol.ParseKey(disco)
			d.LastSeen = tm(seen)
			_ = json.Unmarshal([]byte(eps), &d.Endpoints)
			peers = append(peers, NetmapPeer{DeviceRow: d, NetworkID: nid, IP: ip})
		}
		rows.Close()
	}
	return nets, peers, nil
}

func (s *Store) CountDevices(ctx context.Context) (total, online int, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN last_seen > $1 THEN 1 ELSE 0 END),0) FROM devices WHERE revoked=FALSE`, now()-OnlineWindowSec).Scan(&total, &online)
	return
}
