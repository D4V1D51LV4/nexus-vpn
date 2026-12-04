package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"nexusvpn/services/server/auth"
	"nexusvpn/services/server/coord"
	"nexusvpn/services/server/store"
	"nexusvpn/shared/protocol"
)

var roleRank = map[string]int{"member": 1, "admin": 2, "owner": 3}

// netRole devolve o papel efetivo (administrador global equivale a owner).
func (s *Server) netRole(r *http.Request, networkID string) string {
	u := userFrom(r)
	if u.IsAdmin {
		return "owner"
	}
	return s.Store.UserRole(r.Context(), networkID, u.ID)
}

func (s *Server) needRole(r *http.Request, networkID, min string) error {
	role := s.netRole(r, networkID)
	if role == "" {
		return errNotFound // não revela existência de redes alheias
	}
	if roleRank[role] < roleRank[min] {
		return errForbidden
	}
	return nil
}

func validPorts(p []int) bool {
	if len(p) > 64 {
		return false
	}
	for _, x := range p {
		if x < 1 || x > 65535 {
			return false
		}
	}
	return true
}

// ================= Dispositivos (usuário) =================

func (s *Server) registerDevice(w http.ResponseWriter, r *http.Request) error {
	var req protocol.DeviceRegisterRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if !validName(req.Name, 64) {
		return errf(400, "invalid_name", "nome do dispositivo inválido")
	}
	if req.WGPublicKey.IsZero() || req.DiscoPublicKey.IsZero() || req.WGPublicKey == req.DiscoPublicKey {
		return errf(400, "invalid_key", "chaves públicas ausentes ou inválidas")
	}
	req.OS = strings.ToLower(trunc(req.OS, 32))
	req.ClientVersion = trunc(req.ClientVersion, 32)
	tok := auth.NewToken("nxd_")
	d, err := s.Store.CreateDevice(r.Context(), userFrom(r).ID, req, auth.HashToken(tok))
	if err == store.ErrConflict {
		return errf(409, "key_in_use", "chave já registrada; gere novas chaves")
	}
	if err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "device.register", d.ID, d.Name+" ("+d.OS+")", s.clientIP(r))
	writeJSON(w, 201, protocol.DeviceRegisterResponse{DeviceID: d.ID, DeviceToken: tok})
	return nil
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Server) listMyDevices(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Store.ListDevices(r.Context(), userFrom(r).ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, s.publicDevices(list))
	return nil
}

func (s *Server) publicDevices(list []*store.DeviceRow) []protocol.Device {
	out := make([]protocol.Device, 0, len(list))
	for _, d := range list {
		d.Online = !d.Revoked && s.Coord.Hub.IsOnline(d.ID, d.LastSeen)
		out = append(out, d.Device)
	}
	return out
}

func (s *Server) ownDevice(r *http.Request) (*store.DeviceRow, error) {
	d, err := s.Store.DeviceByID(r.Context(), r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if d.UserID != userFrom(r).ID && !userFrom(r).IsAdmin {
		return nil, errNotFound
	}
	return d, nil
}

func (s *Server) renameDevice(w http.ResponseWriter, r *http.Request) error {
	var req protocol.RenameRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if !validName(req.Name, 64) {
		return errf(400, "invalid_name", "nome inválido")
	}
	d, err := s.ownDevice(r)
	if err != nil {
		return err
	}
	if err := s.Store.RenameDevice(r.Context(), d.ID, strings.TrimSpace(req.Name)); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "device.rename", d.ID, req.Name, s.clientIP(r))
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) revokeDevice(r *http.Request, d *store.DeviceRow) error {
	if err := s.Store.RevokeDevice(r.Context(), d.ID); err != nil {
		return err
	}
	s.Coord.Hub.ForgetDevice(d.ID)
	s.Coord.Hub.Bump() // peers removem a chave imediatamente
	s.Store.Audit(r.Context(), userFrom(r).ID, "device.revoke", d.ID, d.Name, s.clientIP(r))
	return nil
}

func (s *Server) revokeMyDevice(w http.ResponseWriter, r *http.Request) error {
	d, err := s.ownDevice(r)
	if err != nil {
		return err
	}
	if err := s.revokeDevice(r, d); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}

func (s *Server) deleteMyDevice(w http.ResponseWriter, r *http.Request) error {
	d, err := s.ownDevice(r)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteDevice(r.Context(), d.ID); err != nil {
		return err
	}
	s.Coord.Hub.ForgetDevice(d.ID)
	s.Coord.Hub.Bump()
	s.Store.Audit(r.Context(), userFrom(r).ID, "device.delete", d.ID, d.Name, s.clientIP(r))
	w.WriteHeader(204)
	return nil
}

// ================= Redes =================

func (s *Server) listNetworks(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Store.ListNetworks(r.Context(), userFrom(r).ID)
	if err != nil {
		return err
	}
	if list == nil {
		list = []*protocol.Network{}
	}
	writeJSON(w, 200, list)
	return nil
}

func (s *Server) createNetwork(w http.ResponseWriter, r *http.Request) error {
	var req protocol.NetworkCreateRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if !validName(req.Name, 64) || len(req.Description) > 500 {
		return errf(400, "invalid_name", "nome (1–64) ou descrição (até 500) inválidos")
	}
	if !validPorts(req.LANPorts) {
		return errf(400, "invalid_ports", "portas inválidas")
	}
	n, err := s.Store.CreateNetwork(r.Context(), userFrom(r).ID, req)
	if err != nil {
		return err
	}
	n.Role = "owner"
	s.Store.Audit(r.Context(), userFrom(r).ID, "network.create", n.ID, n.Name+" "+n.CIDR, s.clientIP(r))
	writeJSON(w, 201, n)
	return nil
}

func (s *Server) getNetwork(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.needRole(r, id, "member"); err != nil {
		return err
	}
	n, err := s.Store.NetworkByID(r.Context(), id)
	if err != nil {
		return err
	}
	n.Role = s.netRole(r, id)
	writeJSON(w, 200, n)
	return nil
}

func (s *Server) updateNetwork(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.needRole(r, id, "admin"); err != nil {
		return err
	}
	var req protocol.NetworkUpdateRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Name != nil && !validName(*req.Name, 64) {
		return errf(400, "invalid_name", "nome inválido")
	}
	if req.Description != nil && len(*req.Description) > 500 {
		return errf(400, "invalid_description", "descrição longa demais")
	}
	if !validPorts(req.LANPorts) {
		return errf(400, "invalid_ports", "portas inválidas")
	}
	if err := s.Store.UpdateNetwork(r.Context(), id, req); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "network.update", id, "", s.clientIP(r))
	s.Coord.Hub.Bump()
	return s.getNetwork(w, r)
}

func (s *Server) deleteNetwork(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.needRole(r, id, "owner"); err != nil {
		return err
	}
	if r.URL.Query().Get("confirm") != "true" {
		return errf(400, "confirm_required", "confirme a exclusão com ?confirm=true")
	}
	if err := s.Store.DeleteNetwork(r.Context(), id); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "network.delete", id, "", s.clientIP(r))
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.needRole(r, id, "member"); err != nil {
		return err
	}
	m, err := s.Store.Members(r.Context(), id)
	if err != nil {
		return err
	}
	for i := range m {
		m[i].Online = s.Coord.Hub.IsOnline(m[i].DeviceID, m[i].LastSeen)
		if roleRank[s.netRole(r, id)] < roleRank["admin"] {
			m[i].UserEmail = "" // membros comuns não veem e-mails alheios
		}
	}
	writeJSON(w, 200, m)
	return nil
}

func (s *Server) updateMember(w http.ResponseWriter, r *http.Request) error {
	id, dev := r.PathValue("id"), r.PathValue("dev")
	if err := s.needRole(r, id, "admin"); err != nil {
		return err
	}
	var req protocol.MemberUpdateRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Status != nil {
		if *req.Status != "active" && *req.Status != "blocked" {
			return errf(400, "invalid_status", "status deve ser active ou blocked")
		}
		if err := s.Store.SetMemberStatus(r.Context(), id, dev, *req.Status); err != nil {
			return err
		}
		s.Store.Audit(r.Context(), userFrom(r).ID, "member.status", id+"/"+dev, *req.Status, s.clientIP(r))
	}
	if req.IP != nil {
		if err := s.Store.SetMemberIP(r.Context(), id, dev, *req.IP); err != nil {
			if err == store.ErrConflict {
				return errf(409, "ip_in_use", "IP já em uso nesta rede")
			}
			if errors.Is(err, store.ErrNotFound) {
				return err
			}
			return errf(400, "invalid_ip", err.Error())
		}
		s.Store.Audit(r.Context(), userFrom(r).ID, "member.ip", id+"/"+dev, *req.IP, s.clientIP(r))
	}
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request) error {
	id, dev := r.PathValue("id"), r.PathValue("dev")
	d, err := s.Store.DeviceByID(r.Context(), dev)
	if err != nil {
		return err
	}
	if d.UserID != userFrom(r).ID { // sair com o próprio dispositivo é sempre permitido
		if err := s.needRole(r, id, "admin"); err != nil {
			return err
		}
	}
	if err := s.Store.RemoveMember(r.Context(), id, dev); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "member.remove", id+"/"+dev, "", s.clientIP(r))
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) setUserRole(w http.ResponseWriter, r *http.Request) error {
	id, uid := r.PathValue("id"), r.PathValue("uid")
	if err := s.needRole(r, id, "owner"); err != nil {
		return err
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Role != "admin" && req.Role != "member" {
		return errf(400, "invalid_role", "papel deve ser admin ou member")
	}
	if err := s.Store.SetUserRole(r.Context(), id, uid, req.Role); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "network.role", id+"/"+uid, req.Role, s.clientIP(r))
	w.WriteHeader(204)
	return nil
}

// ================= Convites =================

func (s *Server) listInvites(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.needRole(r, id, "admin"); err != nil {
		return err
	}
	l, err := s.Store.ListInvites(r.Context(), id)
	if err != nil {
		return err
	}
	writeJSON(w, 200, l)
	return nil
}

func (s *Server) createInvite(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.needRole(r, id, "admin"); err != nil {
		return err
	}
	var req protocol.InviteCreateRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.ExpiresInHours <= 0 {
		req.ExpiresInHours = 24
	}
	if req.ExpiresInHours > 24*90 || req.MaxUses < 0 || req.MaxUses > 10000 {
		return errf(400, "invalid_invite", "validade máxima 90 dias; usos entre 0 e 10000")
	}
	code := auth.NewInviteCode()
	inv, err := s.Store.CreateInvite(r.Context(), id, userFrom(r).ID, auth.HashToken(code), code[:9],
		req.MaxUses, time.Now().Add(time.Duration(req.ExpiresInHours)*time.Hour), req.RequireApproval)
	if err != nil {
		return err
	}
	inv.Code = code // exibido uma única vez; o banco guarda só o hash
	s.Store.Audit(r.Context(), userFrom(r).ID, "invite.create", id, inv.Prefix, s.clientIP(r))
	writeJSON(w, 201, inv)
	return nil
}

func (s *Server) revokeInvite(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.needRole(r, id, "admin"); err != nil {
		return err
	}
	if err := s.Store.RevokeInvite(r.Context(), id, r.PathValue("inv")); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "invite.revoke", id, r.PathValue("inv"), s.clientIP(r))
	w.WriteHeader(204)
	return nil
}

// ================= Dispositivo (token de dispositivo) =================

func (s *Server) deviceInfo(w http.ResponseWriter, r *http.Request) error {
	d := deviceFrom(r)
	d.Memberships, _ = s.Store.DeviceMemberships(r.Context(), d.ID)
	d.Online = true
	writeJSON(w, 200, d.Device)
	return nil
}

func (s *Server) deviceJoin(w http.ResponseWriter, r *http.Request) error {
	var req protocol.JoinRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if !s.loginIP.Allow("join:" + s.clientIP(r)) {
		return errRateLimited
	}
	code := auth.NormalizeInviteCode(req.Code)
	if code == "" {
		return errf(400, "invalid_invite", "código de convite inválido")
	}
	d := deviceFrom(r)
	nid, approval, err := s.Store.UseInvite(r.Context(), auth.HashToken(code))
	if err != nil {
		s.Store.Audit(r.Context(), d.UserID, "invite.fail", "", d.ID, s.clientIP(r))
		return err
	}
	n, err := s.Store.NetworkByID(r.Context(), nid)
	if err != nil {
		return err
	}
	if n.Disabled {
		return errf(403, "network_disabled", "rede desativada")
	}
	status := "active"
	if approval || n.RequireApproval {
		status = "pending"
	}
	ip, err := s.Store.JoinNetwork(r.Context(), nid, d.ID, d.UserID, status)
	if err != nil {
		return err
	}
	s.Store.Audit(r.Context(), d.UserID, "network.join", nid, d.Name+" "+ip+" "+status, s.clientIP(r))
	s.Coord.Hub.Bump()
	writeJSON(w, 200, protocol.JoinResponse{NetworkID: nid, NetworkName: n.Name, IP: ip, Status: status})
	return nil
}

func (s *Server) deviceLeave(w http.ResponseWriter, r *http.Request) error {
	d := deviceFrom(r)
	if err := s.Store.RemoveMember(r.Context(), r.PathValue("id"), d.ID); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), d.UserID, "network.leave", r.PathValue("id"), d.Name, s.clientIP(r))
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) netmap(w http.ResponseWriter, r *http.Request) error {
	s.mPolls.Add(1)
	wait := PollMax
	if v := r.URL.Query().Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return errf(400, "invalid_wait", "wait inválido")
		}
		if time.Duration(n)*time.Second < wait {
			wait = time.Duration(n) * time.Second
		}
	}
	nm, err := s.Coord.Poll(r.Context(), deviceFrom(r), r.URL.Query().Get("hash"), wait)
	if errors.Is(err, coord.ErrRevoked) {
		return errf(401, "device_revoked", "dispositivo não autorizado ou revogado")
	}
	if err != nil {
		return err
	}
	writeJSON(w, 200, nm)
	return nil
}

func validEndpoint(e string) bool {
	kind, addr, ok := strings.Cut(e, ":")
	if !ok || (kind != "stun" && kind != "local") {
		return false
	}
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Port() != 0 && !ap.Addr().IsUnspecified() && !ap.Addr().IsMulticast()
}

func (s *Server) deviceStatus(w http.ResponseWriter, r *http.Request) error {
	var req protocol.EndpointsUpdate
	if err := decode(r, &req); err != nil {
		return err
	}
	if len(req.Endpoints) > 16 {
		return errf(400, "too_many_endpoints", "no máximo 16 endpoints")
	}
	for _, e := range req.Endpoints {
		if !validEndpoint(e) {
			return errf(400, "invalid_endpoint", "endpoint inválido: "+e)
		}
	}
	if req.HomeRelay != "" {
		ok := false
		for _, rl := range s.Coord.Cfg.Relays {
			ok = ok || rl.ID == req.HomeRelay
		}
		if !ok {
			return errf(400, "invalid_relay", "relay desconhecido")
		}
	}
	if req.Stats != nil {
		if len(req.Stats.Peers) > 1024 {
			req.Stats.Peers = req.Stats.Peers[:1024]
		}
		req.Stats.UpdatedAt = time.Now().UTC()
	}
	d := deviceFrom(r)
	changed := d.HomeRelay != req.HomeRelay || strings.Join(d.Endpoints, ",") != strings.Join(req.Endpoints, ",")
	if err := s.Store.UpdateDeviceStatus(r.Context(), d.ID, req.Endpoints, req.HomeRelay, req.Stats); err != nil {
		return err
	}
	if changed {
		s.Coord.Hub.Bump() // sinalização: peers recebem os novos endpoints e iniciam sondagens
	}
	w.WriteHeader(204)
	return nil
}

func (s *Server) deviceRotate(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		WGPublicKey    protocol.Key `json:"wg_public_key"`
		DiscoPublicKey protocol.Key `json:"disco_public_key"`
	}
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.WGPublicKey.IsZero() || req.DiscoPublicKey.IsZero() {
		return errf(400, "invalid_key", "chaves inválidas")
	}
	d := deviceFrom(r)
	tok := auth.NewToken("nxd_")
	if err := s.Store.RotateDeviceKeys(r.Context(), d.ID, req.WGPublicKey, req.DiscoPublicKey, auth.HashToken(tok)); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), d.UserID, "device.rotate", d.ID, d.Name, s.clientIP(r))
	s.Coord.Hub.Bump()
	writeJSON(w, 200, protocol.DeviceRegisterResponse{DeviceID: d.ID, DeviceToken: tok})
	return nil
}

// ================= Administração global =================

func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) error {
	var st protocol.ServerStats
	var err error
	if st.Users, err = s.Store.CountUsers(r.Context()); err != nil {
		return err
	}
	st.Networks, _ = s.Store.CountNetworks(r.Context())
	st.Devices, st.DevicesOnline, _ = s.Store.CountDevices(r.Context())
	st.ActiveSessions, _ = s.Store.CountActiveSessions(r.Context())
	st.UptimeSec = int64(time.Since(s.started).Seconds())
	st.Version = s.Cfg.Version
	if s.Relays != nil {
		st.Relays = s.Relays.Status()
	}
	writeJSON(w, 200, st)
	return nil
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) error {
	l, err := s.Store.ListUsers(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, 200, l)
	return nil
}

func (s *Server) adminUpdateUser(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Disabled *bool `json:"disabled,omitempty"`
		IsAdmin  *bool `json:"is_admin,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		return err
	}
	id := r.PathValue("id")
	if id == userFrom(r).ID && ((req.Disabled != nil && *req.Disabled) || (req.IsAdmin != nil && !*req.IsAdmin)) {
		return errf(400, "self_lockout", "você não pode desativar nem rebaixar a própria conta")
	}
	if _, err := s.Store.UserByID(r.Context(), id); err != nil {
		return err
	}
	if err := s.Store.SetUserFlags(r.Context(), id, req.Disabled, req.IsAdmin); err != nil {
		return err
	}
	if req.Disabled != nil && *req.Disabled {
		_ = s.Store.RevokeUserSessions(r.Context(), id, "")
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "admin.user_update", id, "", s.clientIP(r))
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) adminResetLink(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if _, err := s.Store.UserByID(r.Context(), id); err != nil {
		return err
	}
	tok := auth.NewToken("nxk_")
	if err := s.Store.CreateRecoveryToken(r.Context(), id, auth.HashToken(tok), time.Now().Add(24*time.Hour)); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "admin.reset_link", id, "", s.clientIP(r))
	writeJSON(w, 201, map[string]string{"link": strings.TrimRight(s.Cfg.PublicURL, "/") + "/admin/#reset=" + tok, "expires_in": "24h"})
	return nil
}

func (s *Server) adminNetworks(w http.ResponseWriter, r *http.Request) error {
	l, err := s.Store.ListNetworks(r.Context(), "")
	if err != nil {
		return err
	}
	if l == nil {
		l = []*protocol.Network{}
	}
	writeJSON(w, 200, l)
	return nil
}

func (s *Server) adminUpdateNetwork(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Disabled *bool `json:"disabled,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Disabled != nil {
		if err := s.Store.SetNetworkDisabled(r.Context(), r.PathValue("id"), *req.Disabled); err != nil {
			return err
		}
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "admin.network_update", r.PathValue("id"), "", s.clientIP(r))
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) adminDeleteNetwork(w http.ResponseWriter, r *http.Request) error {
	return s.deleteNetwork(w, r)
}

func (s *Server) adminMembers(w http.ResponseWriter, r *http.Request) error {
	return s.listMembers(w, r)
}

func (s *Server) adminDevices(w http.ResponseWriter, r *http.Request) error {
	l, err := s.Store.ListDevices(r.Context(), "")
	if err != nil {
		return err
	}
	writeJSON(w, 200, s.publicDevices(l))
	return nil
}

func (s *Server) adminRevokeDevice(w http.ResponseWriter, r *http.Request) error {
	d, err := s.Store.DeviceByID(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	if err := s.revokeDevice(r, d); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}

func (s *Server) adminBlockDevice(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Blocked bool `json:"blocked"`
	}
	if err := decode(r, &req); err != nil {
		return err
	}
	if err := s.Store.SetDeviceBlocked(r.Context(), r.PathValue("id"), req.Blocked); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "admin.device_block", r.PathValue("id"), strconv.FormatBool(req.Blocked), s.clientIP(r))
	s.Coord.Hub.Bump()
	w.WriteHeader(204)
	return nil
}

func (s *Server) adminSessions(w http.ResponseWriter, r *http.Request) error {
	l, err := s.Store.ListSessions(r.Context(), "")
	if err != nil {
		return err
	}
	writeJSON(w, 200, l)
	return nil
}

func (s *Server) adminDeleteSession(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.RevokeSession(r.Context(), r.PathValue("id"), ""); err != nil {
		return err
	}
	s.Store.Audit(r.Context(), userFrom(r).ID, "admin.session_revoke", r.PathValue("id"), "", s.clientIP(r))
	w.WriteHeader(204)
	return nil
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) error {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	l, err := s.Store.ListAudit(r.Context(), limit, offset)
	if err != nil {
		return err
	}
	writeJSON(w, 200, l)
	return nil
}

func (s *Server) adminRelays(w http.ResponseWriter, r *http.Request) error {
	var st []protocol.RelayStatus
	if s.Relays != nil {
		st = s.Relays.Status()
	}
	if st == nil {
		st = []protocol.RelayStatus{}
	}
	writeJSON(w, 200, st)
	return nil
}
