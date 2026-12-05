package protocol

import "time"

// Versão do protocolo de controle.
const APIVersion = "v1"

// ---- Contas ----

type RegisterRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	TOTP     string `json:"totp,omitempty"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	User         User   `json:"user"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type User struct {
	ID          string    `json:"id"`
	Email       string    `json:"email"`
	Name        string    `json:"name"`
	IsAdmin     bool      `json:"is_admin"`
	MFAEnabled  bool      `json:"mfa_enabled"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"created_at"`
	LastLoginAt time.Time `json:"last_login_at,omitempty"`
}

type ChangePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

type MFASetupResponse struct {
	Secret string `json:"secret"`
	URI    string `json:"otpauth_uri"`
}

type MFAConfirmRequest struct {
	Code string `json:"code"`
}

type RecoveryRequest struct {
	Email string `json:"email"`
}

type RecoveryResetRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

type Session struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	UserAgent string    `json:"user_agent"`
	IP        string    `json:"ip"`
	UserEmail string    `json:"user_email,omitempty"`
	Current   bool      `json:"current"`
}

// ---- Dispositivos ----

type DeviceRegisterRequest struct {
	Name           string `json:"name"`
	OS             string `json:"os"`
	ClientVersion  string `json:"client_version"`
	WGPublicKey    Key    `json:"wg_public_key"`
	DiscoPublicKey Key    `json:"disco_public_key"`
}

type DeviceRegisterResponse struct {
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
}

type Device struct {
	ID            string       `json:"id"`
	UserID        string       `json:"user_id"`
	UserEmail     string       `json:"user_email,omitempty"`
	Name          string       `json:"name"`
	OS            string       `json:"os"`
	ClientVersion string       `json:"client_version"`
	WGPublicKey   Key          `json:"wg_public_key"`
	Online        bool         `json:"online"`
	Blocked       bool         `json:"blocked"`
	Revoked       bool         `json:"revoked"`
	LastSeen      time.Time    `json:"last_seen"`
	CreatedAt     time.Time    `json:"created_at"`
	Endpoints     []string     `json:"endpoints,omitempty"`
	HomeRelay     string       `json:"home_relay,omitempty"`
	Memberships   []Membership `json:"memberships,omitempty"`
	Stats         *DeviceStats `json:"stats,omitempty"`
}

type Membership struct {
	NetworkID   string `json:"network_id"`
	NetworkName string `json:"network_name"`
	IP          string `json:"ip"`
	Status      string `json:"status"` // active | pending | blocked
}

type RenameRequest struct {
	Name string `json:"name"`
}

// ---- Redes ----

type Network struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	CIDR            string    `json:"cidr"`
	OwnerID         string    `json:"owner_id"`
	Role            string    `json:"role,omitempty"` // owner | admin | member
	LANDiscovery    bool      `json:"lan_discovery"`
	LANPorts        []int     `json:"lan_ports"`
	RequireApproval bool      `json:"require_approval"`
	Disabled        bool      `json:"disabled"`
	CreatedAt       time.Time `json:"created_at"`
	DeviceCount     int       `json:"device_count"`
	OnlineCount     int       `json:"online_count"`
}

type NetworkCreateRequest struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	CIDR         string `json:"cidr,omitempty"`
	LANDiscovery bool   `json:"lan_discovery"`
	LANPorts     []int  `json:"lan_ports,omitempty"`
}

type NetworkUpdateRequest struct {
	Name            *string `json:"name,omitempty"`
	Description     *string `json:"description,omitempty"`
	LANDiscovery    *bool   `json:"lan_discovery,omitempty"`
	LANPorts        []int   `json:"lan_ports,omitempty"`
	RequireApproval *bool   `json:"require_approval,omitempty"`
}

type NetworkMember struct {
	DeviceID   string       `json:"device_id"`
	DeviceName string       `json:"device_name"`
	OS         string       `json:"os"`
	UserID     string       `json:"user_id"`
	UserEmail  string       `json:"user_email"`
	UserRole   string       `json:"user_role"`
	IP         string       `json:"ip"`
	Status     string       `json:"status"`
	Online     bool         `json:"online"`
	LastSeen   time.Time    `json:"last_seen"`
	Stats      *DeviceStats `json:"stats,omitempty"`
}

type MemberUpdateRequest struct {
	Status *string `json:"status,omitempty"` // active | blocked
	IP     *string `json:"ip,omitempty"`
}

type InviteCreateRequest struct {
	MaxUses         int  `json:"max_uses"`         // 0 = ilimitado
	ExpiresInHours  int  `json:"expires_in_hours"` // 0 = 24 h
	RequireApproval bool `json:"require_approval"`
}

type Invite struct {
	ID              string    `json:"id"`
	NetworkID       string    `json:"network_id"`
	Code            string    `json:"code,omitempty"` // só retornado na criação
	Prefix          string    `json:"prefix"`
	MaxUses         int       `json:"max_uses"`
	Uses            int       `json:"uses"`
	ExpiresAt       time.Time `json:"expires_at"`
	Revoked         bool      `json:"revoked"`
	RequireApproval bool      `json:"require_approval"`
	CreatedAt       time.Time `json:"created_at"`
}

type JoinRequest struct {
	Code string `json:"code"`
}

type JoinResponse struct {
	NetworkID   string `json:"network_id"`
	NetworkName string `json:"network_name"`
	IP          string `json:"ip"`
	Status      string `json:"status"`
}

// ---- Netmap / sinalização ----

type Netmap struct {
	Version     int64       `json:"version"`
	Hash        string      `json:"hash"`
	GeneratedAt time.Time   `json:"generated_at"`
	Self        SelfInfo    `json:"self"`
	Peers       []Peer      `json:"peers"`
	Relays      []RelayInfo `json:"relays"`
	RelayToken  string      `json:"relay_token"` // token de dispositivo (base64)
	DNSSuffix   string      `json:"dns_suffix"`
	MTU         int         `json:"mtu"`
	CacheTTLSec int         `json:"cache_ttl_sec"`
}

type SelfInfo struct {
	DeviceID string        `json:"device_id"`
	Name     string        `json:"name"`
	Networks []SelfNetwork `json:"networks"`
}

type SelfNetwork struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	CIDR         string `json:"cidr"`
	IP           string `json:"ip"`
	DNSIP        string `json:"dns_ip"`
	Status       string `json:"status"`
	LANDiscovery bool   `json:"lan_discovery"`
	LANPorts     []int  `json:"lan_ports"`
}

type PeerIP struct {
	NetworkID string `json:"network_id"`
	IP        string `json:"ip"`
}

type Peer struct {
	DeviceID       string    `json:"device_id"`
	Name           string    `json:"name"`
	OS             string    `json:"os"`
	WGPublicKey    Key       `json:"wg_public_key"`
	DiscoPublicKey Key       `json:"disco_public_key"`
	IPs            []PeerIP  `json:"ips"`
	Endpoints      []string  `json:"endpoints"`
	Online         bool      `json:"online"`
	LastSeen       time.Time `json:"last_seen"`
	HomeRelay      string    `json:"home_relay"`
	PairToken      string    `json:"pair_token"` // autoriza self→peer no relay (base64)
}

type RelayInfo struct {
	ID       string `json:"id"`
	Region   string `json:"region"`
	Addr     string `json:"addr"`      // host:porta UDP do relay
	STUNAddr string `json:"stun_addr"` // host:porta UDP do STUN
}

type EndpointsUpdate struct {
	Endpoints []string     `json:"endpoints"`
	HomeRelay string       `json:"home_relay"`
	Stats     *DeviceStats `json:"stats,omitempty"`
}

type DeviceStats struct {
	RxBytes   uint64      `json:"rx_bytes"`
	TxBytes   uint64      `json:"tx_bytes"`
	Peers     []PeerStats `json:"peers,omitempty"`
	UpdatedAt time.Time   `json:"updated_at"`
}

type PeerStats struct {
	DeviceID  string  `json:"device_id"`
	Path      string  `json:"path"` // direct | relay | probing | offline
	LatencyMS float64 `json:"latency_ms"`
	RxBytes   uint64  `json:"rx_bytes"`
	TxBytes   uint64  `json:"tx_bytes"`
}

// ---- Administração ----

type AuditEntry struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	ActorID string    `json:"actor_id"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Detail  string    `json:"detail"`
	IP      string    `json:"ip"`
}

type RelayStatus struct {
	RelayInfo
	Healthy   bool      `json:"healthy"`
	CheckedAt time.Time `json:"checked_at"`
	Clients   int       `json:"clients"`
	RxBytes   uint64    `json:"rx_bytes"`
	TxBytes   uint64    `json:"tx_bytes"`
	Error     string    `json:"error,omitempty"`
}

type ServerStats struct {
	Users          int           `json:"users"`
	Networks       int           `json:"networks"`
	Devices        int           `json:"devices"`
	DevicesOnline  int           `json:"devices_online"`
	ActiveSessions int           `json:"active_sessions"`
	Relays         []RelayStatus `json:"relays"`
	UptimeSec      int64         `json:"uptime_sec"`
	Version        string        `json:"version"`
}

type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}
