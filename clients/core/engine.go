// Package core é o núcleo do cliente NEXUS VPN, comum a Windows, Linux e Android.
package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"nexusvpn/shared/protocol"
)

// SecretStore persiste o estado (com segredos) de forma protegida pelo SO.
type SecretStore interface {
	Load() ([]byte, error) // (nil, nil) se não existir
	Save([]byte) error
}

// OSConfig é o que a plataforma aplica na interface virtual.
type OSConfig struct {
	Addresses []netip.Prefix // IP virtual/prefixo de cada rede
	Routes    []netip.Prefix // sub-redes (split tunnel)
	DNS       []netip.Addr   // DNS interno virtual
	Domains   []string       // sufixo DNS (ex.: nexus)
	MTU       int
	// LANBroadcast: alguma rede tem descoberta LAN ativa (Windows prioriza a
	// interface para broadcast 255.255.255.255).
	LANBroadcast bool
}

func (c OSConfig) key() string { b, _ := json.Marshal(c); return string(b) }

// Platform cria/configura a interface TUN. Configure recebe o TUN atual (nil na primeira vez)
// e devolve um novo TUN quando precisou recriá-lo (Android), ou nil para manter.
type Platform interface {
	Configure(cfg OSConfig, current tun.Device) (tun.Device, error)
	Close() error
}

type Settings struct {
	AutoConnect bool `json:"auto_connect"`
	ListenPort  int  `json:"listen_port"`
	MTU         int  `json:"mtu"` // 0 = valor do servidor
	DNS         bool `json:"dns"`
	ForceRelay  bool `json:"force_relay"`
}

type State struct {
	ServerURL     string           `json:"server_url"`
	Email         string           `json:"email"`
	AccessToken   string           `json:"access_token"`
	RefreshToken  string           `json:"refresh_token"`
	DeviceID      string           `json:"device_id"`
	DeviceToken   string           `json:"device_token"`
	DeviceName    string           `json:"device_name"`
	WGPrivate     protocol.Key     `json:"wg_private"`
	DiscoPrivate  protocol.Key     `json:"disco_private"`
	Netmap        *protocol.Netmap `json:"netmap,omitempty"`
	NetmapAt      time.Time        `json:"netmap_at"`
	Settings      Settings         `json:"settings"`
	WantConnected bool             `json:"want_connected"`
}

type Options struct {
	Store         SecretStore
	Platform      Platform
	Log           *slog.Logger
	OS            string
	Version       string
	Protect       func(fd int) bool
	AllowInsecure bool // permite http:// fora da rede local (somente testes)
	DNSForward    func(q []byte) ([]byte, error)
}

// Engine orquestra controle, WireGuard, magicsock e plataforma.
type Engine struct {
	opt Options
	log *slog.Logger

	mu      sync.Mutex
	st      State
	ctl     *Control
	state   string // disconnected | connecting | connected | error
	lastErr string
	since   time.Time
	offline bool
	cancel  context.CancelFunc
	done    chan struct{}
	ms      *Magicsock
	dev     *device.Device
	tw      *TunWrapper
	nm      *protocol.Netmap
	osKey   string
	wgPeers map[protocol.Key]string
	kick    chan struct{}
	rates   rateSampler
}

func NewEngine(opt Options) (*Engine, error) {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	e := &Engine{opt: opt, log: opt.Log, state: "disconnected", kick: make(chan struct{}, 1)}
	if b, err := opt.Store.Load(); err != nil {
		return nil, fmt.Errorf("estado local ilegível: %w", err)
	} else if len(b) > 0 {
		if err := json.Unmarshal(b, &e.st); err != nil {
			return nil, fmt.Errorf("estado local corrompido: %w", err)
		}
	} else {
		e.st.Settings = Settings{AutoConnect: true, DNS: true}
	}
	if e.st.ServerURL != "" {
		e.ctl = NewControl(e.st.ServerURL, opt.Version, opt.OS, nil)
	}
	return e, nil
}

func (e *Engine) saveLocked() {
	b, _ := json.Marshal(e.st)
	if err := e.opt.Store.Save(b); err != nil {
		e.log.Error("falha ao salvar estado", "err", err)
	}
}

// ======================= Conta e dispositivo =======================

type AuthRequest struct {
	ServerURL  string `json:"server_url"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	TOTP       string `json:"totp,omitempty"`
	Name       string `json:"name,omitempty"`        // cadastro
	DeviceName string `json:"device_name,omitempty"` // padrão: nome do computador
	Register   bool   `json:"register,omitempty"`
}

// Login autentica (ou cadastra) e registra este dispositivo se necessário.
func (e *Engine) Login(ctx context.Context, r AuthRequest) error {
	base, err := ValidateServerURL(r.ServerURL, e.opt.AllowInsecure)
	if err != nil {
		return err
	}
	ctl := NewControl(base, e.opt.Version, e.opt.OS, nil)
	var tr protocol.TokenResponse
	if r.Register {
		err = ctl.Do(ctx, "POST", "/v1/auth/register", "", protocol.RegisterRequest{Email: r.Email, Password: r.Password, Name: r.Name}, &tr)
	} else {
		err = ctl.Do(ctx, "POST", "/v1/auth/login", "", protocol.LoginRequest{Email: r.Email, Password: r.Password, TOTP: r.TOTP}, &tr)
	}
	if err != nil {
		return err
	}
	e.Disconnect()
	e.mu.Lock()
	defer e.mu.Unlock()
	sameAccount := e.st.ServerURL == base && strings.EqualFold(e.st.Email, tr.User.Email) && e.st.DeviceToken != ""
	e.ctl = ctl
	e.st.ServerURL, e.st.Email, e.st.AccessToken, e.st.RefreshToken = base, tr.User.Email, tr.AccessToken, tr.RefreshToken
	if !sameAccount {
		name := r.DeviceName
		if name == "" {
			name, _ = os.Hostname()
		}
		if name == "" {
			name = "dispositivo"
		}
		wg, _ := protocol.NewPrivateKey()
		disco, _ := protocol.NewPrivateKey()
		var dr protocol.DeviceRegisterResponse
		err := ctl.Do(ctx, "POST", "/v1/devices", "Bearer "+tr.AccessToken, protocol.DeviceRegisterRequest{
			Name: name, OS: e.opt.OS, ClientVersion: e.opt.Version, WGPublicKey: wg.Public(), DiscoPublicKey: disco.Public()}, &dr)
		if err != nil {
			e.saveLocked()
			return fmt.Errorf("falha ao registrar o dispositivo: %w", err)
		}
		e.st.DeviceID, e.st.DeviceToken, e.st.DeviceName = dr.DeviceID, dr.DeviceToken, name
		e.st.WGPrivate, e.st.DiscoPrivate = wg, disco
		e.st.Netmap, e.st.NetmapAt = nil, time.Time{}
	}
	e.lastErr = ""
	e.saveLocked()
	e.log.Info("sessão iniciada", "device", e.st.DeviceName)
	return nil
}

// Logout remove o dispositivo do servidor (se possível) e apaga as credenciais locais.
func (e *Engine) Logout(ctx context.Context) error {
	e.Disconnect()
	e.mu.Lock()
	ctl, devID := e.ctl, e.st.DeviceID
	e.mu.Unlock()
	if ctl != nil && devID != "" {
		if _, _, err := e.UserAPI(ctx, "DELETE", "/v1/devices/"+devID, nil); err != nil {
			e.log.Warn("não foi possível remover o dispositivo no servidor", "err", err)
		}
		_, _, _ = e.UserAPI(ctx, "POST", "/v1/auth/logout", nil)
	}
	e.mu.Lock()
	settings := e.st.Settings
	server := e.st.ServerURL
	e.st = State{Settings: settings, ServerURL: server}
	e.saveLocked()
	e.mu.Unlock()
	return nil
}

// UserAPI encaminha chamadas da interface à API com o token do usuário (renova se expirado).
func (e *Engine) UserAPI(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	e.mu.Lock()
	ctl, access := e.ctl, e.st.AccessToken
	e.mu.Unlock()
	if ctl == nil || access == "" {
		return 401, []byte(`{"error":"faça login primeiro","code":"not_logged_in"}`), nil
	}
	status, b, err := ctl.Raw(ctx, method, path, "Bearer "+access, body)
	if err != nil || status != 401 {
		return status, b, err
	}
	if err := e.refresh(ctx); err != nil {
		return 401, []byte(`{"error":"sessão expirada; faça login novamente","code":"session_expired"}`), nil
	}
	e.mu.Lock()
	access = e.st.AccessToken
	e.mu.Unlock()
	return ctl.Raw(ctx, method, path, "Bearer "+access, body)
}

func (e *Engine) refresh(ctx context.Context) error {
	e.mu.Lock()
	ctl, rt := e.ctl, e.st.RefreshToken
	e.mu.Unlock()
	if rt == "" {
		return errors.New("sem refresh token")
	}
	var tr protocol.TokenResponse
	if err := ctl.Do(ctx, "POST", "/v1/auth/refresh", "", protocol.RefreshRequest{RefreshToken: rt}, &tr); err != nil {
		e.mu.Lock()
		e.st.AccessToken, e.st.RefreshToken = "", ""
		e.saveLocked()
		e.mu.Unlock()
		return err
	}
	e.mu.Lock()
	e.st.AccessToken, e.st.RefreshToken = tr.AccessToken, tr.RefreshToken
	e.saveLocked()
	e.mu.Unlock()
	return nil
}

func (e *Engine) deviceToken() (*Control, string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ctl == nil || e.st.DeviceToken == "" {
		return nil, "", errors.New("dispositivo não registrado: faça login")
	}
	return e.ctl, e.st.DeviceToken, nil
}

// Join ingressa este dispositivo numa rede via convite.
func (e *Engine) Join(ctx context.Context, code string) (*protocol.JoinResponse, error) {
	ctl, tok, err := e.deviceToken()
	if err != nil {
		return nil, err
	}
	var jr protocol.JoinResponse
	if err := ctl.Do(ctx, "POST", "/v1/device/join", "Device "+tok, protocol.JoinRequest{Code: code}, &jr); err != nil {
		return nil, err
	}
	return &jr, nil
}

func (e *Engine) Leave(ctx context.Context, networkID string) error {
	ctl, tok, err := e.deviceToken()
	if err != nil {
		return err
	}
	return ctl.Do(ctx, "POST", "/v1/device/leave/"+networkID, "Device "+tok, nil, nil)
}

// RotateKeys gera novas chaves (rotação de credenciais) e reconecta.
func (e *Engine) RotateKeys(ctx context.Context) error {
	ctl, tok, err := e.deviceToken()
	if err != nil {
		return err
	}
	wg, _ := protocol.NewPrivateKey()
	disco, _ := protocol.NewPrivateKey()
	var dr protocol.DeviceRegisterResponse
	if err := ctl.Do(ctx, "POST", "/v1/device/rotate", "Device "+tok, map[string]protocol.Key{"wg_public_key": wg.Public(), "disco_public_key": disco.Public()}, &dr); err != nil {
		return err
	}
	was := e.Connected()
	e.Disconnect()
	e.mu.Lock()
	e.st.WGPrivate, e.st.DiscoPrivate, e.st.DeviceToken = wg, disco, dr.DeviceToken
	e.saveLocked()
	e.mu.Unlock()
	if was {
		return e.Connect()
	}
	return nil
}

func (e *Engine) Settings() Settings {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st.Settings
}

func (e *Engine) SetSettings(s Settings) error {
	if s.MTU != 0 && (s.MTU < 1200 || s.MTU > 1420) {
		return errors.New("MTU deve estar entre 1200 e 1420")
	}
	if s.ListenPort < 0 || s.ListenPort > 65535 {
		return errors.New("porta inválida")
	}
	e.mu.Lock()
	old := e.st.Settings
	e.st.Settings = s
	e.saveLocked()
	ms := e.ms
	e.mu.Unlock()
	if ms != nil {
		ms.ForceRelay.Store(s.ForceRelay)
	}
	if e.Connected() && (old.MTU != s.MTU || old.ListenPort != s.ListenPort || old.DNS != s.DNS) {
		e.Disconnect()
		return e.Connect()
	}
	return nil
}

// ======================= Conexão =======================

func (e *Engine) Connected() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cancel != nil
}

// WantConnected indica se o usuário deixou a VPN ligada (reconexão após reinício).
func (e *Engine) WantConnected() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st.WantConnected && e.st.Settings.AutoConnect && e.st.DeviceToken != ""
}

func (e *Engine) Connect() error {
	e.mu.Lock()
	if e.cancel != nil {
		e.mu.Unlock()
		return nil
	}
	if e.st.DeviceToken == "" {
		e.mu.Unlock()
		return errors.New("faça login antes de conectar")
	}
	ms, err := NewMagicsock(MagicsockConfig{Port: uint16(e.st.Settings.ListenPort), Protect: e.opt.Protect, Log: e.log}, e.st.DiscoPrivate)
	if err != nil && e.st.Settings.ListenPort != 0 {
		e.log.Warn("porta UDP ocupada; usando porta aleatória", "port", e.st.Settings.ListenPort, "err", err)
		ms, err = NewMagicsock(MagicsockConfig{Protect: e.opt.Protect, Log: e.log}, e.st.DiscoPrivate)
	}
	if err != nil {
		e.mu.Unlock()
		return fmt.Errorf("socket UDP: %w", err)
	}
	ms.ForceRelay.Store(e.st.Settings.ForceRelay)
	ctx, cancel := context.WithCancel(context.Background())
	e.ms, e.cancel, e.done = ms, cancel, make(chan struct{})
	e.state, e.lastErr, e.since, e.osKey, e.wgPeers = "connecting", "", time.Now(), "", map[protocol.Key]string{}
	e.st.WantConnected = true
	e.saveLocked()
	ms.OnEndpointsChanged = e.kickStatus
	done := e.done
	e.mu.Unlock()
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); e.netmapLoop(ctx) }()
		go func() { defer wg.Done(); e.statusLoop(ctx) }()
		wg.Wait()
	}()
	return nil
}

// Disconnect desliga por ação do usuário (não reconecta no próximo início).
func (e *Engine) Disconnect() {
	e.disconnect(true)
}

// Shutdown desliga preservando a intenção do usuário (reconecta após reinício).
func (e *Engine) Shutdown() {
	e.disconnect(false)
}

func (e *Engine) disconnect(userAction bool) {
	e.mu.Lock()
	cancel, done := e.cancel, e.done
	e.cancel = nil
	if userAction {
		e.st.WantConnected = false
		e.saveLocked()
	}
	e.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
	e.mu.Lock()
	if e.dev != nil {
		e.dev.Close() // fecha também o TUN (Wintun remove IPs e rotas)
		e.dev = nil
	}
	if e.ms != nil {
		e.ms.Close()
		e.ms = nil
	}
	e.tw, e.nm = nil, nil
	if e.state != "error" {
		e.state = "disconnected"
	}
	e.mu.Unlock()
	_ = e.opt.Platform.Close()
	e.log.Info("desconectado")
}

func (e *Engine) fail(msg string) {
	e.mu.Lock()
	e.state, e.lastErr = "error", msg
	e.mu.Unlock()
	e.log.Error(msg)
}

func (e *Engine) kickStatus() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// NetworkChanged deve ser chamado pela plataforma quando a rede física muda.
func (e *Engine) NetworkChanged() {
	e.mu.Lock()
	ms := e.ms
	e.mu.Unlock()
	if ms != nil {
		ms.NetworkChanged()
	}
	e.kickStatus()
}

func (e *Engine) netmapLoop(ctx context.Context) {
	ctl, tok, err := e.deviceToken()
	if err != nil {
		e.fail(err.Error())
		return
	}
	// modo offline: aplica o último netmap válido enquanto a API não responde
	e.mu.Lock()
	cached, cachedAt := e.st.Netmap, e.st.NetmapAt
	e.mu.Unlock()
	if cached != nil && time.Since(cachedAt) < time.Duration(cached.CacheTTLSec)*time.Second {
		if err := e.apply(ctx, cached); err != nil {
			e.log.Warn("netmap em cache não aplicado", "err", err)
		}
	}
	hash, backoff := "", time.Second
	for ctx.Err() == nil {
		wait := 25
		if hash == "" {
			wait = 0
		}
		nm, err := ctl.Netmap(ctx, tok, hash, wait)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if IsAPICode(err, "device_revoked") || IsAPICode(err, "user_disabled") {
				e.mu.Lock()
				e.st.DeviceToken, e.st.Netmap = "", nil
				e.saveLocked()
				e.mu.Unlock()
				e.fail("Este dispositivo foi revogado ou a conta foi desativada. Faça login novamente.")
				go e.disconnect(false)
				return
			}
			if IsAPICode(err, "device_blocked") {
				e.fail("Dispositivo bloqueado pelo administrador.")
			} else {
				e.mu.Lock()
				e.offline = true
				if e.state == "connecting" {
					e.lastErr = "servidor de controle indisponível: " + err.Error()
				}
				e.mu.Unlock()
				e.log.Warn("netmap", "err", err, "retry_in", backoff)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		e.mu.Lock()
		e.offline = false
		e.mu.Unlock()
		if err := e.apply(ctx, nm); err != nil {
			e.fail("falha ao aplicar configuração: " + err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			hash = ""
			continue
		}
		e.mu.Lock()
		if nm.Hash != hash {
			e.st.Netmap, e.st.NetmapAt = nm, time.Now()
			e.saveLocked()
		}
		e.mu.Unlock()
		hash = nm.Hash
	}
}

func (e *Engine) apply(ctx context.Context, nm *protocol.Netmap) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ms == nil {
		return errors.New("desconectado")
	}
	mtu := nm.MTU
	if e.st.Settings.MTU != 0 {
		mtu = e.st.Settings.MTU
	}
	if mtu == 0 {
		mtu = 1280
	}
	var cfg OSConfig
	cfg.MTU = mtu
	var pnets []PolicyNetwork
	var excl []netip.Prefix
	for _, n := range nm.Self.Networks {
		if n.Status != "active" {
			continue
		}
		pfx, err1 := netip.ParsePrefix(n.CIDR)
		ip, err2 := netip.ParseAddr(n.IP)
		dns, _ := netip.ParseAddr(n.DNSIP)
		if err1 != nil || err2 != nil {
			continue
		}
		cfg.Addresses = append(cfg.Addresses, netip.PrefixFrom(ip, pfx.Bits()))
		cfg.Routes = append(cfg.Routes, pfx)
		if e.st.Settings.DNS && dns.IsValid() {
			cfg.DNS = append(cfg.DNS, dns)
		}
		excl = append(excl, pfx)
		cfg.LANBroadcast = cfg.LANBroadcast || n.LANDiscovery
		pnets = append(pnets, PolicyNetwork{ID: n.ID, Name: n.Name, Prefix: pfx, SelfIP: ip, DNSIP: dns, LANDiscovery: n.LANDiscovery, LANPorts: n.LANPorts})
	}
	if len(cfg.DNS) > 0 {
		cfg.Domains = []string{nm.DNSSuffix}
	}
	e.ms.SetExclusions(excl)
	e.nm = nm

	if len(cfg.Addresses) > 0 {
		if k := cfg.key(); k != e.osKey {
			var cur tun.Device
			if e.tw != nil {
				cur = e.tw.Device
			}
			nt, err := e.opt.Platform.Configure(cfg, cur)
			if err != nil {
				return err
			}
			if nt != nil && e.dev != nil { // plataforma recriou o TUN (Android)
				e.dev.Close()
				e.dev, e.tw = nil, nil
			}
			if e.dev == nil {
				if nt == nil {
					return errors.New("plataforma não forneceu interface TUN")
				}
				e.tw = NewTunWrapper(nt)
				e.tw.Forward = e.opt.DNSForward
				e.dev = device.NewDevice(e.tw, e.ms.Bind(), e.wgLogger())
				e.wgPeers = map[protocol.Key]string{}
				conf := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", e.st.WGPrivate.Hex(), e.ms.Port())
				if err := e.dev.IpcSet(conf); err != nil {
					return err
				}
				if err := e.dev.Up(); err != nil {
					return err
				}
			}
			e.osKey = k
			e.log.Info("interface configurada", "enderecos", fmt.Sprint(cfg.Addresses), "mtu", cfg.MTU)
		}
	}
	// política (isolamento + DNS) e peers
	var ppeers []PolicyPeer
	want := map[protocol.Key]string{}
	activeNet := map[string]bool{}
	for _, n := range pnets {
		activeNet[n.ID] = true
	}
	for _, p := range nm.Peers {
		var ips []string
		for _, ip := range p.IPs {
			if !activeNet[ip.NetworkID] {
				continue
			}
			a, err := netip.ParseAddr(ip.IP)
			if err != nil {
				continue
			}
			ips = append(ips, a.String()+"/32")
			ppeers = append(ppeers, PolicyPeer{Name: p.Name, NetworkID: ip.NetworkID, IP: a})
		}
		if len(ips) > 0 {
			sort.Strings(ips)
			want[p.WGPublicKey] = strings.Join(ips, ",")
		}
	}
	e.ms.SetNetmap(nm)
	if e.tw != nil {
		e.tw.SetPolicy(nm.Self.Name, nm.DNSSuffix, pnets, ppeers)
	}
	if e.dev != nil {
		var b strings.Builder
		for k := range e.wgPeers {
			if _, ok := want[k]; !ok {
				fmt.Fprintf(&b, "public_key=%s\nremove=true\n", k.Hex())
			}
		}
		for k, ips := range want {
			if e.wgPeers[k] == ips {
				continue
			}
			fmt.Fprintf(&b, "public_key=%s\nendpoint=%s\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\n", k.Hex(), EndpointString(k))
			for _, ip := range strings.Split(ips, ",") {
				fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
			}
		}
		if b.Len() > 0 {
			if err := e.dev.IpcSet(b.String()); err != nil {
				return err
			}
		}
		e.wgPeers = want
	}
	if e.state != "error" || e.lastErr == "" || strings.HasPrefix(e.lastErr, "servidor de controle") {
		e.state, e.lastErr = "connected", ""
	}
	return nil
}

func (e *Engine) wgLogger() *device.Logger {
	return &device.Logger{
		Verbosef: func(f string, a ...any) { e.log.Debug("wg: " + fmt.Sprintf(f, a...)) },
		Errorf:   func(f string, a ...any) { e.log.Warn("wg: " + fmt.Sprintf(f, a...)) },
	}
}

func (e *Engine) statusLoop(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	sample := time.NewTicker(time.Second)
	defer sample.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sample.C:
			st := e.Status()
			e.rates.add(st.RxBytes, st.TxBytes)
			continue
		case <-t.C:
		case <-e.kick:
		}
		e.publishStatus(ctx)
	}
}

func (e *Engine) publishStatus(ctx context.Context) {
	e.mu.Lock()
	ms := e.ms
	e.mu.Unlock()
	ctl, tok, err := e.deviceToken()
	if err != nil || ms == nil {
		return
	}
	eps, home := ms.Endpoints()
	st := e.Status()
	ds := &protocol.DeviceStats{RxBytes: st.RxBytes, TxBytes: st.TxBytes}
	for _, p := range st.Peers {
		ds.Peers = append(ds.Peers, protocol.PeerStats{DeviceID: p.DeviceID, Path: p.Path, LatencyMS: p.LatencyMS, RxBytes: p.RxBytes, TxBytes: p.TxBytes})
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ctl.Do(cctx, "POST", "/v1/device/status", "Device "+tok, protocol.EndpointsUpdate{Endpoints: eps, HomeRelay: home, Stats: ds}, nil); err != nil && ctx.Err() == nil {
		e.log.Debug("status não publicado", "err", err)
	}
}

// ======================= Status =======================

type PeerStatus struct {
	DeviceID      string    `json:"device_id"`
	Name          string    `json:"name"`
	OS            string    `json:"os"`
	IPs           []string  `json:"ips"`
	Online        bool      `json:"online"`
	Path          string    `json:"path"` // direct | relay | probing | offline
	LatencyMS     float64   `json:"latency_ms"`
	Endpoint      string    `json:"endpoint,omitempty"`
	RxBytes       uint64    `json:"rx_bytes"`
	TxBytes       uint64    `json:"tx_bytes"`
	LastHandshake time.Time `json:"last_handshake,omitempty"`
}

type StatusInfo struct {
	State       string                 `json:"state"`
	Error       string                 `json:"error,omitempty"`
	Offline     bool                   `json:"offline"`
	ServerURL   string                 `json:"server_url"`
	Email       string                 `json:"email"`
	LoggedIn    bool                   `json:"logged_in"`
	DeviceID    string                 `json:"device_id"`
	DeviceName  string                 `json:"device_name"`
	Since       time.Time              `json:"since,omitempty"`
	Networks    []protocol.SelfNetwork `json:"networks"`
	Peers       []PeerStatus           `json:"peers"`
	RxBytes     uint64                 `json:"rx_bytes"`
	TxBytes     uint64                 `json:"tx_bytes"`
	RxRate      float64                `json:"rx_rate"`
	TxRate      float64                `json:"tx_rate"`
	OnlinePeers int                    `json:"online_peers"`
	ListenPort  int                    `json:"listen_port"`
	Endpoints   []string               `json:"endpoints"`
	HomeRelay   string                 `json:"home_relay"`
	Counters    map[string]uint64      `json:"counters,omitempty"`
	Version     string                 `json:"version"`
}

func (e *Engine) Status() StatusInfo {
	e.mu.Lock()
	s := StatusInfo{State: e.state, Error: e.lastErr, Offline: e.offline, ServerURL: e.st.ServerURL, Email: e.st.Email,
		LoggedIn: e.st.DeviceToken != "", DeviceID: e.st.DeviceID, DeviceName: e.st.DeviceName, Networks: []protocol.SelfNetwork{}, Peers: []PeerStatus{}, Version: e.opt.Version}
	if e.cancel != nil {
		s.Since = e.since
	}
	nm, ms, dev, tw := e.nm, e.ms, e.dev, e.tw
	e.mu.Unlock()
	s.RxRate, s.TxRate = e.rates.rate()
	if nm == nil || ms == nil {
		return s
	}
	s.Networks = nm.Self.Networks
	s.ListenPort = int(ms.Port())
	s.Endpoints, s.HomeRelay = ms.Endpoints()
	if tw != nil {
		s.Counters = tw.Counters()
	}
	wgStats := map[string]wgPeerStat{}
	if dev != nil {
		wgStats = parseIpcGet(dev)
	}
	paths := ms.PeerPaths()
	for _, p := range nm.Peers {
		ps := PeerStatus{DeviceID: p.DeviceID, Name: p.Name, OS: p.OS, Online: p.Online}
		for _, ip := range p.IPs {
			ps.IPs = append(ps.IPs, ip.IP)
		}
		if pp, ok := paths[p.WGPublicKey]; ok {
			ps.Path, ps.LatencyMS, ps.Endpoint = pp.Path, pp.LatencyMS, pp.Addr
		}
		if w, ok := wgStats[p.WGPublicKey.Hex()]; ok {
			ps.RxBytes, ps.TxBytes, ps.LastHandshake = w.rx, w.tx, w.hs
			s.RxBytes += w.rx
			s.TxBytes += w.tx
		}
		if !p.Online && time.Since(ps.LastHandshake) > 3*time.Minute {
			ps.Path = "offline"
		}
		if ps.Path != "offline" && p.Online {
			s.OnlinePeers++
		}
		s.Peers = append(s.Peers, ps)
	}
	return s
}

type wgPeerStat struct {
	rx, tx uint64
	hs     time.Time
}

func parseIpcGet(dev *device.Device) map[string]wgPeerStat {
	out := map[string]wgPeerStat{}
	txt, err := dev.IpcGet()
	if err != nil {
		return out
	}
	var cur string
	var st wgPeerStat
	sc := bufio.NewScanner(strings.NewReader(txt))
	flush := func() {
		if cur != "" {
			out[cur] = st
		}
	}
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			cur, st = v, wgPeerStat{}
		case "rx_bytes":
			st.rx, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			st.tx, _ = strconv.ParseUint(v, 10, 64)
		case "last_handshake_time_sec":
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				st.hs = time.Unix(n, 0)
			}
		}
	}
	flush()
	return out
}

type rateSampler struct {
	mu             sync.Mutex
	lastRx, lastTx uint64
	lastAt         time.Time
	rx, tx         float64
}

func (r *rateSampler) add(rx, tx uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if !r.lastAt.IsZero() && rx >= r.lastRx && tx >= r.lastTx {
		dt := now.Sub(r.lastAt).Seconds()
		if dt > 0 {
			r.rx, r.tx = float64(rx-r.lastRx)/dt, float64(tx-r.lastTx)/dt
		}
	}
	r.lastRx, r.lastTx, r.lastAt = rx, tx, now
}

func (r *rateSampler) rate() (float64, float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.lastAt) > 5*time.Second {
		return 0, 0
	}
	return r.rx, r.tx
}

// Diagnostics devolve informações para a tela de diagnóstico (sem segredos).
func (e *Engine) Diagnostics() map[string]any {
	st := e.Status()
	e.mu.Lock()
	settings := e.st.Settings
	wgPub := e.st.WGPrivate.Public()
	e.mu.Unlock()
	return map[string]any{"status": st, "settings": settings, "wg_public_key": wgPub.String(), "go_os": e.opt.OS}
}
