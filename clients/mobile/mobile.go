//go:build linux

// Package mobile é a ponte gomobile do núcleo NEXUS para o Android.
//
// O app Kotlin implementa Host (VpnService.Builder, protect(), Android Keystore) e
// conversa com o Engine pela mesma API HTTP/JSON que o serviço do Windows expõe no
// named pipe — aqui atendida em processo por Client.Call, sem socket nenhum.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"nexusvpn/clients/core"
	"nexusvpn/clients/daemon"
)

// Host é implementado em Kotlin.
type Host interface {
	// EstablishTun cria a interface com VpnService.Builder a partir do JSON de
	// configuração e devolve o descritor (ParcelFileDescriptor.detachFd()).
	EstablishTun(configJSON string) (int32, error)
	// CloseTun encerra a interface VPN (o túnel foi desligado).
	CloseTun()
	// Protect chama VpnService.protect(fd) para o socket não entrar no próprio túnel.
	Protect(fd int32) bool
	// UpstreamDNS devolve os servidores DNS da rede física atual, separados por vírgula.
	UpstreamDNS() string
	// LoadState / SaveState guardam o estado cifrado com o Android Keystore.
	LoadState() ([]byte, error)
	SaveState(b []byte) error
	// Log repassa linhas de log ao logcat (sem segredos).
	Log(line string)
}

// Client é o núcleo em execução.
type Client struct {
	eng *core.Engine
	h   http.Handler
}

type store struct{ h Host }

func (s store) Load() ([]byte, error) {
	b, err := s.h.LoadState()
	if len(b) == 0 {
		return nil, err
	}
	return b, err
}
func (s store) Save(b []byte) error { return s.h.SaveState(b) }

type hostWriter struct{ h Host }

func (w hostWriter) Write(p []byte) (int, error) {
	w.h.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

type platform struct {
	h   Host
	log *slog.Logger
}

type tunConfig struct {
	Addresses []string `json:"addresses"`
	Routes    []string `json:"routes"`
	DNS       []string `json:"dns"`
	Domains   []string `json:"domains"`
	MTU       int      `json:"mtu"`
}

func (p *platform) Configure(cfg core.OSConfig, cur tun.Device) (tun.Device, error) {
	tc := tunConfig{MTU: cfg.MTU, Domains: cfg.Domains}
	for _, a := range cfg.Addresses {
		tc.Addresses = append(tc.Addresses, a.String())
	}
	for _, r := range cfg.Routes {
		tc.Routes = append(tc.Routes, r.Masked().String())
	}
	for _, d := range cfg.DNS {
		tc.DNS = append(tc.DNS, d.String())
	}
	b, _ := json.Marshal(tc)
	fd, err := p.h.EstablishTun(string(b))
	if err != nil {
		return nil, err
	}
	if fd < 0 {
		return nil, errors.New("o Android recusou a interface VPN (permissão revogada ou outra VPN ativa)")
	}
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(int(fd))
	if err != nil {
		return nil, fmt.Errorf("tun: %w", err)
	}
	return dev, nil
}

func (p *platform) Close() error { p.h.CloseTun(); return nil }

// New inicializa o núcleo. dataDir é Context.filesDir (logs e pacotes).
func New(h Host, dataDir, version string) (*Client, error) {
	logPath := filepath.Join(dataDir, "logs", "nexus.log")
	lf, err := daemon.NewRotatingFile(logPath, 2<<20, 2)
	if err != nil {
		return nil, err
	}
	lf.Mirror = hostWriter{h}
	log := slog.New(slog.NewTextHandler(lf, nil))
	protect := func(fd int) bool { return h.Protect(int32(fd)) }
	eng, err := core.NewEngine(core.Options{
		Store: store{h}, Platform: &platform{h: h, log: log}, Log: log, OS: "android", Version: version,
		Protect: protect, DNSForward: dnsForwarder(h, protect),
	})
	if err != nil {
		return nil, err
	}
	ipc := &daemon.IPCHandler{Engine: eng, LogFile: logPath, Version: version, DataDir: dataDir}
	return &Client{eng: eng, h: ipc.Handler()}, nil
}

// Call executa uma chamada da API local e devolve {"status":N,"data":…}.
func (c *Client) Call(method, path, body string) string {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	data := json.RawMessage(rec.Body.Bytes())
	if !json.Valid(data) {
		s, _ := json.Marshal(rec.Body.String())
		data = s
	}
	out, _ := json.Marshal(map[string]any{"status": rec.Code, "data": data})
	return string(out)
}

// WantConnected: a VPN estava ligada antes (reconectar no boot / always-on).
func (c *Client) WantConnected() bool { return c.eng.WantConnected() }

// NetworkChanged avisa troca de rede (Wi-Fi ↔ dados móveis).
func (c *Client) NetworkChanged() { c.eng.NetworkChanged() }

// Shutdown para o túnel mantendo a intenção de reconectar (processo sendo encerrado).
func (c *Client) Shutdown() { c.eng.Shutdown() }

// StatusJSON é um atalho para a notificação persistente.
func (c *Client) StatusJSON() string { return c.Call("GET", "/status", "") }

// dnsForwarder encaminha consultas que não são .nexus ao DNS da rede física,
// com socket protegido (fora do túnel).
func dnsForwarder(h Host, protect func(int) bool) func([]byte) ([]byte, error) {
	var mu sync.Mutex
	return func(q []byte) ([]byte, error) {
		mu.Lock()
		servers := strings.Split(h.UpstreamDNS(), ",")
		mu.Unlock()
		d := net.Dialer{Timeout: 3 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
			var ok = true
			rc.Control(func(fd uintptr) { ok = protect(int(fd)) })
			if !ok {
				return errors.New("protect falhou")
			}
			return nil
		}}
		var last error = errors.New("sem DNS da rede física")
		for _, s := range servers {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			c, err := d.DialContext(ctx, "udp", net.JoinHostPort(s, "53"))
			cancel()
			if err != nil {
				last = err
				continue
			}
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = c.Write(q); err == nil {
				buf := make([]byte, 4096)
				var n int
				if n, err = c.Read(buf); err == nil {
					c.Close()
					return buf[:n], nil
				}
			}
			c.Close()
			last = err
		}
		return nil, last
	}
}
