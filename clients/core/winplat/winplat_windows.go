//go:build windows

// Package winplat configura a interface Wintun no Windows (IP, rotas, DNS, NRPT, MTU).
package winplat

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"nexusvpn/clients/core"
)

const (
	AdapterName = "NEXUS"
	nrptComment = "NEXUS VPN"
)

// GUID fixo: o Windows mantém o mesmo perfil de rede/firewall entre reinícios.
var adapterGUID = windows.GUID{Data1: 0x4e455855, Data2: 0x5356, Data3: 0x504e, Data4: [8]byte{0x8a, 0x21, 0x5f, 0x10, 0x3c, 0x77, 0x01, 0x02}}

type Platform struct {
	mu   sync.Mutex
	nt   *tun.NativeTun
	luid winipcfg.LUID
	log  *slog.Logger
	nrpt string
}

func New(log *slog.Logger) *Platform { return &Platform{log: log} }

func (p *Platform) Configure(cfg core.OSConfig, cur tun.Device) (tun.Device, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var created tun.Device
	if p.nt == nil || cur == nil {
		tun.WintunTunnelType = "NEXUS VPN"
		d, err := tun.CreateTUNWithRequestedGUID(AdapterName, &adapterGUID, cfg.MTU)
		if err != nil {
			return nil, fmt.Errorf("não foi possível criar o adaptador Wintun (o serviço precisa rodar como SYSTEM e wintun.dll deve estar instalada): %w", err)
		}
		p.nt = d.(*tun.NativeTun)
		p.luid = winipcfg.LUID(p.nt.LUID())
		created = d
	}
	if err := p.luid.SetIPAddressesForFamily(windows.AF_INET, cfg.Addresses); err != nil {
		return nil, fmt.Errorf("definir IPs: %w", err)
	}
	var routes []*winipcfg.RouteData
	for _, r := range cfg.Routes {
		routes = append(routes, &winipcfg.RouteData{Destination: r, NextHop: netip.IPv4Unspecified(), Metric: 0})
	}
	if cfg.LANBroadcast {
		routes = append(routes, &winipcfg.RouteData{Destination: netip.MustParsePrefix("255.255.255.255/32"), NextHop: netip.IPv4Unspecified(), Metric: 0})
	}
	if err := p.luid.SetRoutesForFamily(windows.AF_INET, routes); err != nil {
		return nil, fmt.Errorf("definir rotas: %w", err)
	}
	if ipif, err := p.luid.IPInterface(windows.AF_INET); err == nil {
		ipif.NLMTU = uint32(cfg.MTU)
		ipif.DadTransmits = 0
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		if cfg.LANBroadcast {
			ipif.UseAutomaticMetric, ipif.Metric = false, 5 // jogos LAN: broadcast sai pela VPN
		} else {
			ipif.UseAutomaticMetric = true
		}
		if err := ipif.Set(); err != nil {
			p.log.Warn("ajuste de MTU/métrica falhou", "err", err)
		}
	}
	if err := p.luid.SetDNS(windows.AF_INET, cfg.DNS, cfg.Domains); err != nil {
		p.log.Warn("DNS da interface", "err", err)
	}
	p.applyNRPT(cfg)
	return created, nil
}

// applyNRPT direciona somente o sufixo interno (ex.: .nexus) ao DNS virtual.
func (p *Platform) applyNRPT(cfg core.OSConfig) {
	want := ""
	if len(cfg.DNS) > 0 && len(cfg.Domains) > 0 {
		var ips []string
		for _, d := range cfg.DNS {
			ips = append(ips, "'"+d.String()+"'")
		}
		want = "." + strings.TrimPrefix(cfg.Domains[0], ".") + "|" + strings.Join(ips, ",")
	}
	if want == p.nrpt {
		return
	}
	script := `Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '` + nrptComment + `' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force };`
	if want != "" {
		ns, ips, _ := strings.Cut(want, "|")
		script += `Add-DnsClientNrptRule -Namespace '` + ns + `' -NameServers ` + ips + ` -Comment '` + nrptComment + `' | Out-Null`
	}
	if err := runPS(script); err != nil {
		p.log.Warn("regra NRPT", "err", err)
		return
	}
	p.nrpt = want
}

func runPS(script string) error {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Close remove a regra NRPT (o adaptador é removido quando o WireGuard fecha o TUN).
func (p *Platform) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.nrpt != "" {
		p.applyNRPT(core.OSConfig{})
	}
	p.nt = nil
	return nil
}

// Cleanup é usado pelo desinstalador: remove regras NRPT residuais.
func Cleanup() error {
	return runPS(`Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '` + nrptComment + `' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }`)
}
