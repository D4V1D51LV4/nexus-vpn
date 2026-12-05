//go:build linux && !android

// Package linplat configura a interface TUN no Linux com iproute2 e systemd-resolved.
package linplat

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"nexusvpn/clients/core"
)

const IfName = "nexus0"

type Platform struct {
	mu   sync.Mutex
	dev  tun.Device
	last core.OSConfig
	log  *slog.Logger
}

func New(log *slog.Logger) *Platform { return &Platform{log: log} }

func run(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *Platform) Configure(cfg core.OSConfig, cur tun.Device) (tun.Device, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var created tun.Device
	if p.dev == nil || cur == nil {
		d, err := tun.CreateTUN(IfName, cfg.MTU)
		if err != nil {
			return nil, fmt.Errorf("criar %s (requer root/CAP_NET_ADMIN): %w", IfName, err)
		}
		p.dev, created, p.last = d, d, core.OSConfig{}
	}
	_ = run("ip", "link", "set", "dev", IfName, "mtu", fmt.Sprint(cfg.MTU), "up")
	_ = run("ip", "-4", "addr", "flush", "dev", IfName)
	for _, a := range cfg.Addresses {
		if err := run("ip", "-4", "addr", "add", a.String(), "dev", IfName); err != nil {
			return nil, err
		}
	}
	for _, r := range cfg.Routes {
		_ = run("ip", "-4", "route", "replace", r.String(), "dev", IfName)
	}
	if len(cfg.DNS) > 0 {
		args := []string{"resolvectl", "dns", IfName}
		for _, d := range cfg.DNS {
			args = append(args, d.String())
		}
		if err := run(args...); err != nil {
			p.log.Warn("DNS interno indisponível (systemd-resolved ausente?)", "err", err)
		} else {
			doms := []string{"resolvectl", "domain", IfName}
			for _, d := range cfg.Domains {
				doms = append(doms, "~"+d)
			}
			_ = run(doms...)
		}
	}
	p.last = cfg
	return created, nil
}

func (p *Platform) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dev = nil
	return nil
}
