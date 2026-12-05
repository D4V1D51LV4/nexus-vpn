//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"nexusvpn/clients/core"
	"nexusvpn/clients/core/winplat"
	"nexusvpn/clients/daemon"
)

const serviceName = "NexusVPN"

func newPlatform(log *slog.Logger) core.Platform { return winplat.New(log) }
func newStore(dir string) core.SecretStore {
	return daemon.DPAPIStore{Path: filepath.Join(dir, "state.dat")}
}

type handler struct{}

func (handler) Execute(args []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, Version, "windows", nil, newPlatform, newStore) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		case err := <-done:
			cancel()
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}

func runService(debug bool) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if isSvc {
		return svc.Run(serviceName, handler{})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		var b [1]byte
		os.Stdin.Read(b[:]) // ENTER encerra o modo console
		cancel()
	}()
	fmt.Println("NEXUS VPN em modo console (requer administrador). Pressione ENTER para sair.")
	var console io.Writer
	if debug {
		console = os.Stdout
	}
	return daemon.Run(ctx, Version, "windows", console, newPlatform, newStore)
}

func install() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("execute como administrador: %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		if err := uninstallService(m); err != nil {
			return err
		}
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:  "NEXUS VPN",
		Description:  "Mantém o túnel da rede privada NEXUS VPN em segundo plano.",
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		Dependencies: []string{"Nsi", "TcpIp"},
	}, "run")
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	if err := s.Start(); err != nil {
		return fmt.Errorf("serviço instalado, mas não iniciou: %w", err)
	}
	fmt.Println("serviço NexusVPN instalado e iniciado")
	return nil
}

func uninstallService(m *mgr.Mgr) error {
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil {
		for i := 0; i < 40 && st.State != svc.Stopped; i++ {
			time.Sleep(250 * time.Millisecond)
			st, _ = s.Query()
		}
	}
	return s.Delete()
}

func uninstall(purge bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("execute como administrador: %w", err)
	}
	defer m.Disconnect()
	if err := uninstallService(m); err != nil {
		return err
	}
	_ = winplat.Cleanup()
	if purge {
		if dir, err := daemon.DataDir(); err == nil {
			_ = os.RemoveAll(dir)
		}
	}
	fmt.Println("serviço NexusVPN removido")
	return nil
}
