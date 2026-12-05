//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"nexusvpn/clients/core"
	"nexusvpn/clients/core/linplat"
	"nexusvpn/clients/daemon"
)

func runService(debug bool) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var console io.Writer
	if debug {
		console = os.Stdout
	}
	return daemon.Run(ctx, Version, "linux", console,
		func(l *slog.Logger) core.Platform { return linplat.New(l) },
		func(dir string) core.SecretStore { return daemon.FileStore{Path: filepath.Join(dir, "state.json")} })
}

func install() error {
	return errors.New("no Linux use o pacote/unidade systemd: installers/linux/nexus-vpn.service")
}

func uninstall(bool) error { return install() }
