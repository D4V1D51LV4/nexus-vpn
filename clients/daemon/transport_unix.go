//go:build !windows

package daemon

import (
	"context"
	"net"
	"os"
	"os/user"
	"strconv"
)

// SocketPath: socket Unix 0660 (root:nexus-vpn). Membros do grupo "nexus-vpn" controlam a VPN.
var SocketPath = envOr("NEXUS_SOCKET", "/run/nexus-vpn/ipc.sock")

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func Listen() (net.Listener, error) {
	_ = os.MkdirAll("/run/nexus-vpn", 0o755)
	_ = os.Remove(SocketPath)
	l, err := net.Listen("unix", SocketPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(SocketPath, 0o660)
	if g, err := user.LookupGroup("nexus-vpn"); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			_ = os.Chown(SocketPath, 0, gid)
		}
	}
	return l, nil
}

func Dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", SocketPath)
}
