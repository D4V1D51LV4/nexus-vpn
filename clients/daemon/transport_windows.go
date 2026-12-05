//go:build windows

package daemon

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

const PipeName = `\\.\pipe\nexus-vpn`

// pipeSDDL: SYSTEM e Administradores com acesso total; usuários com logon interativo
// (IU) podem ler/escrever. Logons de rede, serviços e contas remotas são negados.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"

func Listen() (net.Listener, error) {
	return winio.ListenPipe(PipeName, &winio.PipeConfig{SecurityDescriptor: pipeSDDL, InputBufferSize: 65536, OutputBufferSize: 65536})
}

func Dial(ctx context.Context) (net.Conn, error) {
	t := 5 * time.Second
	return winio.DialPipe(PipeName, &t)
}
