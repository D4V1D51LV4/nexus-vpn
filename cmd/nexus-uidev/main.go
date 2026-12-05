// nexus-uidev: ferramenta de DESENVOLVIMENTO da interface. Roda o mesmo Engine e o
// mesmo IPC do serviço, mas com pilha de rede em espaço de usuário (netstack, sem
// adaptador e sem privilégio de administrador) e expõe a interface HTML em
// http://127.0.0.1:8770 para testar as telas num navegador. Não é distribuído.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"nexusvpn/clients/core"
	"nexusvpn/clients/core/nsplat"
	"nexusvpn/clients/daemon"
)

func main() {
	ui := flag.String("ui", "clients/windows/gui/ui", "pasta da interface")
	listen := flag.String("listen", "127.0.0.1:8770", "endereço local (somente loopback)")
	services := flag.Bool("test-services", false, "abre serviços de teste no IP virtual: HTTP :80, eco TCP :1433, eco UDP :7777")
	flag.Parse()
	if !strings.HasPrefix(*listen, "127.0.0.1:") && !strings.HasPrefix(*listen, "localhost:") {
		slog.Error("use apenas endereço de loopback")
		os.Exit(2)
	}
	dir, _ := os.MkdirTemp("", "nexus-uidev")
	logPath := filepath.Join(dir, "nexus.log")
	lf, _ := daemon.NewRotatingFile(logPath, 5<<20, 2)
	lf.Mirror = os.Stdout
	log := slog.New(slog.NewTextHandler(lf, nil))
	plat := nsplat.New()
	if *services {
		plat.OnNet(func(n *netstack.Net) { go testServices(n, log) })
	}
	eng, err := core.NewEngine(core.Options{Store: &nsplat.MemStore{}, Platform: plat, Log: log, OS: "windows", Version: "1.0.0-dev"})
	if err != nil {
		log.Error("engine", "err", err)
		os.Exit(1)
	}
	ipc := &daemon.IPCHandler{Engine: eng, LogFile: logPath, Version: "1.0.0-dev", DataDir: dir}
	mux := http.NewServeMux()
	mux.Handle("/ipc/", http.StripPrefix("/ipc", ipc.Handler()))
	mux.Handle("/", http.FileServer(http.Dir(*ui)))
	log.Info("interface de desenvolvimento", "url", "http://"+*listen)
	if err := http.ListenAndServe(*listen, mux); err != nil {
		log.Error("http", "err", err)
		os.Exit(1)
	}
}

// testServices: serviços mínimos na pilha virtual para testar transporte TCP/UDP pelo túnel.
func testServices(n *netstack.Net, log *slog.Logger) {
	if l, err := n.ListenTCP(&net.TCPAddr{Port: 80}); err == nil {
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "NEXUS OK: %s %s de %s\n", r.Method, r.URL.Path, r.RemoteAddr)
		}))
	}
	if l, err := n.ListenTCP(&net.TCPAddr{Port: 1433}); err == nil {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); io.Copy(c, bufio.NewReader(c)) }()
			}
		}()
	}
	if u, err := n.ListenUDP(&net.UDPAddr{Port: 7777}); err == nil {
		go func() {
			buf := make([]byte, 65535)
			for {
				k, a, err := u.ReadFrom(buf)
				if err != nil {
					return
				}
				u.WriteTo(buf[:k], a)
			}
		}()
	}
	log.Info("serviços de teste ativos", "http", 80, "tcp_eco", 1433, "udp_eco", 7777)
}
