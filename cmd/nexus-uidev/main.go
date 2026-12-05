// nexus-uidev: ferramenta de DESENVOLVIMENTO da interface. Roda o mesmo Engine e o
// mesmo IPC do serviço, mas com pilha de rede em espaço de usuário (netstack, sem
// adaptador e sem privilégio de administrador) e expõe a interface HTML em
// http://127.0.0.1:8770 para testar as telas num navegador. Não é distribuído.
package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"nexusvpn/clients/core"
	"nexusvpn/clients/core/nsplat"
	"nexusvpn/clients/daemon"
)

func main() {
	ui := flag.String("ui", "clients/windows/gui/ui", "pasta da interface")
	listen := flag.String("listen", "127.0.0.1:8770", "endereço local (somente loopback)")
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
	eng, err := core.NewEngine(core.Options{Store: &nsplat.MemStore{}, Platform: nsplat.New(), Log: log, OS: "windows", Version: "1.0.0-dev"})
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
