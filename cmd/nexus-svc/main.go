// nexus-svc: serviço do cliente NEXUS VPN (Windows: serviço "NexusVPN"; Linux: systemd).
package main

import (
	"fmt"
	"os"
)

var Version = "1.0.0-dev"

func usage() {
	fmt.Fprintln(os.Stderr, `uso: nexus-svc <comando>
  run         executa (modo serviço ou console)
  debug       executa em console com log na tela
  install     instala e inicia o serviço (requer administrador)
  uninstall   para e remove o serviço [--purge apaga dados locais]
  version     mostra a versão`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = runService(false)
	case "debug":
		err = runService(true)
	case "install":
		err = install()
	case "uninstall":
		err = uninstall(len(os.Args) > 2 && os.Args[2] == "--purge")
	case "version":
		fmt.Println(Version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}
