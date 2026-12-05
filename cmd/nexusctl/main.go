// nexusctl: controle do serviço NEXUS VPN pela linha de comando.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"nexusvpn/clients/daemon"
)

var client = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
	DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return daemon.Dial(ctx) },
}}

func call(method, path string, body any) ([]byte, int) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://nexus"+path, rd)
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "serviço NEXUS VPN inacessível (está instalado e em execução?):", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			fmt.Fprintln(os.Stderr, "erro:", e.Error)
		} else {
			fmt.Fprintln(os.Stderr, "erro:", resp.Status, string(b))
		}
		os.Exit(1)
	}
	return b, resp.StatusCode
}

func printJSON(b []byte) {
	var v any
	if json.Unmarshal(b, &v) != nil {
		os.Stdout.Write(b)
		return
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
}

func prompt(label string, secret bool) string {
	fmt.Fprint(os.Stderr, label)
	if secret && term.IsTerminal(int(os.Stdin.Fd())) {
		b, _ := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b)
	}
	s, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(s)
}

func flagVal(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

func human(b uint64) string {
	f := float64(b)
	for _, u := range []string{"B", "KB", "MB", "GB"} {
		if f < 1024 {
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return fmt.Sprintf("%.1f TB", f)
}

const usage = `uso: nexusctl <comando>
  status                         estado da conexão e dos peers
  login --server URL --email E   entra na conta (senha pedida no terminal)
  register --server URL --email E --name NOME   cria conta
  logout                         sai e remove este dispositivo
  up | down                      conecta / desconecta
  join CODIGO                    ingressa em rede por convite
  leave ID_REDE                  sai de uma rede
  networks                       lista suas redes
  create-network NOME [--cidr 10.30.0.0/24]
  invite ID_REDE [--uses N] [--hours H]
  members ID_REDE                dispositivos da rede
  settings [chave=valor ...]     ver/alterar (auto_connect, listen_port, mtu, dns, force_relay)
  rotate-keys                    gera novas chaves do dispositivo
  logs [N]                       últimas linhas do log
  diag                           diagnóstico (sem segredos)`

func main() {
	if len(os.Args) < 2 {
		fmt.Println(usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "status":
		b, _ := call("GET", "/status", nil)
		var s struct {
			State, Error, Email, DeviceName string
			ServerURL                       string `json:"server_url"`
			DeviceNameJ                     string `json:"device_name"`
			Offline                         bool
			Networks                        []struct{ Name, IP, CIDR, Status string }
			Peers                           []struct {
				Name, Path, Endpoint string
				IPs                  []string
				Online               bool
				LatencyMS            float64 `json:"latency_ms"`
				RxBytes              uint64  `json:"rx_bytes"`
				TxBytes              uint64  `json:"tx_bytes"`
			}
			HomeRelay string   `json:"home_relay"`
			Endpoints []string `json:"endpoints"`
		}
		json.Unmarshal(b, &s)
		fmt.Printf("Estado:      %s", s.State)
		if s.Offline {
			fmt.Print(" (servidor de controle inacessível; usando configuração em cache)")
		}
		fmt.Println()
		if s.Error != "" {
			fmt.Println("Erro:       ", s.Error)
		}
		fmt.Printf("Conta:       %s em %s\nDispositivo: %s\n", s.Email, s.ServerURL, s.DeviceNameJ)
		fmt.Printf("Relay:       %s   Endpoints: %s\n", s.HomeRelay, strings.Join(s.Endpoints, ", "))
		for _, n := range s.Networks {
			fmt.Printf("Rede %-14s IP %-15s %s (%s)\n", n.Name, n.IP, n.CIDR, n.Status)
		}
		fmt.Printf("\n%-20s %-16s %-10s %-9s %10s %10s\n", "PEER", "IP", "CAMINHO", "LATÊNCIA", "RX", "TX")
		for _, p := range s.Peers {
			path := map[string]string{"direct": "P2P", "relay": "Relay", "probing": "sondando", "offline": "offline"}[p.Path]
			fmt.Printf("%-20s %-16s %-10s %7.1fms %10s %10s\n", p.Name, strings.Join(p.IPs, ","), path, p.LatencyMS, human(p.RxBytes), human(p.TxBytes))
		}
	case "login", "register":
		server, email := flagVal(args, "--server"), flagVal(args, "--email")
		if server == "" {
			server = prompt("Servidor (https://...): ", false)
		}
		if email == "" {
			email = prompt("E-mail: ", false)
		}
		pw := prompt("Senha: ", true)
		req := map[string]any{"server_url": server, "email": email, "password": pw, "device_name": flagVal(args, "--device")}
		if os.Args[1] == "register" {
			req["register"], req["name"] = true, flagVal(args, "--name")
		} else if t := flagVal(args, "--totp"); t != "" {
			req["totp"] = t
		}
		call("POST", "/login", req)
		fmt.Println("sessão iniciada")
	case "logout":
		call("POST", "/logout", nil)
		fmt.Println("sessão encerrada")
	case "up", "connect":
		call("POST", "/connect", nil)
		fmt.Println("conectando…")
	case "down", "disconnect":
		call("POST", "/disconnect", nil)
		fmt.Println("desconectado")
	case "join":
		if len(args) < 1 {
			fmt.Println(usage)
			os.Exit(2)
		}
		b, _ := call("POST", "/join", map[string]string{"code": args[0]})
		printJSON(b)
	case "leave":
		call("POST", "/leave", map[string]string{"network_id": args[0]})
		fmt.Println("saiu da rede")
	case "networks":
		b, _ := call("GET", "/api/v1/networks", nil)
		printJSON(b)
	case "create-network":
		req := map[string]any{"name": args[0]}
		if c := flagVal(args, "--cidr"); c != "" {
			req["cidr"] = c
		}
		b, _ := call("POST", "/api/v1/networks", req)
		printJSON(b)
	case "invite":
		req := map[string]any{"expires_in_hours": 24}
		if v := flagVal(args, "--uses"); v != "" {
			var n int
			fmt.Sscan(v, &n)
			req["max_uses"] = n
		}
		if v := flagVal(args, "--hours"); v != "" {
			var n int
			fmt.Sscan(v, &n)
			req["expires_in_hours"] = n
		}
		b, _ := call("POST", "/api/v1/networks/"+args[0]+"/invites", req)
		printJSON(b)
	case "members":
		b, _ := call("GET", "/api/v1/networks/"+args[0]+"/members", nil)
		printJSON(b)
	case "settings":
		b, _ := call("GET", "/settings", nil)
		if len(args) == 0 {
			printJSON(b)
			return
		}
		var s map[string]any
		json.Unmarshal(b, &s)
		for _, kv := range args {
			k, v, _ := strings.Cut(kv, "=")
			var parsed any
			if json.Unmarshal([]byte(v), &parsed) != nil {
				parsed = v
			}
			s[k] = parsed
		}
		b, _ = call("PUT", "/settings", s)
		printJSON(b)
	case "rotate-keys":
		call("POST", "/rotate-keys", nil)
		fmt.Println("chaves renovadas")
	case "logs":
		n := "300"
		if len(args) > 0 {
			n = args[0]
		}
		b, _ := call("GET", "/logs?lines="+n, nil)
		os.Stdout.Write(b)
	case "diag":
		b, _ := call("GET", "/diagnostics", nil)
		printJSON(b)
	default:
		fmt.Println(usage)
		os.Exit(2)
	}
}
