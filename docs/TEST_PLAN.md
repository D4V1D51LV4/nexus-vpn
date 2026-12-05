# Plano de testes e critérios de aceitação

Resultados executados: [TEST_REPORT.md](TEST_REPORT.md).

## 1. Testes automatizados

```powershell
go test ./...                                   # tudo (≈ 30 s)
go test -short ./...                            # sem o teste de carga
go test ./tests/integration -run EndToEnd -v    # ponta a ponta com logs
govulncheck ./...                               # vulnerabilidades em dependências
```

| Camada | Arquivos | Cobre |
|---|---|---|
| Protocolo | `shared/protocol/protocol_test.go` | Chaves, tokens HMAC de dispositivo e par, disco (NaCl box), STUN |
| Autenticação | `services/server/auth/auth_test.go` | Argon2id, tokens, códigos de convite, TOTP, limitador |
| Banco | `services/server/store/store_test.go` | CIDR, alocação de IP sem conflito (20 ingressos concorrentes), isolamento do netmap, convites, reuso de refresh, auditoria |
| API | `services/server/api/api_test.go`, `security_test.go`, `load_test.go` | Fluxo completo, login (bloqueio, MFA), vazamento de senha, **autorização entre usuários/papéis/tokens**, limites de entrada, **carga do long-poll (150 dispositivos)** |
| Relay | `services/relay/relay_test.go` | Encaminhamento, falsificação de token, expiração, limite de banda, STUN |
| Cliente | `clients/core/pathfsm_test.go`, `tunwrap_test.go`, `clients/updater`, `clients/daemon` | Máquina de estados P2P/Relay, replicação de broadcast LAN e isolamento na saída, atualização assinada, lista de rotas permitidas no IPC |
| Ponta a ponta | `tests/integration/e2e_test.go` | Servidor + relay + 3 clientes reais (wireguard-go em netstack): P2P, DNS, isolamento, fallback para Relay, volta ao direto, revogação |

## 2. Testes de aceitação da especificação

Legenda do ambiente: **L** = uma máquina (servidor, relay e clientes locais/emulador);
**E** = exige endpoints externos reais (dois provedores/cidades, VPS).

| # | Teste | Procedimento | Critério de aceitação | Ambiente |
|---|---|---|---|---|
| 1 | Windows ↔ Windows | Instalar em dois PCs, mesma rede, `ping` e `Test-NetConnection` entre os IPs virtuais | Cada um recebe IP distinto; ping e TCP funcionam; tipo "Direta" ou "Relay" mostrado | E (procedimento §3) |
| 2 | Windows ↔ Android | Android ingressa por convite e acessa serviço do Windows | HTTP/TCP do Android até o IP virtual do PC | L + E |
| 3 | Android → servidor | Serviço HTTP no "Servidor D"; Android acessa por IP e por nome `.nexus` | Resposta HTTP correta | L |
| 4 | SQL Server | `Test-NetConnection 10.10.0.10 -Port 1433` e login pelo SSMS/sqlcmd | Conexão e consulta `SELECT 1` | E (precisa de SQL Server) |
| 5 | Arquivos | `\10.10.0.x\pasta` entre Windows; `smbclient` com Samba | Listar e copiar arquivo de 100 MB | E |
| 6 | RDP e SSH | `mstsc /v:10.10.0.x`, `ssh usuario@10.10.0.y` | Sessão abre | E |
| 7 | Jogos LAN | Conectar por IP; descoberta por broadcast (UDP 255.255.255.255) com a opção ligada | Conexão por IP sempre; descoberta quando o jogo usa broadcast/multicast IPv4 | E |
| 8 | Relay | Forçar Relay (opção de diagnóstico) ou bloquear UDP direto | Tráfego continua via Relay, pacotes grandes passam | L |
| 9 | Troca de rede Android | `svc wifi disable/enable` | Conexão se recupera sem ação do usuário | L |
| 10 | Reinicialização | Reiniciar o aparelho/PC com "Reconectar automaticamente" | VPN volta sozinha | L (Android) / E (Windows) |
| 11 | Isolamento | Dispositivo de outra rede tenta alcançar IPs desta rede; usuário tenta acessar rede alheia pela API | Sem conectividade; API responde 404 | L |
| 12 | Revogação | Revogar/bloquear dispositivo durante tráfego | Acesso cortado em poucos segundos; volta ao desbloquear | L |
| 13 | Segurança | Testes de autorização, busca por segredos em logs e repositório, govulncheck, permissões de arquivos | Nenhuma falha | L |
| 14 | Desempenho | Vazão (eco TCP de 8 MiB e `iperf3`), latência e perda (`ping`), CPU/RAM, bateria | Registrar valores; sem perda em rede estável | L (parcial) + E |

## 3. Procedimento de teste externo (cidades e provedores diferentes)

Requer: VPS com o servidor (SERVER_DEPLOYMENT.md), **PC A** (provedor A, ex.: Assis-SP),
**PC B** (provedor B, ex.: São Paulo-SP), **celular C** em rede móvel, **servidor D** com
SQL Server, pasta compartilhada, RDP e SSH.

1. Instale os clientes, crie a rede `EMPRESA` no PC A e convide B, C e D.
2. Em cada aparelho, anote: IP virtual, tipo de conexão com cada par, latência (tela Dispositivos).
3. PC A → PC B: `ping -n 50 10.10.0.3` (perda e latência) e
   `iperf3 -s` em B / `iperf3 -c 10.10.0.3 -t 30` e `-R` em A (vazão nos dois sentidos).
4. PC A → D: `Test-NetConnection 10.10.0.10 -Port 1433`, `sqlcmd -S 10.10.0.10,1433 -U usuario -Q "SELECT 1"`,
   `\10.10.0.10\compartilhada` (copiar arquivo de 100 MB e cronometrar), `mstsc /v:10.10.0.10`, `ssh usuario@10.10.0.10`.
5. Celular C em 4G → D: abrir `http://servidor-d.empresa.nexus` no navegador; alternar Wi-Fi/4G.
6. Relay: no PC B, ative *Forçar Relay* e repita os passos 3–4.
7. Reinicie PC A e C: confirme reconexão automática.
8. No painel, revogue o celular C: confirme a queda em C e o sumiço da lista nos outros.
9. Registre CPU e RAM do `nexus-svc.exe` (Gerenciador de Tarefas) durante o `iperf3`, e o
   consumo de bateria do app no Android após 1 h conectado (Configurações → Bateria).
10. Preencha a tabela do relatório com os números medidos, data e provedores. **Não**
    marque como aprovado o que não foi executado.

## 4. Critérios de liberação de versão

- `go test ./...` e `govulncheck ./...` sem falhas.
- Instalador e APK compilados a partir do commit marcado.
- Testes 2, 3, 8, 9, 11, 12 repetidos no emulador ou em aparelho.
- Testes externos (§3) executados ao menos uma vez por versão principal.
