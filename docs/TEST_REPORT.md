# Relatório de testes — versão 1.0.0

Data: 2026-12-04. Executado por: desenvolvimento assistido (Claude Code).
Ambiente: um único PC Windows 11 (sem privilégio de administrador na sessão de testes),
Go 1.27.4, emulador Android 16 (API 36, x86_64, AVD `NexusVPN_API36`), servidor e relay
locais com SQLite.

> **Não houve teste entre cidades/provedores diferentes, nem em VPS, nem com o adaptador
> Wintun real no Windows** (exige instalação como administrador). Esses itens estão como
> **pendentes**, com o procedimento em [TEST_PLAN.md §3](TEST_PLAN.md#3-procedimento-de-teste-externo-cidades-e-provedores-diferentes).

## 1. Automatizados

| Conjunto | Resultado |
|---|---|
| `go vet ./...` | OK |
| `go test ./...` — 41 testes em 10 pacotes | **Todos passaram** |
| `govulncheck ./...` | Nenhuma vulnerabilidade |
| `npm audit` (interface) | 0 vulnerabilidades |
| Ponta a ponta (`TestEndToEnd`) | P2P em 1,37 ms; DNS `pc-sao-paulo.empresa.nexus`; isolamento; fallback para Relay (1120 bytes pelo relay); retorno ao direto; revogação aplicada em 201 ms |
| Carga (`TestLoadNetmapFanout`) | 150 dispositivos em long-poll: mudança propagada a todos — mediana 230 ms, p95 390 ms, máximo 412 ms |
| Concorrência de IP (`TestNetworksAndIPAllocation`) | 20 ingressos simultâneos, nenhum IP duplicado |

## 2. Aceitação (manual, executado)

Topologia: "PC A" e "Servidor D" = clientes completos (Engine + wireguard-go) em pilha de
rede de usuário (`nexus-uidev`, netstack) no PC; "Celular C" = app Android real no
emulador, com VpnService e interface TUN do sistema. Relay e STUN no IP da LAN do PC.

| # | Teste | Resultado | Evidência |
|---|---|---|---|
| 1 | Windows ↔ Windows | **Pendente (externo)** | Equivalente automatizado no e2e (3 clientes, P2P + Relay) |
| 2 | Windows ↔ Android | **Aprovado (local)** | Android 10.10.0.3 ↔ PC 10.10.0.2: `ping` 4/4, 0% de perda, 2–17 ms; caminho **Direto (P2P)** |
| 3 | Android → servidor | **Aprovado (local)** | `GET /erp` HTTP pela porta 80 de 10.10.0.4 e por `servidor-d.empresa.nexus`: "NEXUS OK" |
| 4 | SQL Server | **Parcial** | Transporte TCP na porta 1433: eco de 200 KB com MD5 idêntico. Sem SQL Server real neste ambiente |
| 5 | Arquivos (SMB) | **Pendente (externo)** | — |
| 6 | RDP e SSH | **Pendente (externo)** | Transporte TCP genérico validado nos testes 3/4 |
| 7 | Jogos LAN | **Parcial** | Eco UDP na porta 7777 OK pelo túnel; replicação de broadcast/multicast, filtro de portas e limite de 20/s cobertos por `TestLANBroadcastReplication`; sem jogo real |
| 8 | Relay | **Aprovado (local)** | "Forçar Relay": PC vê o celular em *Relay* (2,8 ms); `ping` 4/4 e pacotes de 1100 bytes 2/2; contadores do relay subiram (2880 bytes). Retorno automático para *Direto* ao desligar |
| 9 | Troca de rede Android | **Aprovado (local)** | Wi-Fi desligado → LTE: `ping` 3/3, caminho continuou direto; Wi-Fi religado: 3/3 |
| 10 | Reinicialização | **Aprovado (Android)** / Pendente (Windows) | `adb reboot`: VPN reconectou sozinha; notificação "Conectado · 1 online · EMPRESA 10.10.0.3" (~100 s após o boot no emulador) |
| 11 | Isolamento | **Aprovado** | e2e (dispositivo de outra rede não alcança); API: intruso recebe 404 em todas as rotas da rede (`TestAuthorizationBoundaries`) |
| 12 | Revogação | **Aprovado (local)** | Bloqueio do celular pelo dono: `ping` 0/3 em 3 s e o par sumiu da lista do PC; desbloqueio: 3/3 |
| 13 | Segurança | **Aprovado** | Testes de autorização/entrada; govulncheck; senha nunca em log (`TestPasswordNotLeaked`); segredos fora do Git |
| 14 | Desempenho | **Parcial (local)** | Eco TCP de 8 MiB Android ↔ Servidor D em 298 ms (≈ 225 Mbit/s em cada sentido simultâneo, mesma máquina); `ping` 20/20, média 4,5 ms; app Android: RSS 59 MB, CPU 3,8%. Bateria e vazão entre cidades: pendentes |

## 3. Interfaces testadas

- **Interface Windows (HTML/JS)** no navegador contra o serviço real (`nexus-uidev`):
  cadastro, conexão, criar rede (com descoberta LAN), convite, participantes, dispositivos,
  configurações (salvar MTU), "Verificar atualizações" (mensagem correta sem chave de
  assinatura), diagnóstico e log.
- **Instalador NSIS**: instalado pelo usuário (1.0.0) e atualizado por cima (1.0.1) — ver §3a.
- **App Android**: login/cadastro, conexão, entrar com convite, status, notificação.
- **Painel web**: login, painel, usuários, redes, dispositivos, sessões, auditoria, minha
  conta, link de redefinição → nova senha → login.

## 3a. Windows real (adaptador Wintun) — versão 1.0.1

Executado em 2026-12-04 no PC do usuário (Windows 11), com o instalador NSIS instalado por
ele como administrador; servidor/relay locais; par "servidor-d" (cliente completo em
netstack) na mesma máquina.

| Item | Resultado |
|---|---|
| Instalação 1.0.0 | Serviço `NexusVPN` rodando; cadastro e login pela interface OK |
| Defeito encontrado na 1.0.0 | Ao entrar na rede, "definir rotas: Elemento não encontrado" e loop "não foi possível criar o adaptador" — corrigido na 1.0.1 |
| Atualização 1.0.0 → 1.0.1 por cima | Conta, dispositivo e rede mantidos; reconexão automática após a atualização |
| Adaptador | `NEXUS` conectado, IP 10.10.0.2/24, MTU 1280, rotas 10.10.0.0/24 na interface, regra NRPT `.nexus → 10.10.0.1` |
| Ping 10.10.0.3 | 20/20, 0% de perda |
| DNS | `servidor-d.teste.nexus` e `servidor-d.nexus` → 10.10.0.3; DNS externo (google.com) inalterado |
| HTTP pelo nome `.nexus` | "NEXUS OK" |
| TCP 1433 | `Test-NetConnection` OK pela interface NEXUS; eco de 16 MiB com conteúdo idêntico (58 Mbit/s em modo bloco-espera, limite inferior) |
| UDP 7777 | Eco OK |
| Relay forçado | Caminho *Relay*, ping 10/10, contadores do relay subiram; ao desligar voltou para *P2P* |
| Memória | `nexus-svc` 44 MB, interface 28 MB |

Observação: o caminho direto escolhido usou um endereço do adaptador do Radmin VPN
(26.x.x.x) presente no PC — o NEXUS testa todos os endereços locais como candidatos.

## 4. Defeitos encontrados e corrigidos durante os testes

| Defeito | Correção |
|---|---|
| Windows: rotas falhavam com "Elemento não encontrado" (a biblioteca apagava todas as rotas da interface, inclusive as do sistema) e, após a falha, o serviço tentava recriar o adaptador em loop | Sincronização própria de rotas (só adiciona as que faltam, remove só as do NEXUS, aceita "já existe"), nova tentativa enquanto a interface fica pronta, adaptador liberado em caso de falha — versão 1.0.1 |
| Android: núcleo não iniciava (pasta de logs inexistente) | `NewRotatingFile` cria a pasta |
| Painel: aba Auditoria com erro interno (ID UUID lido como número) | Tipo corrigido + teste `TestAuditList` |
| Painel: "último acesso" vazio para quem só se cadastrou | Cadastro registra o acesso |
| Interface: subtítulo do login e variável `history` sombreando `window.history` | Corrigidos |
| Mobile: pacote não compilava no `go vet` do Windows | Restrição de build `linux` |

## 5. Pendências

1. Windows real: falta testar reinício do PC (teste 10), revogação com o adaptador real e
   desinstalação.
2. Testes externos 1, 4, 5, 6, 7 e 14 (procedimento no plano).
3. Subir `deploy/docker-compose.yml` em uma VPS (o Docker estava parado neste PC; só a
   sintaxe do Compose foi validada) e rodar a API com PostgreSQL (até agora só SQLite).
4. APK de release assinado (depende da chave do usuário).
