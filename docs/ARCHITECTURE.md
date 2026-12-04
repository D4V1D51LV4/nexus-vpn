# NEXUS VPN — Arquitetura

## 1. Visão geral

NEXUS VPN é uma VPN IP de camada 3 que liga dispositivos Windows, Linux e Android
em redes virtuais privadas. O túnel é **WireGuard** (implementação oficial
`wireguard-go`), o caminho preferido é **direto (P2P)** e, quando não há caminho
direto, o tráfego passa — ainda cifrado ponta a ponta — por um **Relay**.

```
                 ┌────────────────────── Plano de controle (HTTPS) ───────────────────────┐
                 │  nexus-server: API · autenticação · coordenação · sinalização · painel  │
                 │                 PostgreSQL (produção) / SQLite (desenvolvimento)         │
                 └────────▲──────────────────────▲───────────────────────────▲─────────────┘
                          │ long-poll netmap     │                           │ HMAC (segredo compartilhado)
                          │                      │                           ▼
 ┌────────────────┐       │        ┌─────────────┴──┐                 ┌──────────────┐
 │ Windows (svc)  │◄──────┴───────►│ Android (app)  │                 │ nexus-relay  │
 │ wireguard-go   │  WireGuard UDP │ wireguard-go   │                 │ Relay UDP +  │
 │ + Wintun       │◄═════P2P══════►│ + VpnService   │                 │ STUN         │
 └───────┬────────┘                └───────┬────────┘                 └──────▲───────┘
         └════════ via Relay (pacotes WireGuard cifrados, cabeçalho NXR1) ═══╝
```

## 2. Componentes

| Componente | Local | Tecnologia | Função |
|---|---|---|---|
| `nexus-server` | `cmd/nexus-server`, `services/server/*` | Go | API REST, autenticação (Argon2id, TOTP), redes, convites, alocação de IP, coordenação (netmap), sinalização (long-poll), emissão de tokens de Relay, painel administrativo embutido, métricas |
| `nexus-relay` | `cmd/nexus-relay`, `services/relay` | Go | Relay UDP autenticado por tokens HMAC, servidor STUN (RFC 5389), métricas, health check |
| Núcleo do cliente | `clients/core` | Go | `magicsock` (Bind do WireGuard que escolhe P2P/Relay), STUN, disco (pings cifrados NaCl box), máquina de estados de caminho, filtro de isolamento, DNS interno, replicação controlada de broadcast/multicast |
| `nexus-svc` | `cmd/nexus-svc` | Go | Daemon/serviço do Windows (e Linux). Wintun + winipcfg (IP, rotas, DNS). IPC local por *named pipe* com ACL + token |
| GUI Windows | `clients/windows/gui` | Tauri (Rust) + HTML/JS | Interface; fala com o serviço pelo *named pipe*. Fechar a GUI não derruba a VPN |
| `nexusctl` | `cmd/nexusctl` | Go | CLI de administração/diagnóstico do serviço local |
| App Android | `clients/android` | Kotlin + `VpnService` + AAR Go (`gomobile`) | Cliente VPN; o mesmo núcleo Go roda no Android |
| Painel web | `admin-web/` | HTML/JS sem dependências | Usuários, redes, dispositivos, relays, auditoria, métricas |
| Banco | `database/migrations` | SQL portátil | PostgreSQL em produção, SQLite em dev/testes |
| Infra | `infrastructure/` | Docker, Compose, Caddy, Prometheus | Implantação em VPS |

Os serviços de API, autenticação, coordenação e sinalização são pacotes Go
separados (`services/server/{api,auth,store,coord}`) publicados num único binário
para simplificar a primeira VPS; o Relay é binário separado para poder ser
replicado em várias regiões.

## 3. Plano de controle × plano de dados

* **Controle** (TLS): login, dispositivos, redes, convites, IPs, chaves **públicas**,
  endpoints observados, tokens de Relay, revogação, auditoria.
* **Dados** (UDP): pacotes WireGuard entre dispositivos — diretos ou encapsulados no
  Relay. O servidor central nunca recebe chaves privadas nem tráfego dos túneis.
  O Relay vê apenas pacotes WireGuard cifrados.

O cliente guarda localmente o último *netmap*: se a API cair, os túneis continuam
(chaves e endpoints já conhecidos). Política: o netmap em cache vale por até
**24 h** (`netmap_cache_ttl`); tokens de Relay valem 30 min e são renovados pelo
netmap — com a API fora do ar, o Relay deixa de funcionar ao expirar o token, mas
caminhos diretos seguem ativos.

## 4. Fluxo de conexão

1. Dispositivo gera par de chaves WireGuard (X25519) e par *disco* (NaCl box) localmente.
2. Usuário faz login (`/v1/auth/login`) e registra o dispositivo (`/v1/devices`)
   enviando somente as chaves públicas; recebe um **token de dispositivo**.
3. Dispositivo cria rede ou ingressa por convite → recebe IP virtual.
4. Daemon chama `GET /v1/netmap?since=N` (long-poll de até 25 s). O netmap traz IPs,
   peers autorizados, endpoints candidatos, relays e tokens de Relay por par.
5. Daemon publica seus endpoints (`POST /v1/endpoints`): IPs locais + endereço
   refletido obtido via STUN no **mesmo socket UDP** do WireGuard.
6. Por peer, a máquina de estados (ver NETWORK_DESIGN.md) envia pings *disco* a todos
   os candidatos (hole punching simultâneo); confirmado o PONG, o caminho vira
   **Direta (P2P)**; sem resposta no prazo, **Relay**. Sondagens continuam em
   segundo plano para voltar ao direto.
7. Métricas (latência, bytes, tipo de caminho) são expostas pelo IPC à interface.

## 5. Decisões técnicas (ADR resumidos)

| # | Decisão | Justificativa |
|---|---|---|
| 1 | Go para servidor, relay e núcleo do cliente | `wireguard-go` é a implementação oficial em userspace, compila para Windows/Linux/Android sem CGO; um único núcleo para todas as plataformas |
| 2 | WireGuard via `conn.Bind` próprio (*magicsock*) | Permite STUN, hole punching e Relay no mesmo socket sem alterar o protocolo WireGuard nem criar criptografia nova |
| 3 | Wintun + winipcfg no Windows | Driver oficial do WireGuard, assinado, redistribuível |
| 4 | Long-poll HTTP em vez de WebSocket | Atravessa proxies, simples, sem dependências; latência de sinalização < 1 s |
| 5 | PostgreSQL em produção, SQLite em dev | Mesma SQL portátil; dev local sem Docker |
| 6 | Tokens de Relay HMAC por par (origem→destino) | Relay valida sem consultar o banco; impede uso do Relay para alvos arbitrários; expiração curta garante revogação |
| 7 | Disco com NaCl box (X25519+XSalsa20-Poly1305) | Primitivas padrão (`x/crypto`), chave separada da chave WireGuard |
| 8 | Tauri na GUI Windows | Já validado neste ambiente; gera instalador NSIS |
| 9 | gomobile para Android | Reaproveita o mesmo núcleo; `VpnService` entrega o fd do TUN |
| 10 | MTU padrão 1280 | Cabe com folga sob IPv6 + WireGuard + cabeçalho do Relay (37 B) |
| 11 | Camada 3 apenas | Camada 2 universal não é prometida; broadcast/multicast via replicação seletiva |

## 6. Estrutura do repositório

```
NEXUS-VPN/
├── cmd/                 binários (nexus-server, nexus-relay, nexus-svc, nexusctl, nexus-testpeer)
├── shared/protocol/     tipos da API, formato Relay (NXR1), disco (NXD1), STUN
├── services/server/     api · auth · store · coord (netmap/sinalização)
├── services/relay/      relay UDP + STUN + métricas
├── clients/core/        núcleo Go do cliente (magicsock, estados, DNS, filtro)
├── clients/mobile/      binding gomobile para Android
├── clients/windows/gui/ interface Tauri
├── clients/android/     app Kotlin
├── admin-web/           painel administrativo (embutido no servidor)
├── database/migrations/ SQL
├── infrastructure/      docker, compose, monitoring
├── installers/          NSIS (Windows), assinatura Android
├── tests/               integração ponta a ponta (netstack), rede, segurança
├── scripts/             build, testes, implantação
└── docs/                documentação
```
