# NEXUS VPN

Rede privada virtual própria, baseada em **WireGuard**, que coloca computadores
Windows, servidores Linux e celulares Android na mesma rede virtual (ex.: `10.10.0.0/24`),
com **conexão direta P2P** sempre que possível e **Relay automático** quando o NAT ou o
firewall não permitem o caminho direto. O tráfego é cifrado ponta a ponta também pelo
Relay.

- Cada dispositivo recebe um IP virtual fixo por rede (ex.: `10.10.0.2`) e um nome DNS
  (`pc-sao-paulo.empresa.nexus`).
- Redes isoladas entre si; convites com validade, limite de usos e aprovação opcional.
- Contas com Argon2id, verificação em duas etapas (TOTP) opcional, sessões revogáveis.
- Revogação e bloqueio chegam aos dispositivos em menos de 1 segundo.
- Descoberta LAN para jogos (broadcast/multicast UDP) opcional por rede.
- Painel web de administração, auditoria e métricas Prometheus.

> Não é uma VPN de camada 2: jogos ou programas que dependam de Ethernet/IPX ou de
> descoberta por protocolos não-IP não funcionam. Veja [docs/NETWORK_DESIGN.md](docs/NETWORK_DESIGN.md).

## Componentes

| Pasta | O que é |
|---|---|
| `cmd/nexus-server`, `services/server` | API, autenticação, redes, convites, coordenação, painel (`/admin/`) |
| `cmd/nexus-relay`, `services/relay` | Relay UDP autenticado + STUN |
| `clients/core` | Núcleo do cliente: wireguard-go, magicsock (P2P/Relay/hole punching), DNS, isolamento |
| `cmd/nexus-svc`, `clients/daemon` | Serviço do Windows/Linux (IPC local, estado cifrado, logs) |
| `cmd/nexusctl` | Linha de comando |
| `clients/windows/gui` | Interface do Windows (Tauri) e instalador NSIS |
| `clients/android`, `clients/mobile` | App Android (Kotlin/Compose + núcleo Go via gomobile) |
| `admin-web` | Painel web embutido no servidor |
| `deploy` | Docker Compose para VPS (PostgreSQL, Caddy/TLS, Prometheus/Grafana) |
| `installers/linux` | Unidades systemd |
| `tests/integration` | Teste ponta a ponta (servidor + relay + 3 clientes) |
| `docs` | Documentação |

## Início rápido (desenvolvimento, sem VPS)

Requisitos: Go 1.27+. Tudo roda numa máquina só, sem administrador:

```powershell
go test ./...                       # unitários, segurança, carga e o teste ponta a ponta
go build -o bin/ ./cmd/...
```

Servidor e relay locais (em um PowerShell; o segredo é gerado na hora e não é salvo):

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$env:NEXUS_RELAY_SECRET = ($b | % { $_.ToString('x2') }) -join ''
$env:NEXUS_DB = "sqlite:nexus-dev.db"
$env:NEXUS_RELAYS = "r1|local|127.0.0.1:3479|127.0.0.1:3478|http://127.0.0.1:9090"
$env:NEXUS_LISTEN = "127.0.0.1:8080"
$env:RELAY_LISTEN = "127.0.0.1:3479"; $env:STUN_LISTEN = "127.0.0.1:3478"
Start-Process .\bin\nexus-relay.exe; .\bin\nexus-server.exe
```

Painel: <http://127.0.0.1:8080/admin/> (o primeiro cadastro vira administrador).
Para testar a interface do cliente no navegador, sem instalar o serviço:

```powershell
.\bin\nexus-uidev.exe -test-services     # abre http://127.0.0.1:8770
```

## Instalação e uso

- Windows: [docs/WINDOWS_INSTALL.md](docs/WINDOWS_INSTALL.md)
- Android: [docs/ANDROID_INSTALL.md](docs/ANDROID_INSTALL.md)
- Servidor em VPS: [docs/SERVER_DEPLOYMENT.md](docs/SERVER_DEPLOYMENT.md)
- Manual do usuário: [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
- Painel administrativo: [docs/ADMIN_GUIDE.md](docs/ADMIN_GUIDE.md)
- Problemas: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)

## Documentação técnica

[Arquitetura](docs/ARCHITECTURE.md) · [Rede](docs/NETWORK_DESIGN.md) · [Segurança](docs/SECURITY.md) ·
[Plano de testes](docs/TEST_PLAN.md) · [Relatório de testes](docs/TEST_REPORT.md) ·
[Alterações](docs/CHANGELOG.md) · [Licenças](docs/LICENSES.md) · [Artefatos](docs/ARTIFACTS.md)

## Compilar os pacotes

| Pacote | Comando | Saída |
|---|---|---|
| Instalador Windows | ver [WINDOWS_INSTALL.md](docs/WINDOWS_INSTALL.md#compilar-o-instalador) | `NEXUS VPN_1.0.0_x64-setup.exe` |
| APK Android | `scripts\build-android-core.ps1` e `clients\android\gradlew assembleDebug` | `app-debug.apk` |
| Imagem Docker | `docker compose -f deploy/docker-compose.yml build` | `nexus-vpn:1.0.0` |

## Licença

O código deste projeto usa a [licença MIT](LICENSE). Os componentes de terceiros mantêm as próprias licenças, listadas em [docs/LICENSES.md](docs/LICENSES.md).
