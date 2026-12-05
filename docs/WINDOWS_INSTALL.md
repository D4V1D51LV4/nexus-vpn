# Instalação no Windows

Compatível com Windows 10 (1809+), Windows 11 e Windows Server 2019/2022/2025, x64.

## O que o instalador coloca no computador

| Item | Local |
|---|---|
| Interface (`nexus-vpn.exe`) | `C:\Program Files\NEXUS VPN\` |
| Serviço `NexusVPN` (`nexus-svc.exe`, roda como SYSTEM, início automático, reinício em falha) | mesma pasta |
| Linha de comando (`nexusctl.exe`) e atalho "NEXUS VPN - Linha de comando" | mesma pasta / Menu Iniciar |
| Driver Wintun (`wintun.dll` 0.14.1, assinado pela WireGuard LLC) | mesma pasta; o adaptador "NEXUS" é criado ao conectar |
| Estado cifrado (DPAPI) e logs | `C:\ProgramData\NEXUS VPN\` (só SYSTEM e Administradores) |

O WebView2, usado pela interface, já vem no Windows 10/11; se faltar, o instalador o baixa.

## Instalar

1. Baixe `NEXUS VPN_1.0.0_x64-setup.exe`.
2. Abra o arquivo **pelo Explorador de Arquivos** (clique duplo). O Windows pedirá permissão
   de administrador (UAC), necessária para instalar o serviço e o adaptador de rede.
3. O SmartScreen pode avisar "Editor desconhecido", porque este pacote ainda não tem
   assinatura de código: clique em **Mais informações → Executar assim mesmo** somente se
   o arquivo veio de uma fonte confiável (confira o SHA-256 publicado pelo administrador):

   ```powershell
   Get-FileHash "$env:USERPROFILE\Downloads\NEXUS VPN_1.0.0_x64-setup.exe" -Algorithm SHA256
   ```
4. Ao final, a interface abre. Informe o endereço do servidor (ex.: `https://vpn.suaempresa.com.br`),
   e-mail e senha, e clique em **Entrar**. A VPN conecta em seguida.

Instalação silenciosa (implantação em massa, como administrador):

```powershell
& ".\NEXUS VPN_1.0.0_x64-setup.exe" /S
```

## Conferir se está funcionando

```powershell
Get-Service NexusVPN                                 # Status: Running
& "C:\Program Files\NEXUS VPN\nexusctl.exe" status
Get-NetAdapter -Name NEXUS                           # aparece após conectar
Get-DnsClientNrptRule | ? Comment -eq "NEXUS VPN"    # regra DNS para .nexus
```

## Firewall do Windows e serviços

O NEXUS não abre portas nem compartilhamentos. O adaptador "NEXUS" é classificado pelo
Windows como **rede pública** por padrão; para permitir, por exemplo, que colegas da rede
NEXUS acessem uma pasta compartilhada ou o SQL Server deste computador, crie regras
apenas para a sub-rede da sua rede NEXUS (exemplo `10.10.0.0/24`), como administrador:

```powershell
# Ping (ICMP) somente a partir da rede NEXUS
New-NetFirewallRule -DisplayName "NEXUS - ping" -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress 10.10.0.0/24 -Action Allow
# Compartilhamento de arquivos (SMB)
New-NetFirewallRule -DisplayName "NEXUS - SMB" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 10.10.0.0/24 -Action Allow
# Área de Trabalho Remota
New-NetFirewallRule -DisplayName "NEXUS - RDP" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.10.0.0/24 -Action Allow
# SQL Server (instância padrão)
New-NetFirewallRule -DisplayName "NEXUS - SQL Server" -Direction Inbound -Protocol TCP -LocalPort 1433 -RemoteAddress 10.10.0.0/24 -Action Allow
```

O serviço (SQL Server, ERP, servidor de jogo) precisa estar escutando em todas as
interfaces (`0.0.0.0`) ou no IP virtual. No SQL Server, habilite TCP/IP no SQL Server
Configuration Manager e defina a porta 1433.

## Atualizar

- Instale o novo `setup.exe` por cima: o serviço é parado, os arquivos substituídos, o
  serviço reinstalado, e a conta e as redes são mantidas.
- Ou use **Configurações → Verificar atualizações** (somente em compilações com a chave
  pública de atualização embutida e com manifesto assinado publicado no servidor).

## Desinstalar

**Configurações do Windows → Aplicativos → NEXUS VPN → Desinstalar.** O desinstalador para
e remove o serviço, o adaptador, as rotas e a regra DNS, e apaga `C:\ProgramData\NEXUS VPN`.
Para remover também o dispositivo da sua conta, use antes **Configurações → Sair da conta**
(ou revogue-o no painel depois).

## Compilar o instalador

Requisitos: Go 1.27+, Rust (stable) com o alvo MSVC, Node.js 20+, e o Wintun
(<https://www.wintun.net/>, versão 0.14.1, confira o hash da página).

```powershell
cd caminho\para\nexus-vpn
New-Item -ItemType Directory -Force bin\windows
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-s -w -X main.Version=1.0.0" -o bin\windows\nexus-svc.exe .\cmd\nexus-svc
go build -trimpath -ldflags "-s -w" -o bin\windows\nexusctl.exe .\cmd\nexusctl
Copy-Item C:\caminho\wintun\bin\amd64\wintun.dll bin\windows\
cd clients\windows\gui
npm ci
npx tauri build          # gera src-tauri\target\release\bundle\nsis\NEXUS VPN_1.0.0_x64-setup.exe
```

Para habilitar a atualização automática, inclua a chave pública gerada por `nexus-sign keygen`
no serviço: `-ldflags "-s -w -X main.Version=1.0.0 -X nexusvpn/clients/updater.PublicKey=<BASE64>"`.

Assinatura de código: com um certificado Authenticode, assine `nexus-vpn.exe`, `nexus-svc.exe`,
`nexusctl.exe` e o `setup.exe` com `signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a <arquivo>`.
