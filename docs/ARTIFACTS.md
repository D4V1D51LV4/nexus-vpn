# Inventário de artefatos — 1.0.0

Gerados em 2026-12-04 nesta máquina de desenvolvimento, a partir do código deste
repositório. Ficam em `releases/` (fora do Git, ignorado pelo `.gitignore`).

| Arquivo | Tamanho | SHA-256 | Observações |
|---|---|---|---|
| `NEXUS-VPN_1.0.0_x64-setup.exe` | 5,34 MiB | `e4f4df685543222bb62093391b13785628dd952dded91e47b0f7ee3051e4e3a0` | Instalador NSIS (perMachine, pt-BR). **Sem assinatura Authenticode.** Atualização automática desabilitada (sem chave pública embutida) |
| `NEXUS-VPN_1.0.0_android-debug.apk` | 76,2 MiB | `3e0ca77b2c848518205276bab908fa9fc568170935d219bc668673720105feaa` | APK de **depuração** (assinado com a chave de debug do SDK), arm64-v8a + armeabi-v7a + x86_64. Não usar para distribuição pública |

Conteúdo do instalador (`bin/windows/`):

| Arquivo | SHA-256 |
|---|---|
| `nexus-svc.exe` | `7a808c8a638181eff401f8c15260d0f4b0ff8900a67e41988b2530a200d302c0` |
| `nexusctl.exe` | `e9d9270f92f05c848ed87936bb9860b46376b90649abed32947be98132a231e9` |
| `wintun.dll` 0.14.1 amd64 (original, assinado pela WireGuard LLC; zip `07c25618…f24ef51`) | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

Binários de servidor (`go build ./cmd/...`): `nexus-server`, `nexus-relay`, `nexus-sign`
(ferramenta offline de assinatura) e `nexus-uidev` (somente desenvolvimento). A imagem
Docker é construída na VPS a partir de `deploy/Dockerfile`.

Conferir um arquivo:

```powershell
Get-FileHash .\releases\NEXUS-VPN_1.0.0_x64-setup.exe -Algorithm SHA256
```
