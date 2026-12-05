# Diagnóstico de problemas

Comece sempre por **Diagnóstico** na interface (no Android: Ajustes → Ver log) ou:

```powershell
& "C:\Program Files\NEXUS VPN\nexusctl.exe" status
& "C:\Program Files\NEXUS VPN\nexusctl.exe" diag
& "C:\Program Files\NEXUS VPN\nexusctl.exe" logs 200
```

Logs do Windows: `C:\ProgramData\NEXUS VPN\logs\nexus.log` (5 MB × 3, sem segredos).
Android, pelo computador: `adb logcat -s NexusVPN`.

## Mensagens e o que fazer

| Sintoma / mensagem | Causa provável | O que fazer |
|---|---|---|
| "O serviço NEXUS VPN não está em execução" | Serviço parado ou removido | `Start-Service NexusVPN` (PowerShell como administrador) ou reinstale |
| "Acesso negado ao serviço NEXUS VPN" | Sessão remota/não interativa ou conta sem permissão | Entre no computador localmente; administradores sempre têm acesso |
| "servidor inacessível" / faixa amarela "Servidor de controle inacessível" | Internet fora, servidor fora do ar ou bloqueado | Os túneis já estabelecidos continuam (até 24 h com a última configuração). Teste `curl https://SEU-SERVIDOR/healthz` |
| "e-mail ou senha incorretos" | E-mail ou senha errados | Após 10 erros a conta fica bloqueada por 15 min. Use "Esqueci minha senha" no painel |
| "muitas tentativas" (HTTP 429) | Limite de segurança | Aguarde alguns minutos |
| "código de convite inválido" | Convite expirado, revogado ou já usado | Peça um convite novo |
| "Este dispositivo foi revogado" | Revogado pelo usuário ou admin | Saia da conta e entre de novo (cria um dispositivo novo) |
| Conectado, mas "0 de N online" | Os outros estão desligados | Veja "Última conexão" em Dispositivos |
| Par sempre em **Relay** | NAT simétrico/CGNAT nos dois lados ou UDP bloqueado | Funciona, apenas mais lento. Teste em outra rede; libere UDP de saída; verifique se "Forçar Relay" está desligado |
| Par em "Conectando…" e nunca conecta | UDP totalmente bloqueado até para o relay (3478/3479) | Libere UDP de saída para o servidor; confira o relay no painel (estado "saudável") |
| `ping 10.10.0.x` falha, mas o par aparece online | Firewall do outro computador bloqueia ICMP | Crie a regra do [WINDOWS_INSTALL.md](WINDOWS_INSTALL.md#firewall-do-windows-e-serviços) |
| Pasta compartilhada / SQL / RDP não abre | Firewall do destino, serviço não escuta na interface, ou rede marcada como pública | Regras de firewall limitadas a `10.10.0.0/24`; no SQL Server, habilite TCP/IP na porta 1433 |
| Nome `.nexus` não resolve no Windows | Regra NRPT ausente ou DNS interno desligado | `Get-DnsClientNrptRule`; em Configurações, ative **DNS interno**; desconecte e conecte |
| Nome `.nexus` não resolve no Android | Outro app de DNS privado ("DNS particular") ativo | Em Configurações → Rede → DNS particular, use "Automático" |
| Jogo não acha a partida LAN | Descoberta LAN desligada na rede, ou o jogo usa IPX/camada 2 | Dono da rede: *Renomear / configurar → Descoberta LAN*. Se não funcionar, use "conectar por IP". Jogos que exigem camada 2 não são suportados |
| Android desconecta sozinho | Economia de bateria ou outra VPN ligada | Bateria "Sem restrições"; ative "VPN sempre ativa" |
| Outra VPN (Radmin, Hamachi, WARP) instalada | Conflito de rotas se usarem a mesma faixa | Use uma sub-rede NEXUS diferente (ex.: `10.30.0.0/24`) ao criar a rede |
| Download lento | Caminho via Relay ou limite de 20 Mbit/s por cliente no relay | Verifique o tipo de conexão; o administrador pode ajustar `RELAY_RATE_MBPS` |

## Testes manuais úteis

```powershell
Test-NetConnection 10.10.0.10 -Port 1433          # porta TCP pelo túnel
Resolve-DnsName servidor.empresa.nexus            # DNS interno
Get-NetRoute -InterfaceAlias NEXUS                # rotas da VPN
Get-NetIPAddress -InterfaceAlias NEXUS            # IP virtual
```

## Redefinir o cliente

Se o estado local ficar inconsistente, desinstale e instale de novo (a desinstalação apaga
`C:\ProgramData\NEXUS VPN`). Em último caso, como administrador:

```powershell
Stop-Service NexusVPN
& "C:\Program Files\NEXUS VPN\nexus-svc.exe" uninstall --purge
& "C:\Program Files\NEXUS VPN\nexus-svc.exe" install
```

O dispositivo antigo continua listado na conta; revogue-o em **Dispositivos**.
