# Alterações

Formato: [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/). Versões: SemVer.

## [1.0.1] — 2026-12-04

### Corrigido
- Windows: falha "definir rotas: Elemento não encontrado" ao entrar numa rede e tentativa
  repetida de criar o adaptador. As rotas agora são sincronizadas sem apagar as rotas do
  sistema, e o adaptador é liberado se a configuração falhar. Encontrado na primeira
  instalação real.

## [1.0.0] — 2026-12-04

Primeira versão.

### Servidor e infraestrutura
- API REST com contas (Argon2id, TOTP, recuperação por e-mail ou link do admin, sessões com
  rotação de refresh e detecção de reuso), dispositivos, redes, convites, papéis e alocação
  de IP sem conflito.
- Coordenação por long-poll (netmap), revogação e bloqueio propagados em < 1 s.
- Relay UDP autenticado (HMAC, tokens por par, cookie anti-falsificação, limite de banda) e STUN.
- Painel web: estatísticas, relays, usuários, redes, dispositivos, sessões, auditoria, conta.
- Métricas Prometheus; Docker Compose com PostgreSQL, Caddy (TLS), Prometheus/Grafana;
  backup/restauração; segredos em arquivos.

### Clientes
- Núcleo comum em Go sobre wireguard-go: P2P com hole punching, fallback automático para
  Relay e retorno ao direto, DNS interno `.nexus`, isolamento entre redes, descoberta LAN
  (broadcast/multicast) opcional, cache do netmap para funcionar com o servidor fora do ar.
- Windows: serviço `NexusVPN` (Wintun, NRPT, DPAPI, IPC por named pipe com ACL), interface
  com bandeja, `nexusctl`, instalador NSIS, atualização assinada (Ed25519).
- Android: VpnService com núcleo Go (gomobile), estado no Android Keystore, reconexão
  após reinício e troca de rede, notificação persistente.
- Linux: serviço systemd (cliente) — compilado, não testado em máquina Linux.

### Limitações conhecidas
- Camada 3 (IPv4) apenas; sem túnel completo (todo o tráfego) nesta versão.
- Instalador sem assinatura de código; APK entregue em modo de depuração.
