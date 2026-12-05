# NEXUS VPN — Segurança

Este documento descreve o que o NEXUS VPN protege, contra quem, como e quais são os
limites conhecidos. Problemas de segurança devem ser comunicados ao mantenedor em
particular, sem abrir issue pública.

## 1. Ativos

| Ativo | Onde fica |
|---|---|
| Chave privada WireGuard de cada dispositivo | Só no dispositivo: `C:\ProgramData\NEXUS VPN\state.dat` (DPAPI, escopo máquina, pasta acessível só a SYSTEM e Administradores) / Android Keystore (AES-256-GCM, chave não exportável) / `/var/lib/nexus-vpn/state.json` (0600, root) |
| Chave privada "disco" (NaCl box) | Junto da chave WireGuard |
| Token do dispositivo e tokens de sessão do usuário | Mesmo armazenamento do cliente; no servidor só o **hash SHA-256** |
| Senhas | Servidor: hash **Argon2id** (m=19 MiB, t=2, p=1, sal aleatório). Nunca registradas em log |
| Segredo TOTP | Servidor (coluna `mfa_secret`) |
| Segredo do Relay (`NEXUS_RELAY_SECRET`) | Servidor e relays, em arquivo de segredo (`deploy/secrets/relay_secret`) |
| Tráfego dos usuários | Cifrado ponta a ponta pelo WireGuard (ChaCha20-Poly1305, Curve25519); servidor e relay nunca veem o conteúdo |
| Chave de assinatura de atualizações (Ed25519) | **Offline**, com o mantenedor; nunca no repositório, servidor ou pacote |

## 2. Modelo de ameaças

| # | Ameaça | Controles |
|---|---|---|
| A1 | Atacante na internet lê ou altera o tráfego | WireGuard ponta a ponta; o Relay só repassa pacotes já cifrados |
| A2 | Atacante tenta entrar em uma rede sem convite | Convites de 100 bits (`NXS-…`), com validade, limite de usos, revogação e aprovação opcional; limite de tentativas por IP; `UseInvite` atômico |
| A3 | Usuário legítimo tenta acessar rede de outro / dispositivo alheio | RBAC (dono/admin/membro) em todas as rotas; recurso de outro usuário responde **404** (não revela existência); netmap só contém pares da mesma rede; filtro de isolamento no próprio cliente (origem e destino precisam estar na mesma rede). Testado em `TestAuthorizationBoundaries` e `TestNetmapIsolation` |
| A4 | Força bruta de senha | Argon2id, limite por IP e por conta, bloqueio de 15 min após 10 falhas, verificação simulada para e-mail inexistente (tempo constante), TOTP opcional com proteção contra reuso do código |
| A5 | Roubo de token de sessão | Acesso expira em 15 min; refresh de 30 dias com **rotação** e detecção de reuso (reuso revoga a sessão inteira); sessões listáveis e encerráveis pelo usuário e pelo admin; troca de senha encerra as outras sessões |
| A6 | Dispositivo perdido ou comprometido | Revogação/bloqueio pelo usuário, dono da rede ou admin; o servidor avisa os pares pelo long-poll e o dispositivo some dos netmaps em < 1 s (medido: 201 ms no e2e, ≤ 3 s no emulador); "Renovar chaves" troca as chaves WireGuard |
| A7 | Uso do Relay como proxy aberto / amplificação | Relay exige token HMAC do dispositivo (30 min) e token de **par** origem→destino emitido pelo servidor; desafio de cookie antes de aceitar o cliente (retorno de rota); limite de 20 Mbit/s por cliente; limite de clientes; tempo ocioso de 90 s |
| A8 | Pacotes WireGuard forjados de endereços quaisquer | O magicsock só aceita pacotes WireGuard de endereços validados por "disco" (NaCl box com as chaves do par) ou do Relay autenticado |
| A9 | Outro usuário do mesmo PC controla a VPN | Named pipe `\\.\pipe\nexus-vpn` com ACL: SYSTEM e Administradores total; usuários com logon interativo leitura/escrita. **Limite:** qualquer usuário interativo do computador pode conectar/desconectar e usar a conta ali logada — o NEXUS considera o computador como a unidade de confiança |
| A10 | Malware local com privilégio de administrador | Fora do escopo: pode ler o estado DPAPI (escopo máquina). Mitigação: revogar o dispositivo |
| A11 | Atualização maliciosa | Manifesto assinado com Ed25519 (chave pública embutida na compilação) + SHA-256 e tamanho do pacote; HTTPS obrigatório para o download; sem chave pública embutida, a atualização automática fica desabilitada |
| A12 | XSS/CSRF no painel e na interface | CSP restritiva (`default-src 'self'`, `frame-ancestors 'none'`), escape de toda saída, sem `innerHTML` com dados não escapados, tokens no cabeçalho `Authorization` (não em cookie), `X-Content-Type-Options`, `Referrer-Policy` |
| A13 | Segredos em logs | Corpos de requisição nunca são registrados; auditoria guarda ação, alvo e IP, nunca senha/token/chave; testado em `TestPasswordNotLeaked` |
| A14 | Servidor de controle comprometido | **Limite importante:** quem controla o servidor pode distribuir chaves públicas falsas nos netmaps e se colocar dentro das redes (o modelo de confiança é o mesmo de Tailscale/Headscale). Mitigações: servidor mínimo atrás de Caddy, segredos em arquivos, auditoria, backup; operação pela equipe responsável |
| A15 | Indisponibilidade do servidor | Os túneis continuam com o último netmap válido (cache de 24 h); novos ingressos e mudanças esperam o servidor voltar |
| A16 | Exposição de serviços internos | Split tunnel: só as sub-redes NEXUS passam pela VPN; nenhum serviço é publicado na internet; o NEXUS não abre portas nem compartilhamentos |

## 3. Controles por componente

### Servidor (`nexus-server`)
- HTTPS por Caddy (Let's Encrypt) com HSTS; o servidor confia em `X-Forwarded-For` só com `NEXUS_TRUST_PROXY=true`.
- Cabeçalhos de segurança em todas as respostas; corpo JSON limitado a 64 KiB.
- Rate limiting geral por IP e específico para login, cadastro, recuperação e convites.
- `/metrics` protegido por token (`NEXUS_METRICS_TOKEN`) e bloqueado no Caddy.
- Recuperação de senha: token de uso único, 1 h (e-mail) ou 24 h (link gerado pelo admin), guardado como hash; a resposta não revela se o e-mail existe.
- Auditoria com retenção configurável (`NEXUS_AUDIT_RETENTION_DAYS`).
- Imagem Docker `distroless` sem shell, usuário não-root.

### Relay (`nexus-relay`)
- Não decifra nada; só encaminha entre pares autorizados pelo servidor.
- Endpoint de administração (`/stats`, `/metrics`) só na rede interna.

### Cliente Windows
- Serviço `NexusVPN` como SYSTEM; interface sem privilégios.
- Estado com DPAPI (escopo máquina) e ACL `SYSTEM + Administradores` na pasta.
- Regra NRPT só para o sufixo `.nexus`; o restante do DNS não é alterado.
- Logs rotativos sem segredos em `C:\ProgramData\NEXUS VPN\logs`.

### Android
- Estado cifrado com chave AES-256-GCM do Android Keystore; `allowBackup=false` e regras que excluem todos os dados de backup e transferência.
- Sockets do túnel protegidos com `VpnService.protect()`; DNS não-`.nexus` repassado ao DNS da rede física.

## 4. Verificações realizadas

| Verificação | Resultado (2026-12-04) |
|---|---|
| `govulncheck ./...` (dependências Go) | Nenhuma vulnerabilidade encontrada |
| `npm audit` (interface Windows) | 0 vulnerabilidades |
| Testes de autorização e entrada (`security_test.go`) | Passaram |
| Busca por segredos no repositório | Nenhum segredo versionado; `.gitignore` cobre `.env`, `secrets/`, `*.jks`, `keystore.properties`, bancos |

Ainda não verificado: `cargo audit` das dependências Rust da interface (ferramenta não
instalada neste ambiente), análise estática de Kotlin, teste de intrusão externo.

## 5. Limites conhecidos

- Sem assinatura de código (Authenticode) no instalador: não havia certificado disponível. O Windows SmartScreen mostrará aviso.
- APK de release depende da chave do usuário (`~/.nexusvpn/keystore.properties`); o APK entregue é de depuração.
- Sem fixação de certificado (pinning) no cliente: confia na cadeia de certificados do sistema.
- Criptografia pós-quântica não implementada (o WireGuard padrão não tem).
- O cliente Windows aceita `http://` apenas para endereços locais/privados (desenvolvimento); em produção use HTTPS.
