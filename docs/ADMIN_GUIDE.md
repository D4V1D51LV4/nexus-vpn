# Guia do painel administrativo

Endereço: `https://SEU-SERVIDOR/admin/` (em desenvolvimento, `http://127.0.0.1:8080/admin/`).
Qualquer usuário pode entrar para cuidar da própria conta; as abas de administração
aparecem só para administradores.

## Quem é administrador

- O primeiro usuário cadastrado, ou o e-mail definido em `NEXUS_BOOTSTRAP_ADMIN_EMAIL`.
- Outros: **Usuários → Tornar admin**, ou `nexus-server -promote email` no servidor.

Administrador do servidor é diferente de **dono/administrador de uma rede**: redes são
gerenciadas pelos seus donos nos aplicativos (convites, aprovações, IPs); o administrador
do servidor pode desativar, excluir e inspecionar qualquer rede.

## Abas

| Aba | O que mostra | Ações |
|---|---|---|
| **Painel** | Usuários, redes, dispositivos, online agora, sessões, tempo no ar; estado de cada relay (saudável/falha, clientes, tráfego) | — |
| **Usuários** | Nome, e-mail, criação, último acesso, MFA, estado | Bloquear/desbloquear (encerra sessões e desconecta os dispositivos), tornar/remover admin, **Link de nova senha** (uso único, 24 h) |
| **Redes** | Nome, sub-rede, dispositivos online, opções | Participantes, desativar/reativar (corta todos os túneis da rede), excluir (exige digitar o nome) |
| **Dispositivos** | Todos os dispositivos, usuário, sistema/versão, redes e IPs, último contato | Bloquear/desbloquear, revogar (definitivo) |
| **Sessões** | Sessões ativas de todos (início, expiração, IP, aplicativo) | Encerrar |
| **Auditoria** | Ações de segurança e administração (login, cadastro, convites, revogações, bloqueios…) com autor, alvo e IP | Paginação |
| **Minha conta** | Seus dados e sessões | Alterar senha, ativar/desativar verificação em duas etapas, encerrar sessões |

## Tarefas comuns

**Usuário esqueceu a senha (sem SMTP configurado):** Usuários → *Link de nova senha* → envie
o link por um canal seguro (ele aparece uma única vez e vale 24 h). Com SMTP configurado, o
próprio usuário usa "Esqueci minha senha" na tela de login do painel.

**Computador roubado:** Dispositivos → *Revogar* no dispositivo. Ele some das redes em menos
de um segundo para os outros membros. Considere também *Bloquear* o usuário e encerrar
as sessões se a senha puder ter vazado.

**Funcionário desligado:** Usuários → *Bloquear*. Sessões encerradas e dispositivos
desconectados. A conta e o histórico de auditoria ficam preservados.

**Relay com falha:** o Painel mostra o erro da última verificação. Confira no servidor do
relay: `docker compose logs relay`, portas UDP 3478/3479 abertas, e se o `relay_secret` é o
mesmo do servidor.

**Ativar verificação em duas etapas:** Minha conta → *Ativar* → cadastre a chave no
aplicativo autenticador → informe o código de 6 dígitos. Recomendado para todos os admins.

## Privacidade

O painel nunca mostra senhas, tokens nem chaves privadas (o servidor não as possui). Ele
conhece: e-mail, nome, chaves públicas WireGuard, IPs virtuais, endereços IP públicos de
conexão, versão do aplicativo, contadores de tráfego e horários de contato.
