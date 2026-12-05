# Implantação do servidor (VPS)

Uma VPS Linux pequena atende de dezenas a centenas de dispositivos: 1 vCPU, 1 GB de RAM,
10 GB de disco, IPv4 público. O tráfego dos usuários só passa pela VPS quando o caminho
direto falha (Relay); dimensione a banda da VPS para esses casos.

> Nenhuma VPS ou domínio foi provisionado por este projeto. Os passos abaixo partem de
> uma VPS nova com Ubuntu 24.04 ou Debian 12 e de um domínio seu.

## 1. Pré-requisitos

1. Registro DNS do tipo **A**: `vpn.exemplo.com.br` → IP público da VPS.
2. Portas liberadas no firewall do provedor e na VPS:

| Porta | Protocolo | Uso |
|---|---|---|
| 80, 443 | TCP | Caddy (certificado Let's Encrypt e API/painel HTTPS) |
| 3478 | UDP | STUN (descoberta do endereço público) |
| 3479 | UDP | Relay |
| 22 | TCP | SSH de administração (restrinja ao seu IP se possível) |

```bash
sudo apt update && sudo apt install -y docker.io docker-compose-v2 git ufw
sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
sudo ufw allow 3478/udp && sudo ufw allow 3479/udp && sudo ufw enable
```

## 2. Configurar

```bash
git clone <URL do seu repositório> /opt/nexus && cd /opt/nexus/deploy
cp .env.example .env
nano .env                      # NEXUS_DOMAIN, ACME_EMAIL, NEXUS_RELAYS, NEXUS_BOOTSTRAP_ADMIN_EMAIL
sh scripts/gen-secrets.sh      # cria deploy/secrets/* (0444, fora do Git)
```

Em `NEXUS_RELAYS`, use o domínio público nas portas 3479/3478 e `http://relay:9090` como URL
de administração (rede interna do Compose). Para vários relays em regiões diferentes,
rode `nexus-relay` em outras VPS com o **mesmo** `relay_secret` e liste-os separados por vírgula:

```
NEXUS_RELAYS=sp1|sao-paulo|vpn.exemplo.com.br:3479|vpn.exemplo.com.br:3478|http://relay:9090,us1|virginia|relay-us.exemplo.com.br:3479|relay-us.exemplo.com.br:3478|
```

E-mail de recuperação de senha (opcional): preencha `NEXUS_SMTP_ADDR` (ex.: `smtp.exemplo.com.br:587`),
`NEXUS_SMTP_USER`, `NEXUS_SMTP_FROM` e grave a senha em `deploy/secrets/smtp_password`.

## 3. Subir

```bash
docker compose up -d --build
docker compose ps                         # todos "healthy"/"running"
curl -s https://vpn.exemplo.com.br/healthz
docker compose logs -f server             # logs em JSON, sem segredos
```

Abra `https://vpn.exemplo.com.br/admin/` e **cadastre primeiro o e-mail definido em
`NEXUS_BOOTSTRAP_ADMIN_EMAIL`**: ele vira administrador. Com `NEXUS_OPEN_SIGNUP=false`, os
demais cadastros pelos aplicativos ficam bloqueados; para liberar temporariamente, mude para
`true` e rode `docker compose up -d`.

Promover outro administrador pela linha de comando:

```bash
docker compose exec server /usr/local/bin/nexus-server -promote pessoa@exemplo.com.br
```

## 4. Monitoramento (opcional)

```bash
docker compose --profile monitoring up -d
ssh -L 3000:localhost:3000 usuario@vpn.exemplo.com.br     # no seu computador
```

Grafana em <http://localhost:3000> (usuário `admin`, senha em `deploy/secrets/grafana_password`),
com o Prometheus já configurado como fonte. Métricas úteis: `nexus_devices_online`,
`nexus_logins_total`, `nexus_rate_limited_total`, `nexus_http_requests_5xx_total`, e as do relay
(clientes, bytes, descartes por autenticação/limite).

## 5. Backup, atualização e reversão

Backup diário (cron do root):

```bash
sudo crontab -e
# 30 3 * * * cd /opt/nexus/deploy && sh scripts/backup.sh /opt/nexus/backups >> /var/log/nexus-backup.log 2>&1
```

Guarde também, fora da VPS, `deploy/secrets/` e `deploy/.env`. Sem o `relay_secret` original
os relays precisam ser reconfigurados; sem o `db_password` o backup continua restaurável
(é um dump SQL).

Atualizar para uma nova versão:

```bash
cd /opt/nexus && git pull
cd deploy && sh scripts/backup.sh && docker compose up -d --build
```

Reverter: volte o código (`git checkout <versão anterior>`), `docker compose up -d --build` e,
se a nova versão tiver alterado o banco, restaure o backup feito antes:

```bash
sh scripts/restore.sh backups/nexus-AAAAMMDD-HHMMSS.sql.gz
```

As migrações são aplicadas automaticamente na inicialização e registradas na tabela
`schema_migrations`.

## 6. Sem Docker (systemd)

Compile `nexus-server` e `nexus-relay` (`GOOS=linux go build ./cmd/...`), crie o usuário
`nexus`, coloque os segredos em `/etc/nexus/` (0400) e use
`installers/linux/nexus-relay.service` como modelo (o servidor segue o mesmo padrão, com
`NEXUS_DB_FILE`, `NEXUS_RELAY_SECRET_FILE` e um proxy HTTPS na frente).

## 7. Distribuir atualizações assinadas dos clientes

No seu computador (offline), uma única vez:

```powershell
.\bin\nexus-sign.exe keygen -out D:\cofre\nexus-update.key
```

Compile os clientes com a chave pública impressa (veja WINDOWS_INSTALL.md). A cada versão:

```powershell
.\bin\nexus-sign.exe sign -key D:\cofre\nexus-update.key -version 1.1.0 -notes "Correções" -pkg "windows-amd64=https://vpn.exemplo.com.br/dl/NEXUS-VPN_1.1.0_x64-setup.exe=C:\dist\NEXUS-VPN_1.1.0_x64-setup.exe" -out update.json
```

Copie `update.json` para `deploy/updates/`, defina `NEXUS_UPDATE_MANIFEST=/updates/update.json`
no `.env` e publique o instalador em um endereço HTTPS. `docker compose up -d` aplica.
