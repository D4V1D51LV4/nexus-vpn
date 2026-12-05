#!/bin/sh
# Restaura um backup. Uso: ./scripts/restore.sh backups/nexus-AAAAMMDD-HHMMSS.sql.gz
set -eu
cd "$(dirname "$0")/.."
[ -f "${1:-}" ] || { echo "uso: $0 arquivo.sql.gz"; exit 2; }
printf "Isto substitui o banco atual pelo backup %s. Digite RESTAURAR para continuar: " "$1"
read -r ok; [ "$ok" = "RESTAURAR" ] || { echo "cancelado"; exit 1; }
docker compose stop server
gunzip -c "$1" | docker compose exec -T postgres psql -U nexus -d nexus -v ON_ERROR_STOP=1
docker compose start server
echo "restaurado."
