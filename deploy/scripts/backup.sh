#!/bin/sh
# Backup lógico do PostgreSQL (compactado). Uso: ./scripts/backup.sh [pasta]
set -eu
cd "$(dirname "$0")/.."
dest="${1:-./backups}"
mkdir -p "$dest"
f="$dest/nexus-$(date +%Y%m%d-%H%M%S).sql.gz"
docker compose exec -T postgres pg_dump -U nexus -d nexus --clean --if-exists | gzip -9 > "$f"
chmod 600 "$f"
echo "backup: $f"
# mantém os 14 mais recentes
ls -1t "$dest"/nexus-*.sql.gz 2>/dev/null | tail -n +15 | xargs -r rm -f
