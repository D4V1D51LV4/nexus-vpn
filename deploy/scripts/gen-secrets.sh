#!/bin/sh
# Gera os segredos em deploy/secrets/ (0600). Não sobrescreve os existentes.
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets updates
gen() { [ -s "secrets/$1" ] || { head -c "$2" /dev/urandom | od -An -tx1 | tr -d ' \n' > "secrets/$1"; echo "gerado secrets/$1"; }; }
gen db_password 24
gen relay_secret 32
gen metrics_token 24
gen grafana_password 18
[ -f secrets/smtp_password ] || : > secrets/smtp_password
[ -s secrets/db_dsn ] || printf 'postgres://nexus:%s@postgres:5432/nexus?sslmode=disable' "$(cat secrets/db_password)" > secrets/db_dsn
# o contêiner roda como nonroot (uid 65532): permita leitura só a ele
chmod 0444 secrets/* 2>/dev/null || true
echo "Segredos prontos em deploy/secrets/ (fora do Git). Faça cópia segura do relay_secret e do db_password."
