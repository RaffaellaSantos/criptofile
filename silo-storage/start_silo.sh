#!/usr/bin/env bash
set -euo pipefail

# Carrega variáveis do .env se existir (na pasta atual ou na pasta pai)
if [ -f .env ]; then
  set -a; source .env; set +a
elif [ -f ../.env ]; then
  set -a; source ../.env; set +a
fi

SILO_CONTAINER="${SILO_CONTAINER:-pgsty-silo}"
SILO_ROOT_USER="${SILO_ROOT_USER:-admin_silo_root}"
SILO_ROOT_PASSWORD="${SILO_ROOT_PASSWORD:-TroquePorUmaSenhaForteComMinimo16Caracteres!}"
SILO_BUCKET="${SILO_BUCKET:-vault-files}"
APP_USER="${SILO_APP_ACCESS_KEY:-criptofile_app_service}"
APP_PASS="${SILO_APP_SECRET_KEY:-SenhaSeguraAppStorage2026!}"

echo "[1/4] Aguardando o SILO ficar saudável..."
until docker exec "$SILO_CONTAINER" mc ready local >/dev/null 2>&1; do
  sleep 2
done

echo "[2/4] Configurando alias administrativo..."
docker exec "$SILO_CONTAINER" mc alias set local http://localhost:9000 "$SILO_ROOT_USER" "$SILO_ROOT_PASSWORD" >/dev/null

echo "[3/4] Criando bucket '$SILO_BUCKET' com Object Lock (se não existir)..."
if ! docker exec "$SILO_CONTAINER" mc ls "local/$SILO_BUCKET" >/dev/null 2>&1; then
  docker exec "$SILO_CONTAINER" mc mb --with-lock "local/$SILO_BUCKET"
  docker exec "$SILO_CONTAINER" mc anonymous set none "local/$SILO_BUCKET"
  echo "Bucket '$SILO_BUCKET' criado com sucesso."
else
  echo "Bucket '$SILO_BUCKET' já existe."
fi

echo "[4/4] Criando política restrita ao bucket e conta da aplicação ($APP_USER)..."
docker exec -i "$SILO_CONTAINER" sh -c 'cat > /tmp/criptofile-app-policy.json' <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:GetBucketLocation"
      ],
      "Resource": ["arn:aws:s3:::$SILO_BUCKET"]
    },
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:PutObjectRetention",
        "s3:GetObjectRetention"
      ],
      "Resource": ["arn:aws:s3:::$SILO_BUCKET/*"]
    }
  ]
}
EOF

docker exec "$SILO_CONTAINER" mc admin policy create local criptofile-app-policy /tmp/criptofile-app-policy.json >/dev/null
docker exec "$SILO_CONTAINER" rm -f /tmp/criptofile-app-policy.json

docker exec "$SILO_CONTAINER" mc admin user add local "$APP_USER" "$APP_PASS" >/dev/null
docker exec "$SILO_CONTAINER" mc admin policy attach local criptofile-app-policy --user "$APP_USER" >/dev/null

echo "Setup do PGSTY SILO concluído com sucesso! Usuário '$APP_USER' pronto."