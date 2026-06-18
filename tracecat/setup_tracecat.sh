#!/bin/bash
# setup_tracecat.sh — Instalación oficial de Tracecat para lab de tesis
# Usa el flujo oficial: .env.example + env.sh + docker-compose.yml + Caddyfile
# MacBook 2019 Intel / macOS

set -e

TRACECAT_DIR="./tracecat"
VERSION="main"
BASE_URL="https://raw.githubusercontent.com/TracecatHQ/tracecat/${VERSION}"

echo "=== [1/5] Limpiando instalación anterior (si existe) ==="
mkdir -p "$TRACECAT_DIR"
cd "$TRACECAT_DIR"

# Borra .env anterior incompleto si existe
if [ -f .env ]; then
  echo "Borrando .env incompleto anterior..."
  rm -f .env
fi

echo "=== [2/5] Descargando archivos oficiales de Tracecat ==="
curl -sSfL -o docker-compose.yml    "${BASE_URL}/docker-compose.yml"
curl -sSfL -o Caddyfile             "${BASE_URL}/Caddyfile"
curl -sSfL -o .env.example          "${BASE_URL}/.env.example"
curl -sSfL -o env.sh                "${BASE_URL}/env.sh"
chmod +x env.sh

echo "=== [3/5] Generando .env con secretos via script oficial ==="
# env.sh lee .env.example y genera .env con secretos aleatorios
# Acepta 'localhost' como dominio para lab local
./env.sh

# Ajustes para lab local en macOS (sobrescribe valores del env generado)
echo ""
echo "=== [4/5] Ajustando variables para entorno local ==="

# Puerto 3690 por defecto de Tracecat
sed -i '' 's|^PUBLIC_APP_PORT=.*|PUBLIC_APP_PORT=3690|' .env 2>/dev/null || \
  echo "PUBLIC_APP_PORT=3690" >> .env

# URLs locales
sed -i '' 's|^PUBLIC_APP_URL=.*|PUBLIC_APP_URL=http://localhost:3690|' .env 2>/dev/null || \
  echo "PUBLIC_APP_URL=http://localhost:3690" >> .env

sed -i '' 's|^PUBLIC_API_URL=.*|PUBLIC_API_URL=http://localhost:3690/api/|' .env 2>/dev/null || \
  echo "PUBLIC_API_URL=http://localhost:3690/api/" >> .env

# Caddy en modo local
sed -i '' 's|^BASE_DOMAIN=.*|BASE_DOMAIN=:3690|' .env 2>/dev/null || \
  echo "BASE_DOMAIN=:3690" >> .env

sed -i '' 's|^ADDRESS=.*|ADDRESS=0.0.0.0|' .env 2>/dev/null || \
  echo "ADDRESS=0.0.0.0" >> .env

# Autenticación básica (no SAML, no OAuth para lab)
grep -q "TRACECAT__AUTH_TYPES" .env && \
  sed -i '' 's|^TRACECAT__AUTH_TYPES=.*|TRACECAT__AUTH_TYPES=basic|' .env || \
  echo "TRACECAT__AUTH_TYPES=basic" >> .env

echo ".env configurado para lab local."
cat .env | grep -E "^PUBLIC_|^BASE_DOMAIN|^ADDRESS" | head -10

echo "=== [5/5] Levantando Tracecat ==="
docker compose up -d

echo ""
echo "Esperando que los servicios inicien (30s)..."
sleep 30
docker compose ps

echo ""
echo "✅ Tracecat disponible en: http://localhost:3690"
echo "   Crea tu usuario admin al entrar por primera vez."
echo ""
echo "Red Docker de Tracecat: tracecat_default"
echo "Hostname interno API:   tracecat-api (o 'api' según versión)"
echo ""
echo "Próximo paso desde tu stack principal:"
echo "  docker compose -f docker-compose.yml -f docker-compose.override.yml up -d"