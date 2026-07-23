#!/bin/bash
# start.sh — Levanta el stack completo de la tesis
# Uso: chmod +x start.sh && ./start.sh
# Ejecutar desde: ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad

set -e

TESIS_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
TRACECAT_DIR="$TESIS_DIR/../tracecat"

echo "================================================"
echo "  Stack Tesis Ciberseguridad — Inicio"
echo "================================================"

# ── 1. Wazuh Indexer ─────────────────────────────
echo ""
echo "[1/5] Iniciando Wazuh Indexer..."
cd "$TESIS_DIR"
docker compose up -d wazuh.indexer
echo "Esperando 45 segundos..."
sleep 45
docker ps --format "  {{.Names}}: {{.Status}}" | grep wazuh-indexer

# ── 2. Wazuh Manager ─────────────────────────────
echo ""
echo "[2/5] Iniciando Wazuh Manager..."
docker compose up -d wazuh.manager

# Antes esto necesitaba un workaround manual (mkdir/touch de etc/shared/ar.conf
# + wazuh-control restart) porque /var/ossec/etc no era un volumen con nombre
# y el entrypoint de Wazuh nunca restauraba etc/shared/ correctamente. Corregido
# en docker-compose.yml (volumen wazuh-manager-etc + montaje vía
# /wazuh-config-mount) — ahora basta con esperar a que el healthcheck pase.
echo "  Esperando a que wazuh-manager esté 'healthy' (hasta 4 min)..."
status="starting"
for i in $(seq 1 24); do
  status=$(docker inspect --format='{{.State.Health.Status}}' wazuh-manager 2>/dev/null || echo "starting")
  [ "$status" = "healthy" ] && break
  sleep 10
done
if [ "$status" != "healthy" ]; then
  echo "  ⚠ wazuh-manager no llegó a 'healthy' (estado: $status)."
  echo "    Revisa: docker compose logs wazuh.manager"
fi
docker ps --format "  {{.Names}}: {{.Status}}" | grep wazuh-manager

# ── 3. Wazuh Dashboard ───────────────────────────
echo ""
echo "[3/5] Iniciando Wazuh Dashboard..."
docker compose up -d wazuh.dashboard
sleep 10
docker ps --format "  {{.Names}}: {{.Status}}" | grep wazuh-dashboard

# ── 4. Modelo ML + LangChain + DVWA ─────────────
echo ""
echo "[4/5] Iniciando Modelo ML, LangChain y DVWA..."
docker compose up -d modelo-ml langchain-service dvwa
sleep 15
docker ps --format "  {{.Names}}: {{.Status}}" | grep -E "modelo-ml|langchain|dvwa"

# ── 5. Tracecat ──────────────────────────────────
echo ""
echo "[5/5] Iniciando Tracecat (SOAR)..."
cd "$TRACECAT_DIR"
docker compose -f docker-compose.yml start 2>/dev/null || docker compose -f docker-compose.yml up -d
sleep 10
docker ps --format "  {{.Names}}: {{.Status}}" | grep -E "api|ui|temporal|caddy" | head -5

# ── Resumen ──────────────────────────────────────
echo ""
echo "================================================"
echo "  Estado final del stack"
echo "================================================"
docker ps --format "  {{.Names}}: {{.Status}}"

echo ""
echo "URLs disponibles:"
echo "  Wazuh Dashboard : https://localhost        (admin/admin)"
echo "  Modelo ML API   : http://localhost:8000/docs"
echo "  LangChain API   : http://localhost:8001/docs"
echo "  DVWA            : http://localhost:8080    (admin/password)"
echo "  Tracecat        : http://localhost:3690"
echo ""
echo "Para probar el pipeline:"
echo "  curl http://localhost:8000/health"
echo "  curl http://localhost:8001/health"
echo "================================================"