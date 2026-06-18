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
docker compose start wazuh.indexer 2>/dev/null || docker compose up -d wazuh.indexer
echo "Esperando 45 segundos..."
sleep 45
docker ps --format "  {{.Names}}: {{.Status}}" | grep wazuh-indexer

# ── 2. Wazuh Manager ─────────────────────────────
echo ""
echo "[2/5] Iniciando Wazuh Manager..."
docker compose start wazuh.manager 2>/dev/null || docker compose up -d wazuh.manager
echo "Esperando 45 segundos..."
sleep 45

echo "  Inicializando archivos requeridos por Wazuh..."
docker exec wazuh-manager bash -c "
  mkdir -p /var/ossec/etc/shared && \
  touch /var/ossec/etc/shared/ar.conf && \
  touch /var/ossec/etc/client.keys && \
  chmod 640 /var/ossec/etc/client.keys && \
  /var/ossec/bin/wazuh-control restart
" > /dev/null 2>&1
sleep 20
docker ps --format "  {{.Names}}: {{.Status}}" | grep wazuh-manager

# ── 3. Wazuh Dashboard ───────────────────────────
echo ""
echo "[3/5] Iniciando Wazuh Dashboard..."
docker compose start wazuh.dashboard 2>/dev/null || docker compose up -d wazuh.dashboard
sleep 10
docker ps --format "  {{.Names}}: {{.Status}}" | grep wazuh-dashboard

# ── 4. Modelo ML + LangChain + DVWA ─────────────
echo ""
echo "[4/5] Iniciando Modelo ML, LangChain y DVWA..."
docker compose start modelo-ml langchain-service dvwa 2>/dev/null || \
  docker compose up -d modelo-ml langchain-service dvwa
sleep 15
docker ps --format "  {{.Names}}: {{.Status}}" | grep -E "modelo-ml|langchain|dvwa"

# ── 5. Tracecat ──────────────────────────────────
echo ""
echo "[5/5] Iniciando Tracecat (SOAR)..."
cd "$TRACECAT_DIR"
docker compose start 2>/dev/null || docker compose up -d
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