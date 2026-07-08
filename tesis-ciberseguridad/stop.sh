#!/bin/bash
# stop.sh — Detiene el stack completo de la tesis
# Uso: ./stop.sh

TESIS_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
TRACECAT_DIR="$TESIS_DIR/../tracecat"

echo "Deteniendo Tracecat..."
cd "$TRACECAT_DIR" && docker compose stop

echo "Deteniendo stack principal..."
cd "$TESIS_DIR" && docker compose stop

echo "✓ Stack detenido. Para reiniciar: ./start.sh"