#!/bin/bash
# ============================================================
# TESIS: Modelo de gestión de incidentes de ciberseguridad
# Wazuh Active Response — integración con pipeline ML + LLM
# Archivo: /var/ossec/active-response/bin/modelo-ml-ar.sh
# ============================================================
#
# Wazuh ejecuta este script cada vez que una alerta supera
# el nivel definido en ossec.conf (nivel >= 6 por defecto).
# El script extrae features del JSON de la alerta y las
# envía al pipeline completo (modelo-ml → langchain-service).
#
# Documentación Wazuh active-response:
# https://documentation.wazuh.com/current/user-manual/capabilities/active-response/

PIPELINE_URL="http://langchain-service:8001/pipeline"
LOG_FILE="/var/ossec/logs/active-response/modelo-ml-ar.log"
mkdir -p /var/ossec/logs/active-response

# ── Leer alerta desde stdin (formato Wazuh) ──────────────
read -r ALERTA_JSON

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
ALERTA_ID=$(echo "$ALERTA_JSON" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    print(d.get('id', 'N/A'))
except:
    print('N/A')
")

echo "[$TIMESTAMP] Alerta recibida: $ALERTA_ID" >> "$LOG_FILE"

# ── Extraer features del evento de red ───────────────────
# Wazuh parsea los logs y los expone en el JSON de la alerta.
# Aquí extraemos los campos disponibles y los mapeamos a las
# features que espera el modelo CICIDS2017.
FEATURES=$(echo "$ALERTA_JSON" | python3 -c "
import sys, json

try:
    alerta = json.load(sys.stdin)
    data = alerta.get('data', {})
    
    # Mapear campos de Wazuh a features de CICIDS2017
    # En el laboratorio real estos valores vienen del agente
    # o de los logs de red parseados por Wazuh
    features = {
        'Flow Duration':              float(data.get('flow_duration', 0)),
        'Total Fwd Packets':          float(data.get('fwd_packets', 0)),
        'Total Backward Packets':     float(data.get('bwd_packets', 0)),
        'Total Length of Fwd Packets':float(data.get('fwd_bytes', 0)),
        'Total Length of Bwd Packets':float(data.get('bwd_bytes', 0)),
        'Fwd Packet Length Max':      float(data.get('fwd_pkt_len_max', 0)),
        'Fwd Packet Length Min':      float(data.get('fwd_pkt_len_min', 0)),
        'Fwd Packet Length Mean':     float(data.get('fwd_pkt_len_mean', 0)),
        'Bwd Packet Length Max':      float(data.get('bwd_pkt_len_max', 0)),
        'Bwd Packet Length Min':      float(data.get('bwd_pkt_len_min', 0)),
        'Flow Bytes/s':               float(data.get('flow_bytes_s', 0)),
        'Flow Packets/s':             float(data.get('flow_pkts_s', 0)),
        'Flow IAT Mean':              float(data.get('flow_iat_mean', 0)),
        'Flow IAT Std':               float(data.get('flow_iat_std', 0)),
        'Flow IAT Max':               float(data.get('flow_iat_max', 0)),
        'Flow IAT Min':               float(data.get('flow_iat_min', 0)),
        'SYN Flag Count':             float(data.get('syn_flag', 0)),
        'RST Flag Count':             float(data.get('rst_flag', 0)),
        'PSH Flag Count':             float(data.get('psh_flag', 0)),
        'ACK Flag Count':             float(data.get('ack_flag', 0)),
    }
    print(json.dumps(features))
except Exception as e:
    print('{}')
    import sys
    print(f'Error extrayendo features: {e}', file=sys.stderr)
")

# ── Llamar al pipeline completo ───────────────────────────
RESPONSE=$(curl -s -X POST "$PIPELINE_URL" \
    -H "Content-Type: application/json" \
    -d "{
        \"alerta_id\": \"$ALERTA_ID\",
        \"timestamp\": \"$TIMESTAMP\",
        \"features\":  $FEATURES
    }" \
    --max-time 30)

if [ $? -ne 0 ]; then
    echo "[$TIMESTAMP] ERROR: No se pudo contactar el pipeline" >> "$LOG_FILE"
    exit 1
fi

# ── Extraer resultado y loggear métricas ─────────────────
RESULTADO=$(echo "$RESPONSE" | python3 -c "
import sys, json
try:
    r = json.load(sys.stdin)
    etiqueta  = r.get('prediccion', {}).get('etiqueta', 'N/A')
    playbook  = r.get('playbook', 'ninguno')
    mttd_ms   = r.get('mttd_ms', 0)
    mttr_ms   = r.get('mttr_ms', 0)
    print(f'etiqueta={etiqueta} playbook={playbook} mttd={mttd_ms}ms mttr={mttr_ms}ms')
except Exception as e:
    print(f'Error: {e}')
")

echo "[$TIMESTAMP] Resultado: $RESULTADO" >> "$LOG_FILE"

# ── Ejecutar acción según playbook sugerido ───────────────
PLAYBOOK=$(echo "$RESPONSE" | python3 -c "
import sys, json
try:
    print(json.load(sys.stdin).get('playbook', 'ninguno'))
except:
    print('ninguno')
")

case "$PLAYBOOK" in
    "bloqueo_ip")
        # Extraer IP origen y bloquear con iptables
        SRC_IP=$(echo "$ALERTA_JSON" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    print(d.get('data', {}).get('srcip', ''))
except:
    print('')
")
        if [ -n "$SRC_IP" ]; then
            echo "[$TIMESTAMP] ACCIÓN: Bloqueando IP $SRC_IP" >> "$LOG_FILE"
            # En laboratorio real: iptables -A INPUT -s $SRC_IP -j DROP
            # En contenedor Docker esto requiere privilegios adicionales
        fi
        ;;
    "aislamiento_host")
        echo "[$TIMESTAMP] ACCIÓN: Notificando aislamiento de host" >> "$LOG_FILE"
        # En producción: llamar a Tracecat para aislar el host
        ;;
    "monitoreo_extendido")
        echo "[$TIMESTAMP] ACCIÓN: Activando monitoreo extendido" >> "$LOG_FILE"
        ;;
    *)
        echo "[$TIMESTAMP] Sin acción automática (playbook: $PLAYBOOK)" >> "$LOG_FILE"
        ;;
esac

echo "[$TIMESTAMP] Active-response completado" >> "$LOG_FILE"
exit 0
