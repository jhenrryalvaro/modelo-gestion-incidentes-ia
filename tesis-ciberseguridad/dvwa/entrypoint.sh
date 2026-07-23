#!/bin/bash
set -e

WAZUH_API_URL="${WAZUH_API_URL:-https://wazuh.manager:55000}"
WAZUH_API_USER="${WAZUH_API_USER:-wazuh}"
WAZUH_API_PASSWORD="${WAZUH_API_PASSWORD:-wazuh}"
AGENT_NAME="${AGENT_NAME:-dvwa-local}"

echo "[wazuh] Waiting for manager API at ${WAZUH_API_URL}..."
for i in $(seq 1 30); do
  if curl -sk -o /dev/null "${WAZUH_API_URL}"; then
    break
  fi
  sleep 2
done

echo "[wazuh] Registering as '${AGENT_NAME}'..."
TOKEN=$(curl -sk -u "${WAZUH_API_USER}:${WAZUH_API_PASSWORD}" -X GET \
  "${WAZUH_API_URL}/security/user/authenticate?raw=true")

EXISTING_ID=$(curl -sk -X GET "${WAZUH_API_URL}/agents?name=${AGENT_NAME}" \
  -H "Authorization: Bearer ${TOKEN}" | \
  python3 -c "import sys,json; items=json.load(sys.stdin)['data']['affected_items']; print(items[0]['id'] if items else '')")

if [ -n "${EXISTING_ID}" ]; then
  echo "[wazuh] Removing stale agent entry ${EXISTING_ID} (${AGENT_NAME})..."
  curl -sk -X DELETE "${WAZUH_API_URL}/agents?agents_list=${EXISTING_ID}&status=all&older_than=0s" \
    -H "Authorization: Bearer ${TOKEN}" > /dev/null
fi

RESP=$(curl -sk -X POST "${WAZUH_API_URL}/agents" \
  -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
  -d "{\"name\": \"${AGENT_NAME}\", \"ip\": \"any\"}")
KEY=$(echo "${RESP}" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['key'])")

rm -f /var/ossec/etc/client.keys
echo y | /var/ossec/bin/manage_agents -i "${KEY}"

echo "[wazuh] Configurando localfile para el access log de Apache..."
python3 - <<'PYEOF'
path = "/var/ossec/etc/ossec.conf"
with open(path) as f:
    content = f.read()

localfile_block = """
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/apache2/access.log</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/apache2/error.log</location>
  </localfile>
"""

if "access.log" not in content:
    content = content.replace("</ossec_config>", localfile_block + "</ossec_config>")
    with open(path, "w") as f:
        f.write(content)
    print("[wazuh] localfile agregado a ossec.conf")
else:
    print("[wazuh] localfile ya presente en ossec.conf")
PYEOF

echo "[wazuh] Starting wazuh-agent..."
/var/ossec/bin/wazuh-control start

# --- Step 3: real IP block enforcement dependencies ---

# iptables + jq are needed by the bloqueo-ip-tesis.sh active-response script.
if ! command -v iptables >/dev/null 2>&1; then
  echo "[step3] Instalando iptables + jq..."
  # vulnerables/web-dvwa es Debian 9 (stretch), EOL: archive.debian.org ya no
  # firma sus repos (mismo motivo por el que el Dockerfile usa
  # --allow-unauthenticated para wazuh-agent). Sin estas flags, apt-get
  # install falla con "unauthenticated packages" y devuelve un binario
  # inexistente sin que el resto del entrypoint se entere.
  apt-get update -o Acquire::Check-Valid-Until=false --allow-unauthenticated && \
    apt-get install -y --allow-unauthenticated --no-install-recommends iptables jq && \
    rm -rf /var/lib/apt/lists/*
fi

AR_BIN_DIR="/var/ossec/active-response/bin"
mkdir -p "$AR_BIN_DIR"
if [ -f /tmp/bloqueo-ip-tesis.sh ]; then
  cp /tmp/bloqueo-ip-tesis.sh "$AR_BIN_DIR/bloqueo-ip-tesis.sh"
fi
chown root:root "$AR_BIN_DIR/bloqueo-ip-tesis.sh"
chmod 750 "$AR_BIN_DIR/bloqueo-ip-tesis.sh"

# --- end Step 3 additions ---

exec /main.sh
