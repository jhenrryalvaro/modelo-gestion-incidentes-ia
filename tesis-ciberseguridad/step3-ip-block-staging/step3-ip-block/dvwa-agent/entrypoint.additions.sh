#!/bin/sh
# ---------------------------------------------------------------------------
# Merge these lines into your existing dvwa/entrypoint.sh, AFTER the existing
# wazuh-agent registration block and BEFORE the final `exec` that starts
# apache/mysql (whatever your current last line is).
# ---------------------------------------------------------------------------

# --- Step 3: real IP block enforcement dependencies ---

# iptables + jq are needed by the AR script; install once if missing.
if ! command -v iptables >/dev/null 2>&1; then
    apt-get update && apt-get install -y --no-install-recommends iptables jq && \
    rm -rf /var/lib/apt/lists/*
fi

# Install the custom active-response script into the Wazuh agent's AR bin dir.
# (Also copied in via the docker-compose volume mount as a belt-and-suspenders
# approach — either is fine, keep whichever fits your build process better.)
AR_BIN_DIR="/var/ossec/active-response/bin"
mkdir -p "$AR_BIN_DIR"
if [ -f /tmp/bloqueo-ip-tesis.sh ]; then
    cp /tmp/bloqueo-ip-tesis.sh "$AR_BIN_DIR/bloqueo-ip-tesis.sh"
fi
chown root:root "$AR_BIN_DIR/bloqueo-ip-tesis.sh"
chmod 750 "$AR_BIN_DIR/bloqueo-ip-tesis.sh"

# --- end Step 3 additions ---
