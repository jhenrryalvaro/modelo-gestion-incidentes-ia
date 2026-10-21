# DVWA (local container) + Wazuh Agent Setup

## Context

This guide documents linking the **locally-running DVWA container** (part of the `tesis-ciberseguridad` Docker Compose stack) to the Wazuh SIEM/XDR, which runs in the same Compose project. Unlike the Azure and GCP VMs, no Tailscale is needed — both containers already share the same Docker bridge network (`tesis-network`).

**Architecture:**
```
tesis-network (Docker bridge, 172.29.0.0/24)
  ├─ wazuh-manager  (172.29.0.3)
  └─ dvwa           (172.29.0.5)  — http://localhost:8080
```

**Key challenge:** `vulnerables/web-dvwa` is built on **Debian 9 (stretch)**, which is EOL — its default apt sources (`deb.debian.org`) 404 because the release was moved to `archive.debian.org`. It also has no `systemd` (PID 1 is `/main.sh`), so the agent must be controlled with `wazuh-control`, not `systemctl`.

**Design decision:** rather than manually `docker exec`-ing into the running container (which doesn't survive a container recreate), the agent install is baked into a custom image, and the agent **self-registers against the Wazuh API on every container start** — so a fresh `docker compose up` always ends up with a clean, connected agent, with no manual key-copying step.

---

## Files

| File | Purpose |
|------|---------|
| [`tesis-ciberseguridad/dvwa/Dockerfile`](tesis-ciberseguridad/dvwa/Dockerfile) | Extends `vulnerables/web-dvwa`, fixes apt sources, installs `wazuh-agent=4.7.3-1` |
| [`tesis-ciberseguridad/dvwa/entrypoint.sh`](tesis-ciberseguridad/dvwa/entrypoint.sh) | Registers/re-registers the agent via the Wazuh API, imports the key, starts the agent, then execs the original DVWA entrypoint |
| `tesis-ciberseguridad/docker-compose.yml` | `dvwa` service builds from `./dvwa` instead of pulling the stock image |

---

## Part 1 — Dockerfile: fix apt and install the agent

```dockerfile
FROM vulnerables/web-dvwa:latest

ARG WAZUH_MANAGER=wazuh.manager
ARG WAZUH_AGENT_VERSION=4.7.3-1

# Debian 9 (stretch) is EOL — repoint to archive.debian.org
RUN sed -i \
      -e 's|deb.debian.org|archive.debian.org|g' \
      -e 's|security.debian.org|archive.debian.org|g' \
      -e '/stretch-updates/d' -e '/stretch\/updates/d' \
      /etc/apt/sources.list && \
    apt-get update -o Acquire::Check-Valid-Until=false --allow-unauthenticated && \
    apt-get install -y --allow-unauthenticated \
      curl gnupg2 ca-certificates apt-transport-https && \
    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | \
      gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && \
    chmod 644 /usr/share/keyrings/wazuh.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list && \
    apt-get update -o Acquire::Check-Valid-Until=false --allow-unauthenticated && \
    WAZUH_MANAGER=${WAZUH_MANAGER} apt-get install -y --allow-unauthenticated wazuh-agent=${WAZUH_AGENT_VERSION} && \
    sed -i 's/<protocol>tcp<\/protocol>/<protocol>udp<\/protocol>/' /var/ossec/etc/ossec.conf && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /dvwa-entrypoint.sh
RUN chmod +x /dvwa-entrypoint.sh

ENTRYPOINT ["/dvwa-entrypoint.sh"]
```

> The manager only listens on **UDP** 1514 internally (check with `docker exec wazuh-manager grep -A4 "<remote>" /var/ossec/etc/ossec.conf`) even though `docker-compose.yml` publishes both `tcp` and `udp` on the host — that host mapping doesn't affect container-to-container traffic. Hence the `sed` to force `udp` here.

---

## Part 2 — Entrypoint: self-register on every start

```bash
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

echo "[wazuh] Starting wazuh-agent..."
/var/ossec/bin/wazuh-control start

exec /main.sh
```

Why self-register instead of a baked-in key: a fixed key tied to one agent ID would break the moment the manager's agent list is reset or the container is rebuilt with a different image hash. Registering fresh on every boot — deleting any stale same-named entry first — makes the container fully disposable. `python3` is available for free here since `wazuh-agent`'s own dependency chain (`lsb-release`/`dh-python`) pulls it in.

`docker-compose.yml`'s `<auth>` block on the manager (`force_insert: yes`, `purge: yes`) exists for this same reason — it lets re-enrollment cleanly replace duplicate-named agents instead of erroring.

---

## Part 3 — docker-compose.yml service definition

```yaml
dvwa:
  build:
    context: ./dvwa
    dockerfile: Dockerfile
  container_name: dvwa
  hostname: dvwa
  restart: unless-stopped
  environment:
    - WAZUH_API_URL=https://wazuh.manager:55000
    - WAZUH_API_USER=wazuh
    - WAZUH_API_PASSWORD=wazuh
    - AGENT_NAME=dvwa-local
  ports:
    - "8080:80"          # http://localhost:8080
  networks:
    - tesis-network
  depends_on:
    wazuh.manager:
      condition: service_healthy
```

---

## Part 4 — Build and run

```bash
cd tesis-ciberseguridad
docker compose build dvwa
docker compose up -d --force-recreate dvwa
```

## Part 5 — Verify

```bash
docker logs dvwa | grep -E "wazuh|Registering|Connected"
docker exec wazuh-manager /var/ossec/bin/agent_control -l
```

Expected:
```
ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local
ID: 00X, Name: dvwa-local, IP: any, Active
```

DVWA itself should still respond normally:
```bash
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8080
# 302 (redirect to login/setup)
```

---

## Key Reference

| Item | Value |
|------|-------|
| Container name | `dvwa` |
| Container hostname (Docker DNS) | `dvwa` (172.29.0.5) |
| Base image OS | Debian GNU/Linux 9 (stretch, EOL) |
| Wazuh manager Docker hostname | `wazuh.manager` (172.29.0.3) |
| Wazuh Agent version | `4.7.3-1` (must match manager) |
| Agent protocol | `UDP` (manager only listens on UDP 1514 internally) |
| Registered agent name | `dvwa-local` |
| Wazuh API | `https://wazuh.manager:55000` (`wazuh` / `wazuh`) |

---

## Troubleshooting

**`apt-get update` fails with 404s on `deb.debian.org`**
→ Debian 9 (stretch) is EOL and archived. Repoint to `archive.debian.org` (see Dockerfile).

**`E: The method driver /usr/lib/apt/methods/https could not be found`**
→ Missing `apt-transport-https`. Install it before adding the Wazuh HTTPS repo.

**`manage_agents -i KEY` hangs / "Input too large. Not adding it."**
→ It still waits for an interactive `y/n` confirmation on stdin. Pipe it: `echo y | manage_agents -i "$KEY"`.

**`ERROR: Duplicate agent name: dvwa (from manager)` in agent logs**
→ The agent's built-in auto-enrollment (via authd on 1515) fired using the container hostname before the entrypoint's own API-based registration ran, colliding with a stale entry. The entrypoint now explicitly deletes any existing agent with the same name via the API before registering, avoiding this.

**Agent installs and starts but never shows "Active"**
→ Check protocol: `docker exec wazuh-manager grep -A4 "<remote>" /var/ossec/etc/ossec.conf` — if it says `udp` only, the agent's `ossec.conf` must also say `udp` (see the `sed` in the Dockerfile).

**`systemctl: command not found`**
→ Expected — this container has no systemd. Use `/var/ossec/bin/wazuh-control {start|stop|restart|status}` instead.

**Changes made via `docker exec` disappear after `docker compose up`**
→ Any container recreate discards the writable layer. That's why the agent install lives in the Dockerfile and registration happens in the entrypoint on every boot, instead of being applied by hand to the running container.
