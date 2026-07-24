# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

A master's thesis project (Spanish-language) building an AI-assisted cybersecurity incident
management pipeline: **Wazuh (SIEM/XDR) → Random Forest model → LLM (Claude/Gemini via
LangChain) → Tracecat (SOAR)**. Detection triggers ML classification and/or signature rules,
an LLM produces a structured Spanish-language incident analysis and suggests a playbook, and
Tracecat (planned/partial) dispatches automated response actions. MTTD/MTTR timings are
captured throughout as thesis metrics.

Two independent Docker Compose projects, run from the parent directory `~/Documents/MAESTRIA_2026/modelo/`:

- `tesis-ciberseguridad/` — main stack (Wazuh, modelo-ml, langchain-service, DVWA)
- `tracecat/` — SOAR stack, has its own docker-compose (official Tracecat installer), wired in later

## Common commands

All commands below assume `cd tesis-ciberseguridad` unless noted.

```bash
# Full stack start/stop (handles ordering, health waits, workarounds)
./start.sh
./stop.sh

# Manual staged startup (see start.sh for the canonical order/timing)
docker compose up -d wazuh.indexer && sleep 45
docker compose up -d wazuh.manager           # wait for healthy, up to ~4 min
docker compose up -d wazuh.dashboard
docker compose up -d modelo-ml langchain-service dvwa
cd ../tracecat && docker compose up -d

# Status / logs
docker ps --format "table {{.Names}}\t{{.Status}}"
docker compose logs -f modelo-ml
docker compose logs -f langchain-service
docker compose logs -f wazuh.manager

# Health checks
curl http://localhost:8000/health   # modelo-ml
curl http://localhost:8001/health   # langchain-service

# Recreate a service after editing its config/env (compose `restart` is often NOT enough,
# see gotchas below)
docker compose up -d --force-recreate <service>

# Retrain the ML model (run on host, not in Docker)
cd ../entrenamiento
python3 -m venv /tmp/tesis-train && source /tmp/tesis-train/bin/activate
pip install pandas numpy scikit-learn matplotlib seaborn joblib
python3 01_preprocesamiento_cicids2017.py
python3 02_entrenamiento_modelo.py
cp -r modelo_output/ ../tesis-ciberseguridad/modelo-ml/modelo_output/

# End-to-end pipeline test (feeds a real PortScan sample through /pipeline)
python3 -c "
import pandas as pd, json
df = pd.read_csv('modelo-ml/modelo_output/cicids2017_limpio.csv')
ataque = df[df['label_multiclase'] == 10].head(1)
features = ataque.drop(['label_binaria','label_multiclase'], axis=1).iloc[0].to_dict()
print(json.dumps({'alerta_id': 'TEST-PORTSCAN-001', 'features': features}))
" | curl -X POST http://localhost:8001/pipeline -H "Content-Type: application/json" -d @-
```

There is no test suite, linter, or build step in this repo — it's an infra/ML lab, not an
application with CI. Verification is done by exercising the running stack (see
`tesis-ciberseguridad/README.md` "Solución de problemas frecuentes" and
`HANDOFF_CLAUDE_CODE.md` for known-good manual checks).

Container names use hyphens (`wazuh-manager`) but Compose **service** names use dots
(`wazuh.manager`) — `docker exec` needs the hyphenated form, `docker compose up/restart/build`
needs the dotted form. Easy to mix up.

## Architecture

### Two independent attack-detection paths

1. **ML flow-based path** (experimental/comparative, OE4 of the thesis): raw network-flow
   features → `modelo-ml` (`POST /predecir`) → Random Forest (trained on CICIDS2017) →
   `langchain-service` (`POST /pipeline`, which internally calls `/predecir` then `/analizar`).
   BENIGN traffic with high model confidence skips the LLM call entirely (token-cost
   optimization). Driven manually/by test scripts, not by live DVWA traffic — CICIDS2017 flow
   features (Flow Duration, SYN Flag Count, IAT, etc.) don't exist for app-layer HTTP alerts.

2. **Wazuh signature path** (the live path, DVWA → Wazuh → LLM): Wazuh's own rule engine
   (`wazuh/config/local_rules.xml`, rules 100001–100006: sqli/xss/traversal/cmdi/bruteforce)
   parses DVWA's Apache access log and fires on the `attack` rule group. This triggers the
   active-response script `wazuh/active-response/modelo-ml-ar.sh` on the **manager**
   (`<active-response><location>server</location>` in `ossec.conf` — despite the misleading
   "runs on the manager, called `local`" comment inside the script itself, which is stale;
   `local` in Wazuh means "the agent that raised the alert," not "the manager" — this was a
   real bug, fixed by setting `location` to `server`). The script POSTs to
   `langchain-service:8001/alerta-web`, which analyzes directly with the LLM (no modelo-ml
   involved) and, if the LLM's suggested playbook is actionable, dispatches to Tracecat via
   webhook (`despachar_tracecat()`). Until `TRACECAT_WEBHOOK_URL` is set, dispatch reports
   `{"status": "no_configurado"}` — expected, not a bug.

Both LLM prompts (`PROMPT_ANALISIS`, `PROMPT_ALERTA_WEB` in `langchain-service/app/main.py`)
force a fixed structured Spanish output including a `PLAYBOOK SUGERIDO:` line, parsed by
`extraer_playbook()` with a regex anchored to that exact line (not a substring search — that
used to false-positive when the LLM merely mentioned another playbook name in passing).

### Services (`tesis-ciberseguridad/docker-compose.yml`)

- `wazuh.indexer` / `wazuh.manager` / `wazuh.dashboard` — Wazuh 4.7.3. Manager mounts config
  via `/wazuh-config-mount/...` (Wazuh's supported override mechanism), **not** directly into
  `/var/ossec/etc` — a raw bind mount there breaks the entrypoint's restore of
  `etc/shared/`/`ar.conf` from the image backup (see comment in docker-compose.yml).
- `modelo-ml` (port 8000) — FastAPI serving the Random Forest (`/predecir`, `/features`,
  `/health`). Falls back to random demo predictions if the `.pkl`/scaler/feature-list artifacts
  aren't present (`modelo_output/` is gitignored — must be generated by the training scripts).
- `langchain-service` (port 8001) — FastAPI + LangChain, orchestrates both detection paths
  above. `LLM_PROVIDER` env var (`anthropic` default / `google`) switches between Claude
  Sonnet and Gemini.
- `dvwa` (port 8080) — custom image (`vulnerables/web-dvwa` base, Debian 9/stretch, EOL —
  apt calls need `--allow-unauthenticated`/`Acquire::Check-Valid-Until=false`). Self-registers
  as a Wazuh agent against the manager's API on every container start
  (`dvwa/entrypoint.sh`) — deletes any stale agent entry with the same name first, since the
  agent ID changes on every restart. Requires `security.php` set to **low** and a one-time
  `/setup.php` → "Create/Reset Database" click before login works.
- Tracecat — separate stack under `../tracecat/`, integrated via webhook, not yet fully wired
  into this compose file (placeholder comment in docker-compose.yml).

### In-progress: Step 3, real IP blocking

`tesis-ciberseguridad/step3-ip-block-staging/step3-ip-block/` contains a **design proposal**
(not yet verified against the live stack — see its README's "What I could not verify"
section) for closing the loop: Tracecat receiving `playbook="bloqueo_ip"` from
`despachar_tracecat()`, authenticating to the Wazuh API, and issuing an ad-hoc
(`!`-prefixed) active-response call on the DVWA agent to run `bloqueo-ip-tesis.sh` (a wrapper
around Wazuh's stock `firewall-drop.sh`), which applies an `iptables DROP` rule inside the
DVWA container's own network namespace. Chosen over (a) disconnecting the Docker network
(semantically host-isolation, not IP-block, and mounting `docker.sock` is a container-escape
risk) and (b) a reverse-proxy blocklist (bypasses the Wazuh AR subsystem the thesis is
evaluating). The `dvwa/active-response/bloqueo-ip-tesis.sh` and `dvwa` service's `NET_ADMIN`/
`NET_RAW` + volume mount in docker-compose.yml are already applied; open item is validating
the actual Tracecat workflow YAML and the Wazuh API's ad-hoc active-response call shape
against the running manager's exact API version.

### Root-level integration guides

`azure-metasploitable.md`, `gcp-dvwa.md`, `dvwa.md` document connecting additional attack
targets as Wazuh agents: Azure/GCP VMs over a Tailscale mesh (manager reachable at its
Tailscale IP), and the local DVWA container directly over the `tesis-network` Docker bridge
(no Tailscale needed — same Compose network as the manager). `HANDOFF_CLAUDE_CODE.md`
(inside `tesis-ciberseguridad/`) is a running session handoff log of bugs found/fixed and
current blockers — check it for the latest known state before assuming something works.

## Known gotchas (don't re-discover these)

- Editing `wazuh/config/ossec.conf` on the host and running `wazuh-control restart` inside
  the container **does not** reliably pick up the change on macOS Docker Desktop (stale
  bind-mount inode). Use `docker compose up -d --force-recreate wazuh.manager` instead.
- The default SQLi rule (100001) only matches URLs containing
  `select|union|insert|drop|delete|update|cast|convert|declare|exec` — the classic
  `1' OR '1'='1` bypass does **not** trigger it. Use a UNION-style payload for testing.
- `.env` files (`tesis-ciberseguridad/.env`, `tracecat/.env`) hold real `ANTHROPIC_API_KEY`/
  `GOOGLE_API_KEY` values, are gitignored now, but were committed in earlier history —
  rotating those keys is still an open item.
- After a fresh `wazuh.manager` start/recreate it can come up `unhealthy` with `wazuh-db` not
  running; the standard recovery is re-touching `/var/ossec/etc/shared/ar.conf` and
  `client.keys` then `wazuh-control restart` (see README "Solución de problemas frecuentes"
  and `start.sh`'s health-wait loop).
