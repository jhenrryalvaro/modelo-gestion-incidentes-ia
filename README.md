# AI-Assisted Cybersecurity Incident Management

Master's thesis project that builds and evaluates an AI-assisted incident detection and
response pipeline, combining a SIEM/XDR, a machine-learning classifier, a large language
model and a SOAR platform:

```
Wazuh (SIEM/XDR) ──► Random Forest (CICIDS2017) ──► LLM via LangChain ──► Tracecat (SOAR)
   detection            classification              analysis + playbook     automated response
```

When an attack is detected, the pipeline classifies it, has an LLM (Claude or Gemini)
produce a structured incident analysis in Spanish with a suggested response playbook, and
dispatches that playbook to Tracecat for automated response (e.g. blocking the attacker's
IP). MTTD (Mean Time To Detect) and MTTR (Mean Time To Respond) are measured end to end and
compared against a manual baseline, which is the central metric of the thesis.

> The code, comments, prompts and LLM output are in Spanish; this README is in English.

---

## Table of contents

1. [Architecture](#architecture)
2. [Repository layout](#repository-layout)
3. [Services](#services)
4. [Getting started](#getting-started)
5. [Training the ML model](#training-the-ml-model)
6. [Running the experiment (MTTD/MTTR)](#running-the-experiment-mttdmttr)
7. [Troubleshooting](#troubleshooting)
8. [Security notice](#security-notice)

---

## Architecture

![Docker architecture](tesis-ciberseguridad/docs/arquitectura-docker.png)

The system has **two independent detection paths**.

### 1. Signature path (live): DVWA → Wazuh → LLM → Tracecat

1. Attacks are launched against **DVWA** (Damn Vulnerable Web Application), which runs as a
   Wazuh agent.
2. Wazuh parses DVWA's Apache access log with custom rules in
   [local_rules.xml](tesis-ciberseguridad/wazuh/config/local_rules.xml)
   (rules 100001–100006: `sqli`, `xss`, `traversal`, `cmdi`, `bruteforce`).
3. A matching alert triggers the active-response script
   [modelo-ml-ar.sh](tesis-ciberseguridad/wazuh/active-response/modelo-ml-ar.sh) on the
   manager, which sends the alert to `langchain-service` (`POST /alerta-web`).
4. The LLM analyzes the alert and suggests a playbook. If it is actionable, the service
   forwards it to Tracecat through a webhook.
5. For `bloqueo_ip`, Tracecat calls the Wazuh API to run
   [bloqueo-ip-tesis.sh](tesis-ciberseguridad/dvwa/active-response/bloqueo-ip-tesis.sh) on
   the DVWA agent, which adds an `iptables DROP` rule for the attacker's IP.

### 2. Flow-based ML path (comparative)

1. Network-flow features (CICIDS2017 format) are sent to `langchain-service`
   (`POST /pipeline`).
2. The service calls `modelo-ml` (`POST /predecir`), where a Random Forest classifies the flow.
3. Malicious or low-confidence flows are analyzed by the LLM (`/analizar`). Flows classified
   as BENIGN with high confidence skip the LLM call, which saves tokens.

This path is driven by the replay scripts, not by live traffic: CICIDS2017 flow features
(flow duration, flag counts, inter-arrival times…) don't exist in application-layer HTTP
alerts.

### LLM output

Both prompts (`PROMPT_ANALISIS` and `PROMPT_ALERTA_WEB` in
[langchain-service/app/main.py](tesis-ciberseguridad/langchain-service/app/main.py)) require a
fixed, structured Spanish report that ends with a `PLAYBOOK SUGERIDO:` line. The function
`extraer_playbook()` reads the playbook from that line.

---

## Repository layout

```
.
├── config/                         # Wazuh indexer certificate config and generated certs
├── generate-indexer-certs.yml      # Compose file for generating Wazuh certificates
├── entrenamiento/                  # ML training (runs on the host)
│   ├── 01_preprocesamiento_cicids2017.py
│   ├── 02_entrenamiento_modelo.py
│   └── 03_api_modelo.py
├── tesis-ciberseguridad/           # Main Docker Compose stack
│   ├── docker-compose.yml
│   ├── start.sh / stop.sh          # Orchestrated start/stop
│   ├── wazuh/                      # Manager config, custom rules, active-response script
│   ├── modelo-ml/                  # FastAPI service serving the Random Forest
│   ├── langchain-service/          # FastAPI + LangChain orchestrator
│   ├── dvwa/                       # DVWA image with an embedded Wazuh agent
│   ├── step4-test/                 # Experiment runner and collected dataset
│   └── docs/                       # Architecture diagram
└── tracecat/                       # SOAR stack (separate Docker Compose project)
```

Not in git (see `.gitignore`): the CICIDS2017 dataset (`entrenamiento/cicids2017/`), the
trained model (`modelo_output/`) and `.env` files.

---

## Services

| Service | Port | Description |
|---|---|---|
| `wazuh.indexer` | – | Wazuh 4.7.3 indexer (OpenSearch) |
| `wazuh.manager` | 1514, 1515, 55000 | Wazuh manager: agent traffic, agent enrollment, REST API |
| `wazuh.dashboard` | 443 | Wazuh web UI at `https://localhost` |
| `modelo-ml` | 8000 | Random Forest API: `/predecir`, `/features`, `/health` (docs at `/docs`) |
| `langchain-service` | 8001 | LLM orchestrator: `/analizar`, `/pipeline`, `/alerta-web`, `/health` |
| `dvwa` | 8080 | Vulnerable web app; registers itself as a Wazuh agent each time it starts |
| Tracecat | see `tracecat/.env` | SOAR platform, separate stack under `tracecat/` |

Notes:

- If the trained model files are missing from `modelo-ml/modelo_output/`, `modelo-ml`
  returns **random demo predictions**.
- `LLM_PROVIDER` selects the LLM: `anthropic` (default, Claude) or `google` (Gemini).
- Until `TRACECAT_WEBHOOK_URL` is set, dispatch returns `{"status": "no_configurado"}`.
  This is expected.
- Remote attack targets (GCP and Azure VMs) can be added as Wazuh agents over a Tailscale
  network.

---

## Getting started

### Prerequisites

- Docker and Docker Compose (developed on Docker Desktop for macOS)
- An Anthropic and/or Google AI API key
- Python 3 on the host, for training and the experiment scripts

### Configuration

Create `tesis-ciberseguridad/.env`:

```env
ANTHROPIC_API_KEY=...
GOOGLE_API_KEY=...
LLM_PROVIDER=anthropic          # or: google
TRACECAT_WEBHOOK_URL=           # set once the Tracecat workflow exists
```

For Tracecat, copy `tracecat/.env.example` to `tracecat/.env` (or use `tracecat/env.sh`).
Then run `tracecat/setup_tracecat.sh`.

### Start and stop

```bash
cd tesis-ciberseguridad
./start.sh      # starts services in the right order and waits for health checks
./stop.sh
```

Manual staged startup (`start.sh` has the exact order and timing):

```bash
docker compose up -d wazuh.indexer && sleep 45
docker compose up -d wazuh.manager            # can take up to ~4 min to become healthy
docker compose up -d wazuh.dashboard
docker compose up -d modelo-ml langchain-service dvwa
cd ../tracecat && docker compose up -d
```

### First-time DVWA setup

Open `http://localhost:8080/setup.php`, click **Create / Reset Database**, log in, and set
the security level to **low**.

### Health checks

```bash
docker ps --format "table {{.Names}}\t{{.Status}}"
curl http://localhost:8000/health   # modelo-ml
curl http://localhost:8001/health   # langchain-service
```

### End-to-end test (flow path)

From `tesis-ciberseguridad/`, send a real PortScan sample through `/pipeline`:

```bash
python3 -c "
import pandas as pd, json
df = pd.read_csv('modelo-ml/modelo_output/cicids2017_limpio.csv')
ataque = df[df['label_multiclase'] == 10].head(1)
features = ataque.drop(['label_binaria','label_multiclase'], axis=1).iloc[0].to_dict()
print(json.dumps({'alerta_id': 'TEST-PORTSCAN-001', 'features': features}))
" | curl -X POST http://localhost:8001/pipeline -H "Content-Type: application/json" -d @-
```

---

## Training the ML model

Training runs on the host, not in Docker. Place the CICIDS2017 CSVs in
`entrenamiento/cicids2017/`, then run:

```bash
cd entrenamiento
python3 -m venv .venv && source .venv/bin/activate
pip install pandas numpy scikit-learn matplotlib seaborn joblib
python3 01_preprocesamiento_cicids2017.py
python3 02_entrenamiento_modelo.py
cp -r modelo_output/ ../tesis-ciberseguridad/modelo-ml/modelo_output/
docker compose -f ../tesis-ciberseguridad/docker-compose.yml up -d --force-recreate modelo-ml
```

---

## Running the experiment (MTTD/MTTR)

[run_experiment_con_ia.py](tesis-ciberseguridad/step4-test/run_experiment_con_ia.py) runs
repeated trials of the AI-assisted condition ("con IA") and appends MTTD/MTTR results to a
CSV. These results are then compared with a manual baseline ("sin IA").

```bash
cd tesis-ciberseguridad/step4-test

# Signature path: live attacks against DVWA
python3 run_experiment_con_ia.py --ruta firma --ataque sqli --n 20
#   --ataque: sqli | xss | traversal | cmdi | bruteforce
#   --target: local (default) | gcp | azure

# Flow path: CICIDS2017 replay against /pipeline
python3 run_experiment_con_ia.py --ruta flujo --ataque portscan --n 20 \
    --dataset ../modelo-ml/modelo_output/cicids2017_limpio.csv
#   --ataque: portscan | ddos | web_attack | botnet

# Useful flags: --output <csv>, --debug (single trials: --n 1 --debug)
```

The script reads timings from the log written by the active-response script in the manager
container (`/var/ossec/logs/active-response/modelo-ml-ar.log`). After each `bloqueo_ip`
trial it removes the `iptables` block so the next trial can reach DVWA. Results go to
`dataset_con_ia.csv` by default.

---

## Troubleshooting

- **Service names and container names differ.** Compose service names use dots
  (`wazuh.manager`) and container names use hyphens (`wazuh-manager`). Use the dotted name
  with `docker compose`, and the hyphenated name with `docker exec`.
- **Config changes are not picked up.** After editing `wazuh/config/ossec.conf` or
  `local_rules.xml`, recreate the container:
  `docker compose up -d --force-recreate wazuh.manager`. On macOS, restarting Wazuh inside
  the container is not reliable.
- **Code changes in `langchain-service` are not picked up.** This service is built from its
  Dockerfile rather than bind-mounted, so rebuild it:
  `docker compose up -d --build --force-recreate langchain-service`.
- **The manager is `unhealthy` (`wazuh-db` not running).** Touch
  `/var/ossec/etc/shared/ar.conf` and `client.keys` inside the container, then run
  `wazuh-control restart`. The health-wait loop in `start.sh` covers this case.
- **A SQLi test doesn't trigger an alert.** Rule 100001 matches SQL keywords such as `UNION`
  and `SELECT`. The classic `1' OR '1'='1` payload does not match it, so test with a
  UNION-based payload.
- **The active response fires on unrelated requests.** `<rules_group>` in `ossec.conf` must
  list `sqli|xss|traversal|cmdi|bruteforce`, not the generic `attack` group, which Wazuh's
  built-in web rules also use. `no_log` on a rule does not stop active responses.
- **DVWA is unreachable from the host.** On macOS, Docker Desktop sends all host traffic from
  a single NAT IP, so a real `bloqueo_ip` response blocks the host too. Check and clear the
  rule with `docker exec dvwa iptables -L INPUT -n -v`.
- **DVWA image build fails at `apt`.** The base image is Debian 9 (end of life), so apt
  needs `--allow-unauthenticated` and `Acquire::Check-Valid-Until=false`.

---

## Security notice

This is an **isolated lab environment**. DVWA is intentionally vulnerable and must never be
exposed to untrusted networks. The certificates under `config/` are lab-only. API keys
belong in `.env` files, which git ignores. Keys that were committed in earlier history
must be rotated.
