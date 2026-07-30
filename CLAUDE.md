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
   parses DVWA's Apache access log and fires on rule groups `sqli|xss|traversal|cmdi|bruteforce`
   (the active-response's `<rules_group>` in `ossec.conf` — **not** the generic `attack` group;
   see gotcha below on why that matters). This triggers the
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

### In-progress: Step 4 (OE4), automated con_ia/sin_ia experiment runs

`tesis-ciberseguridad/step4-test/` automates the MTTD/MTTR data collection comparing "con IA"
vs "sin IA" (see `protocolo_experimental.md` for the full design: 9 attack types across
2 routes, ~575 planned trials). Key scripts: `run_experiment_con_ia.py` (ruta firma = live
DVWA attacks, ruta flujo = CICIDS2017 replay against `/pipeline`), `baseline_sin_ia.py`
(keyboard-timed manual/semi-scripted baseline, reuses `disparar_ataque_dvwa` from the con_ia
script so T0 firing is identical across conditions).

**As of 2026-07-23/24**, `run_experiment_con_ia.py` (`--ruta firma`) went from 0/20 successful
trials to fully working, after finding and fixing (in order of discovery):

1. The script's original log-source config was entirely wrong: it assumed a host-readable
   `/var/ossec/logs/active-responses.log` and a `langchain-service` file log — neither exists.
   `/var/ossec/logs` is a **named Docker volume**, never bind-mounted to host, and
   `langchain-service` never writes to a file at all (`mttd_ms`/`mttr_ms` only exist in its
   HTTP response). The real, only source for both metrics is a single plain-text line
   `modelo-ml-ar.sh` writes inside the `wazuh-manager` container:
   `/var/ossec/logs/active-response/modelo-ml-ar.log`, format
   `[ISO8601] Resultado: playbook=X mttd=Yms mttr=Zms`. The script now reads it via
   `docker exec wazuh-manager tail ...` and regex-parses that line (see
   `_buscar_resultado_ar()`).
2. The `sqli` payload (`1' OR '1'='1`) never matched rule 100001 (see gotcha below) — fixed to
   a UNION-based payload.
3. The `cmdi` payload was invisible to Wazuh for two stacked reasons: (a) it was sent via POST
   body, which Apache never logs in the URL field Wazuh's decoder reads — fixed by sending
   `ip` via querystring (`$_REQUEST['ip']` accepts either) while keeping `Submit` in the POST
   body (DVWA's form-processing gate is `isset($_POST['Submit'])`); (b) even after that, using
   `requests`' `params=` dict silently percent-encoded `/` to `%2F`, so rule 100004's literal
   `/bin/sh` string never matched the raw logged URL — fixed by building that one query string
   by hand (`url_query_literal` in `PAYLOADS_DVWA["cmdi"]`) so slashes survive unencoded.
4. `bloqueo_ip` trials block the *host's own* traffic: Docker Desktop on macOS collapses all
   host→container traffic to one NAT IP, indistinguishable from the "attacker" IP Tracecat
   tells `bloqueo-ip-tesis.sh` to `iptables DROP` inside the DVWA container. Without cleanup,
   the first successful `bloqueo_ip` trial locks out every trial after it in the same batch.
   Fixed with `_limpiar_bloqueo_ip()`: after capturing mttd/mttr, it polls (Tracecat's dispatch
   is asynchronous relative to when mttr is logged) for the DROP rule to actually appear, then
   removes it.
5. `local_rules.xml` rule 100001 matched the bare substring `exec` anywhere in the URL,
   including inside DVWA's own path `/vulnerabilities/exec/` — so *any* request to that page,
   injection or not, was misclassified as SQLi, permanently shadowing rule 100004. Fixed:
   `exec[^/]` (matches real injection uses like `exec(`/`exec=`, not the bare path segment).
   Required a `wazuh.manager` recreate to apply.
6. `ossec.conf`'s active-response was scoped to `<rules_group>attack</rules_group>`, which
   isn't specific to the thesis's 5 custom rules — Wazuh's entire built-in
   `0270-web_appsec_rules.xml` ruleset is wrapped in `<group name="web,appsec,attack,">`,
   so e.g. stock rule 31530 ("POST request received", level 3, `no_log`) also carries group
   `attack` and was silently triggering the full LLM+Tracecat pipeline on **any** POST request.
   (`no_log` only suppresses writing to `alerts.json` — it does **not** suppress
   active-response dispatch, which is the actual footgun here.) Fixed: narrowed to
   `sqli|xss|traversal|cmdi|bruteforce`. Also required a `wazuh.manager` recreate.
7. `langchain-service`'s `extraer_playbook()` crashed with a 500 (`.search()` on `None`) when
   the LLM occasionally returned no text content (seen during rapid repeated test calls, with
   a pydantic `TextBlock`/`ToolUseBlock` serializer warning alongside it). Fixed with a
   null-check; required rebuilding the `langchain-service` image (`build:` context, not
   bind-mounted, so `--force-recreate` alone isn't enough — needs `--build` too).

All 7 fixes verified live against the running stack (not just read from code) — confirmed the
exact rule ID firing for each payload, confirmed no leftover `iptables` state after batches,
confirmed the benign-request false-positive is gone post-fix.

**Not yet verified**: `xss`, `traversal`, `bruteforce` payloads/rules in `PAYLOADS_DVWA` —
only `sqli` and `cmdi` got the full live-fire treatment above. Given how many "looks right in
the code but isn't" issues turned up for those two, don't trust the other three without a
`--n 1 --debug` sanity check first (watch for `regla=<expected 100002/100003/100006>` in
`docker exec wazuh-manager tail /var/ossec/logs/active-response/modelo-ml-ar.log`, not just
`status=ok` — a wrong-but-adjacent rule firing would still look like success from the CSV
alone, same failure mode rule 100001 masked for cmdi).

**Next steps**: (1) sanity-check xss/traversal/bruteforce with `--n 1 --debug` each; (2) clear
or archive `step4-test/dataset_con_ia.csv` before real batches — it currently still holds the
20 failed timeout rows from before any of the above fixes; (3) run the real
`--ruta firma --ataque sqli --n 20` (and other attack types) batches; (4) `--ruta flujo`
(CICIDS2017replay) hasn't been touched this round — untested against the current pipeline.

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
  `select|union|insert|drop|delete|update|cast|convert|declare|exec[^/]` (the `[^/]` on `exec`
  is a 2026-07-24 fix — the bare word `exec` matched DVWA's own `/vulnerabilities/exec/` path,
  misclassifying every command-injection request as SQLi and permanently shadowing rule
  100004; see Step 4 section above). The classic `1' OR '1'='1` bypass does **not** trigger
  100001 either — use a UNION-style payload for testing.
- `<rules_group>` in `ossec.conf`'s `<active-response>` must name the thesis's own rule groups
  (`sqli|xss|traversal|cmdi|bruteforce`), **not** the generic `attack` group — Wazuh's entire
  built-in `0270-web_appsec_rules.xml` ruleset also carries group `attack`, so the broad form
  fires the LLM+Tracecat pipeline on things like any plain POST request. Relatedly: a rule's
  `<options>no_log</options>` only suppresses it from being written to `alerts.json` — it does
  **not** suppress active-response dispatch, so a "silent" rule can still be firing your
  automation.
- `requests`' `params=` dict percent-encodes `/` to `%2F` when building a query string — if a
  Wazuh `<url>` rule needs a literal `/` (e.g. `/bin/sh` in rule 100004) to survive into
  Apache's access log unencoded, don't build that query param through `params=`; append a
  hand-built query string directly to the URL instead (see `url_query_literal` in
  `step4-test/run_experiment_con_ia.py`).
- Docker Desktop on macOS collapses all host→container traffic to a single NAT IP
  (`172.29.0.1` or `192.168.65.1`, inconsistently) — indistinguishable from a real attacker IP
  to anything inside the container. A real `bloqueo_ip` response (Tracecat → Wazuh API →
  `iptables DROP` inside the DVWA container) will therefore block the host's own test traffic,
  not just the simulated attacker. `run_experiment_con_ia.py` auto-clears this after each
  trial now; if testing manually, check `docker exec dvwa iptables -L INPUT -n -v` when DVWA
  becomes unreachable from the host for no obvious reason.
- `.env` files (`tesis-ciberseguridad/.env`, `tracecat/.env`) hold real `ANTHROPIC_API_KEY`/
  `GOOGLE_API_KEY` values, are gitignored now, but were committed in earlier history —
  rotating those keys is still an open item.
- After a fresh `wazuh.manager` start/recreate it can come up `unhealthy` with `wazuh-db` not
  running; the standard recovery is re-touching `/var/ossec/etc/shared/ar.conf` and
  `client.keys` then `wazuh-control restart` (see README "Solución de problemas frecuentes"
  and `start.sh`'s health-wait loop).
- `langchain-service` is built from a `Dockerfile` (`build:` context), not bind-mounted —
  editing `langchain-service/app/main.py` needs
  `docker compose up -d --build --force-recreate langchain-service`, not just
  `--force-recreate`, or the change won't take effect.
