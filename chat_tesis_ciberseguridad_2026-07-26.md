# Chat — Tesis Ciberseguridad (2026-07-26)

Proyecto: Modelo de gestión de incidentes de ciberseguridad asistido por IA
(Wazuh + Random Forest + LangChain/Claude API + Tracecat SOAR) — Bolivia,
infraestructura híbrida. Stack en `~/Documents/MAESTRIA_2026/modelo/`.

---

## 1. ¿Qué modelo de Claude usar para continuar el proyecto?

**Pregunta:** qué modelo Claude usar para continuar el proyecto.

Se aclaró que había dos preguntas posibles: el modelo de la API de Claude
usado *dentro* del pipeline (`langchain-service`), o el modelo a usar en
esta conversación para seguir desarrollando. Se respondieron ambas:

### Modelo API para el pipeline (`langchain-service`)

Estado previo: `claude-sonnet-4-6` (superado).

Comparativa de modelos vigentes (julio 2026):

| Modelo | API ID | Precio input/output | Ajuste al caso de uso |
|---|---|---|---|
| Sonnet 5 | `claude-sonnet-5` | $3/$15 por MTok (intro: $2/$10 hasta 31-ago-2026) | Mejor balance velocidad/inteligencia — coincide con el uso actual (análisis semántico, recomendación de playbook) |
| Opus 4.8 | `claude-opus-4-8` | $5/$25 por MTok | Sobredimensionado para esta tarea, más lento y caro |
| Haiku 4.5 | `claude-haiku-4-5` | $1/$5 por MTok | Más barato/rápido, pero razonamiento más débil — riesgoso para decisiones de playbook críticas para el MTTR |
| Fable 5 | `claude-fable-5` | $10/$50 por MTok | Modelo frontera, no necesario para esta carga de trabajo |

**Recomendación aplicada: `claude-sonnet-5`.** Se actualizó el código del
pipeline (ver sección 3) con este cambio.

Nota metodológica: cambiar de modelo a mitad de proyecto (4.6 → 5) hace que
los resultados de MTTD/MTTR no sean directamente comparables entre
corridas salvo que se documente la versión del modelo en cada experimento
(relevante para el OE4).

### Modelo para continuar trabajando en el chat

**Recomendación: Sonnet 5** para trabajo de código/depuración iterativo
(mismo nivel que ya usa el pipeline, rápido, bueno en trabajo agéntico).
Reservar Opus 4.8 para decisiones de arquitectura particularmente difíciles
o bugs multi-servicio persistentes. No hay razón para bajar a Haiku 4.5
para este tipo de trabajo.

---

## 2. "Ya desplegué el stack. Ahora necesito personalizar Wazuh y Tracecat, ¿cómo continúo?"

Se preguntó primero por dónde empezar. Opciones ofrecidas: integración
Wazuh→ML, webhook+workflow de Tracecat, o ambos de punta a punta. El
usuario eligió: **integración Wazuh → pipeline ML**.

Se solicitó y obtuvo acceso a la carpeta del proyecto
(`~/Documents/MAESTRIA_2026/modelo`) para leer/editar los archivos reales
en lugar de dar instrucciones genéricas.

### Auditoría del estado actual

Se revisaron: `ossec.conf`, `local_rules.xml`,
`wazuh/active-response/modelo-ml-ar.sh`, `docker-compose.yml`, `start.sh`,
`dvwa/entrypoint.sh`, `dvwa/Dockerfile`, `langchain-service/app/main.py`,
`modelo-ml/app/main.py`, `tracecat/tracecat_webhook.py`.

**Bugs encontrados (sin ambigüedad, corregibles directamente):**

1. **Active-response no estaba conectado.** `modelo-ml-ar.sh` estaba
   montado en el contenedor, pero `ossec.conf` no tenía ningún bloque
   `<command>`/`<active-response>` que lo referenciara. Ninguna alerta
   invocaba el script jamás.
2. **El script parseaba el JSON con la forma equivocada.** Wazuh envía a
   los scripts de Active Response
   `{"command":"add","parameters":{"alert": {...}}, ...}` por stdin, pero
   el script leía el nivel superior como si *fuera* la alerta
   (`d.get('id')`, `d.get('data')`). Siempre habría extraído
   `alerta_id=N/A` y features vacías.
3. **El agente Wazuh de DVWA nunca reenviaba el access log de Apache.**
   `dvwa/Dockerfile`/`entrypoint.sh` instalan y registran el agente pero
   no agregan ningún bloque `<localfile>` para el access log. Las reglas
   100001–100004 (que dependen de un campo `url` decodificado) nunca
   podrían dispararse con tráfico real de DVWA. (La prueba "verificada
   como funcionando" anterior había evitado todo esto posteando una fila
   CSV de CICIDS2017 directamente a `/pipeline`.)

**Decisión de arquitectura (no resuelta unilateralmente):** incluso una
vez conectado, `modelo-ml-ar.sh` mapeaba campos de la alerta de Wazuh a
features de flujo CICIDS2017 (`Flow Duration`, `SYN Flag Count`,
`Fwd Packet Length Mean`, etc.) — pero una alerta por firma HTTP
(SQLi/XSS en una URL) no tiene nada de eso; es a nivel de aplicación, no
de flujo de red. Alimentar el modelo RF con ceros clasificaría todo como
benigno sin importar el ataque real, invalidando silenciosamente los
experimentos comparativos de MTTD/MTTR del OE4.

Se preguntó al usuario cómo manejar esto, con tres opciones:

- **Separar las rutas de detección (recomendada, elegida por el
  usuario):** Wazuh maneja los ataques web de DVWA directamente
  (sin pasar por el modelo RF) → LLM analiza la regla + severidad
  directamente → Tracecat ejecuta el playbook. El modelo RF/CICIDS queda
  dedicado a experimentos basados en flujo (DDoS/PortScan) con el
  dataset, tal como ya estaba validado.
- Proxy de features basado en reglas (mapear metadata de la alerta a un
  vector de features aproximado).
- Captura de flujo real (sidecar tipo CICFlowMeter correlacionando por
  IP+tiempo con las alertas de Wazuh).

**Elegida: Separar las rutas de detección.**

---

## 3. Implementación (Paso "Wazuh → ML pipeline integration")

Archivos modificados en `tesis-ciberseguridad/`:

| Archivo | Cambio |
|---|---|
| `wazuh/config/ossec.conf` | Se agregó bloque `<command>`/`<active-response>` — dispara `modelo-ml-ar.sh` localmente en el manager para cualquier alerta del grupo `attack`. |
| `wazuh/active-response/modelo-ml-ar.sh` | Reescrito en Python. Corrige el bug de forma del JSON (`parameters.alert`, no la raíz), elimina el mapeo de features CICIDS falso, calcula la latencia de detección, llama a `/alerta-web`. (Posteriormente el propio usuario/linter ajustó el parseo de timestamps: Wazuh emite offsets sin dos puntos tipo `+0000`, no `+00:00` ni sufijo `Z`, lo cual rompía `datetime.fromisoformat()` en Python 3.8 dentro del contenedor — se agregó un regex de normalización y logging de advertencia en vez de fallar en silencio.) |
| `langchain-service/app/main.py` | Nuevo endpoint `/alerta-web` (ruta por firma, sin pasar por `modelo-ml`), nuevo prompt para alertas de firma, helper `despachar_tracecat()` (no-op seguro hasta configurar el webhook), string de modelo actualizado a `claude-sonnet-5`. |
| `docker-compose.yml` | Se agregó `TRACECAT_WEBHOOK_URL` como variable de entorno pasada a `langchain-service`. |
| `.env` | Se agregó placeholder vacío `TRACECAT_WEBHOOK_URL=`. |
| `dvwa/entrypoint.sh` | Inyecta entradas `<localfile>` para el access/error log de Apache en el `ossec.conf` del agente antes de iniciarlo — sin esto Wazuh nunca leía los logs de DVWA. |

**Supuesto sin verificar** (sin acceso a los contenedores en ejecución
del usuario): que Apache en la imagen `vulnerables/web-dvwa` escribe
realmente en `/var/log/apache2/access.log` en formato combined. Se dio un
comando para chequearlo:
`docker exec dvwa tail -f /var/log/apache2/access.log`.

**Pasos para aplicar y probar** (dados al usuario, no ejecutados por
Claude — sin acceso al Docker del usuario):

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad
docker compose build dvwa
docker compose up -d dvwa modelo-ml langchain-service
docker exec wazuh-manager bash -c "
  touch /var/ossec/etc/client.keys && chmod 640 /var/ossec/etc/client.keys && \
  /var/ossec/bin/wazuh-control restart
"
```

Luego disparar un SQLi real contra DVWA y observar:

```bash
docker exec wazuh-manager tail -f /var/ossec/logs/active-response/modelo-ml-ar.log
docker compose logs -f langchain-service
```

Se espera ver la alerta en el log de AR, luego el análisis del LLM en
`langchain-service`, con `tracecat_dispatch: {"status": "no_configurado"}`
(esperado — la conexión con Tracecat es el paso siguiente).

---

## 4. "Estoy cansado, continuemos mañana"

Se confirmó que todo el trabajo estaba guardado. Próximo paso sugerido:
probar el flujo DVWA→Wazuh→LangChain, luego crear el webhook workflow de
Tracecat.

---

## 5. Enumeración de pasos pendientes

El usuario pidió una lista enumerada de pasos faltantes para terminar,
con la intención de abrir un chat nuevo por cada uno:

1. **Aplicar y verificar los cambios de hoy** — reconstruir/reiniciar el
   stack, confirmar el supuesto del access log de Apache en DVWA,
   confirmar que una petición SQLi/XSS real produce una alerta que fluye
   por `modelo-ml-ar.log` → `langchain-service`.
2. **Crear el workflow + webhook de Tracecat** — construir el workflow
   `bloqueo_ip` en la UI de Tracecat, obtener la URL/secreto del webhook,
   configurar `TRACECAT_WEBHOOK_URL` en `.env`.
3. **Implementar acciones de respuesta reales en Tracecat** — lógica real
   de bloqueo de IP / aislamiento de host (no solo logging), alcanzable
   desde la red de Tracecat hacia el objetivo.
4. **Ejecutar experimentos comparativos (con IA vs. sin IA)** — la
   recolección de datos central del OE4 para MTTD/MTTR.
5. **Análisis estadístico** — t-Student o Mann-Whitney (α=0.05) sobre los
   resultados de los experimentos.
6. **Diagrama de arquitectura formal** — entregable del OE2.
7. **Instrumento de encuesta para profesionales de TI** — OE1.
8. **Revisión de literatura** — OE1.

---

## 6. Resúmenes de contexto para nuevos chats (por paso)

### Paso 1 — Aplicar y verificar los cambios de hoy

> **Thesis project — Step 1: Apply & verify Wazuh→LangChain wiring**
>
> Project: AI-assisted cybersecurity incident management thesis (Wazuh +
> ML + LangChain/Claude API + Tracecat), Bolivia hybrid infra. Stack lives
> at `~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad/` (folder needs
> to be connected/mounted in Cowork).
>
> **What was just implemented (not yet applied/tested on the running
> stack):**
> - `wazuh/config/ossec.conf` — added `<command>`/`<active-response>`
>   block wiring alerts in group `attack` to run `modelo-ml-ar.sh` locally
>   on the manager.
> - `wazuh/active-response/modelo-ml-ar.sh` — rewritten in Python (was
>   bash). Fixes a bug where it read the wrong JSON shape (Wazuh nests the
>   alert under `parameters.alert`, script used to read top-level). Now
>   computes detection latency and POSTs to
>   `langchain-service:8001/alerta-web`.
> - `langchain-service/app/main.py` — new `/alerta-web` endpoint for
>   signature-based Wazuh alerts (SQLi/XSS/traversal/cmdi/bruteforce). This
>   path intentionally **skips `modelo-ml`** — the Random Forest was
>   trained on CICIDS2017 network-flow features (Flow Duration, SYN count,
>   etc.) that a web-layer signature alert doesn't have; feeding zeros
>   would fake the classification. `modelo-ml` stays reserved for
>   flow-based dataset experiments (OE4). Also bumped the model string to
>   `claude-sonnet-5`.
> - `docker-compose.yml` / `.env` — added `TRACECAT_WEBHOOK_URL`
>   (currently empty — that's Step 2, not this step).
> - `dvwa/entrypoint.sh` — injects `<localfile>` entries into the DVWA
>   agent's `ossec.conf` for Apache's access/error log. Without this,
>   Wazuh was never reading DVWA's logs, so the web-attack rules could
>   never fire from real traffic.
>
> **Unverified assumption:** that Apache in the `vulnerables/web-dvwa`
> base image actually writes to `/var/log/apache2/access.log` in combined
> format (vs. only stdout). Needs checking.
>
> **Task for this chat:**
> 1. Rebuild/restart:
>    `docker compose build dvwa && docker compose up -d dvwa modelo-ml
>    langchain-service`, then restart wazuh-manager (`touch client.keys`,
>    `chmod 640`, `wazuh-control restart` — see known-issues workaround in
>    project notes).
> 2. Verify Apache is logging to `/var/log/apache2/access.log` inside the
>    `dvwa` container; if not, add an explicit Apache logging override to
>    `dvwa/Dockerfile`.
> 3. Fire a real SQLi/XSS request at `http://localhost:8080` (DVWA,
>    admin/password) and confirm: alert appears in
>    `docker exec wazuh-manager tail -f
>    /var/ossec/logs/active-response/modelo-ml-ar.log`, then a matching LLM
>    analysis appears in `docker compose logs -f langchain-service`, with
>    `tracecat_dispatch: {"status": "no_configurado"}` (expected — Tracecat
>    wiring is Step 2).
> 4. Report back what broke, if anything, and fix.

### Paso 2 — Crear workflow + webhook de Tracecat

> **Thesis project — Step 2: Create Tracecat workflow + webhook**
>
> Project: AI-assisted cybersecurity incident management thesis (Wazuh +
> ML + LangChain/Claude API + Tracecat SOAR), Bolivia hybrid infra. Main
> stack: `~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad/`. Tracecat
> lives in a **separate** stack:
> `~/Documents/MAESTRIA_2026/modelo/tracecat/` (own `docker-compose.yml`,
> `.env`, `README.md`, `setup_tracecat.sh`, `Caddyfile`, `password.txt`,
> and a draft `tracecat_webhook.py` reference fragment). Tracecat UI:
> `http://localhost:3690`.
>
> **What's already wired on the LangChain side**
> (`tesis-ciberseguridad/langchain-service/app/main.py`):
> - A `despachar_tracecat()` async helper that POSTs this payload to
>   `TRACECAT_WEBHOOK_URL` whenever the LLM recommends a playbook other
>   than `ninguno`:
> ```json
> {
>   "alert_id": "...",
>   "playbook": "bloqueo_ip | aislamiento_host | monitoreo_extendido",
>   "severity": "critical | high",
>   "source_ip": "...",
>   "rule_description": "...",
>   "llm_recommendation": "...",
>   "tags": ["wazuh", "web-attack", "tesis-lab"]
> }
> ```
> - 5s timeout, `httpx.AsyncClient`. If `TRACECAT_WEBHOOK_URL` is empty
>   (current state) it returns `{"status": "no_configurado"}` and doesn't
>   block the pipeline. Set via `TRACECAT_WEBHOOK_URL` in
>   `tesis-ciberseguridad/.env` (currently empty — placeholder already
>   added), passed through to the `langchain-service` container via
>   `docker-compose.yml`.
>
> **Known unresolved gap — networking between the two stacks:** the main
> stack's `docker-compose.yml` and Tracecat's `docker-compose.yml` are
> separate Compose projects on separate Docker networks (Tracecat uses
> `tracecat_core`, `tracecat_core-db`, `tracecat_temporal`,
> `tracecat_temporal-db`; main stack uses `tesis-network`, subnet
> `172.29.0.0/24`). `langchain-service` won't be able to resolve a bare
> `tracecat` hostname. This needs to be resolved (e.g., connect
> `langchain-service` to a Tracecat network, or call Tracecat's exposed
> host port via `http://host.docker.internal:3690/...` since this is
> Docker Desktop on Mac) before the webhook call will actually succeed.
>
> **Task for this chat:**
> 1. Read `tracecat/README.md`, `tracecat/docker-compose.yml`,
>    `tracecat/.env` to confirm current Tracecat deployment state, exposed
>    ports, and login credentials (`tracecat/password.txt` has the
>    superadmin password).
> 2. Log into the Tracecat UI at `http://localhost:3690`.
> 3. Build a workflow triggered by a Webhook that accepts the payload
>    shape above, and routes on `playbook` — starting with the
>    `bloqueo_ip` case (for now, decide what "block" should actually do
>    in this lab: log/record the action vs. call something real is a
>    decision for this session — no live firewall integration exists
>    yet).
> 4. Copy the generated webhook URL + secret from the workflow's Webhook
>    trigger settings.
> 5. Resolve the cross-stack networking gap so `langchain-service` can
>    actually reach that URL.
> 6. Set `TRACECAT_WEBHOOK_URL` in `tesis-ciberseguridad/.env`, restart
>    `langchain-service`.
> 7. Trigger a test alert (either a real DVWA attack per Step 1, or
>    `curl -X POST http://localhost:8001/alerta-web` directly with a fake
>    payload) and confirm `tracecat_dispatch.status` comes back
>    `"dispatched"` and the run shows up in Tracecat's UI.

### Paso 3 — Acciones de respuesta reales en Tracecat

> **Thesis project — Step 3: Real IP block / host isolation from
> Tracecat**
>
> Project: AI-assisted cybersecurity incident management thesis (Wazuh +
> ML + LangChain/Claude API + Tracecat SOAR), Bolivia hybrid infra.
> Stack: `~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad/` (main) +
> `~/Documents/MAESTRIA_2026/modelo/tracecat/` (separate SOAR stack, UI at
> `http://localhost:3690`).
>
> **Assumed done before this chat (Steps 1–2):** Wazuh detects DVWA web
> attacks by signature → `langchain-service`'s `/alerta-web` endpoint
> analyzes with Claude → POSTs to a Tracecat webhook
> (`despachar_tracecat()` in `langchain-service/app/main.py`) with payload
> `{alert_id, playbook, severity, source_ip, rule_description,
> llm_recommendation, tags}`. The Tracecat workflow built in Step 2
> receives this and currently only logs/records the `bloqueo_ip` playbook
> — **no actual enforcement happens yet.** That's this step's job.
>
> **Target being protected:** the `dvwa` container on the main stack's
> `tesis-network` (`172.29.0.0/24`). DVWA already runs a registered Wazuh
> agent (auto-registers on startup against the manager's REST API — see
> `dvwa/entrypoint.sh`). Wazuh manager REST API is at
> `https://localhost:55000`, creds `wazuh/wazuh`.
>
> **Networking constraint:** Tracecat is a separate Docker Compose stack
> with its own networks (`tracecat_core`, `tracecat_core-db`,
> `tracecat_temporal`, `tracecat_temporal-db`), not currently connected to
> `tesis-network`. Whatever mechanism executes the block needs a reachable
> path from Tracecat to wherever the actual enforcement happens (Wazuh API
> is on the host at port 55000, so that's reachable regardless of network
> attachment — the DVWA container itself is not directly reachable from
> Tracecat unless networks are joined).
>
> **Open design question for this chat (needs a decision, not just
> implementation):** how should "block IP" actually be enforced in a
> containerized lab with no real host-level firewall between attacker and
> target? Worth considering:
> 1. **Tracecat → Wazuh REST API → active-response on the DVWA agent.**
>    Add a new custom active-response script to the DVWA agent (separate
>    from `wazuh/active-response/modelo-ml-ar.sh`, which runs on the
>    manager) that applies an `iptables DROP` rule for the given source IP
>    *inside* the DVWA container. Tracecat calls Wazuh's
>    `PUT /active-response` API with the agent ID and source IP as
>    argument. Requires the DVWA container to have `NET_ADMIN` capability
>    and `iptables` installed.
> 2. **Tracecat → Docker socket → network disconnect.** Coarser-grained
>    "host isolation" (matches the `aislamiento_host` playbook better than
>    `bloqueo_ip`): Tracecat calls the Docker API (would need `docker.sock`
>    mounted into a Tracecat action) to disconnect the `dvwa` container
>    from `tesis-network` entirely.
> 3. **Reverse proxy + dynamic blocklist.** Put a lightweight proxy
>    (nginx/Caddy) in front of DVWA that reads a blocklist file/API
>    Tracecat updates — most realistic to a production hybrid setup, but
>    adds a new component not currently in the architecture.
>
> **Task for this chat:** pick (or propose a better) approach given the
> constraints above, implement it end-to-end (new active-response script
> and/or Tracecat action step, any required container capability/volume
> changes), wire it into the Step-2 Tracecat workflow, and verify: trigger
> a real or simulated attack, confirm the source IP is actually denied
> afterward (e.g., a follow-up `curl` from that IP to DVWA
> fails/times out), and check
> `docker exec wazuh-manager tail -f
> /var/ossec/logs/active-response/*.log` plus the Tracecat run history for
> the executed action.

### Paso 4 — Experimentos comparativos (con IA vs. sin IA) — OE4

> **Proyecto de tesis — Paso 4: Experimentos comparativos (con IA vs. sin
> IA) — OE4**
>
> Proyecto: Modelo de gestión de incidentes de ciberseguridad asistido por
> IA (Wazuh + ML + LangChain/Claude API + Tracecat SOAR) para reducir MTTD
> y MTTR en sistemas web con infraestructura híbrida en Bolivia.
> Metodología: Design Science Research, enfoque cuantitativo, validación
> en laboratorio híbrido simulado + datasets públicos (CICIDS2017,
> NSL-KDD, UNSW-NB15), pruebas t-Student o Mann-Whitney con α=0.05.
> Métricas: MTTD, MTTR, Precision, Recall, F1-Score, AUC-ROC.
>
> Stack: `~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad/` (Wazuh +
> modelo-ml + langchain-service + DVWA) y
> `~/Documents/MAESTRIA_2026/modelo/tracecat/` (SOAR, stack separado).
>
> **Estado asumido antes de este chat (Pasos 1–3 completados):** el
> pipeline automatizado funciona end-to-end por dos rutas:
> 1. **Ruta por firma (DVWA → Wazuh → LLM):** ataques web
>    (SQLi/XSS/traversal/cmdi/bruteforce) generan alerta en Wazuh →
>    `wazuh/active-response/modelo-ml-ar.sh` (se ejecuta local en el
>    manager) → `langchain-service:8001/alerta-web` (análisis con Claude,
>    sin pasar por modelo-ml) → despacho a Tracecat → respuesta ejecutada
>    (bloqueo real, Paso 3). `mttd_ms` aquí = latencia de detección de
>    Wazuh (timestamp de alerta → AR recibido); `mttr_ms` = eso + tiempo de
>    análisis LLM + despacho SOAR.
> 2. **Ruta por flujo (dataset CICIDS2017 → modelo-ml → LLM):** filas del
>    dataset (PortScan, DDoS, Web Attack, etc.) se envían a
>    `langchain-service:8001/pipeline` → Random Forest clasifica
>    (`mttd_ms` = tiempo de inferencia del modelo, <200ms) → si es ataque,
>    análisis LLM + Tracecat (`mttr_ms` = total).
>
> **Decisión de diseño abierta para este chat (no soslayable):** ¿cómo se
> define y mide el grupo de control "sin IA"? El pipeline "con IA" ya está
> automatizado, pero el grupo "sin IA" necesita un protocolo reproducible y
> defendible metodológicamente. Opciones a evaluar:
> - **Línea base manual real:** el propio investigador actúa como
>   analista, revisa la alerta en el dashboard de Wazuh y ejecuta el
>   bloqueo a mano, cronometrado — más válido empíricamente pero costoso de
>   repetir N veces con rigor.
> - **Línea base semi-simulada:** mismo flujo hasta la alerta de Wazuh,
>   pero la respuesta se ejecuta con un procedimiento manual documentado y
>   cronometrado de forma consistente (guion fijo de pasos), sin LLM ni
>   SOAR.
> - **Línea base de literatura:** usar cifras de MTTD/MTTR reportadas en
>   estudios previos (SOC tradicionales) como referencia comparativa en vez
>   de un experimento propio — más débil para una comparación estadística
>   pareada, pero común cuando no hay SOC real disponible.
>
> **Tarea para este chat:**
> 1. Definir el protocolo experimental: tipos de ataque a probar (SQLi,
>    XSS, PortScan, DDoS, bruteforce, etc.), cantidad de repeticiones por
>    tipo y por condición (con IA / sin IA), y cuál opción de línea base
>    usar (justificar la elección).
> 2. Construir un script que automatice las corridas de la condición
>    "con IA": disparar ataques contra DVWA (curl/requests) o repetir
>    filas del CICIDS2017 contra `/pipeline`, capturar `mttd_ms`/`mttr_ms`
>    de las respuestas/logs, y guardar todo en un dataset estructurado
>    (CSV) con columnas: `trial_id, tipo_ataque, condicion, mttd_ms,
>    mttr_ms, timestamp`.
> 3. Implementar y documentar la condición "sin IA" elegida, con el mismo
>    formato de datos de salida.
> 4. Ejecutar las corridas, validar los datos (revisar fallas de pipeline,
>    outliers, corridas incompletas) y dejar el dataset limpio listo para
>    el análisis estadístico (que es el Paso 5, tarea aparte).

---

## 7. Pasos pendientes (aún no abordados en chats separados)

5. Análisis estadístico (t-Student / Mann-Whitney, α=0.05).
6. Diagrama de arquitectura formal (OE2).
7. Instrumento de encuesta para profesionales de TI (OE1).
8. Revisión de literatura (OE1).
