# Registro de chat — Integración Tracecat (Step 2)

**Proyecto:** Tesis maestría — Modelo de gestión de incidentes de ciberseguridad asistida por IA
(Wazuh → Random Forest → LangChain/Claude → Tracecat SOAR)
**Fecha:** 17 de julio de 2026
**Alcance de la sesión:** Crear el workflow de Tracecat con trigger Webhook, resolver la red
entre los dos stacks Docker, conectar `langchain-service` al webhook, y verificar el despacho
end-to-end.

---

## 1. Contexto inicial de la tarea

Instrucciones de partida (dadas por el usuario al inicio del chat):

1. Leer `tracecat/README.md`, `tracecat/docker-compose.yml`, `tracecat/.env` para confirmar
   estado de despliegue, puertos expuestos y credenciales (`tracecat/password.txt`).
2. Iniciar sesión en la UI de Tracecat (`http://localhost:3690`).
3. Construir un workflow disparado por Webhook que acepte el payload de `despachar_tracecat()`
   (definido en `langchain-service/app/main.py`) y rutee según el campo `playbook`
   (`bloqueo_ip`, `aislamiento_host`, `monitoreo_extendido`).
4. Copiar la URL del webhook + secret generados.
5. Resolver el gap de red entre los dos stacks Docker Compose independientes (`tesis-network`
   vs. las redes de Tracecat).
6. Configurar `TRACECAT_WEBHOOK_URL` en `tesis-ciberseguridad/.env` y reiniciar
   `langchain-service`.
7. Disparar una alerta de prueba y confirmar `tracecat_dispatch.status == "dispatched"`, visible
   en la UI de Tracecat.

Payload esperado en el webhook:

```json
{
  "alert_id": "...",
  "playbook": "bloqueo_ip | aislamiento_host | monitoreo_extendido",
  "severity": "critical | high",
  "source_ip": "...",
  "rule_description": "...",
  "llm_recommendation": "...",
  "tags": ["wazuh", "web-attack", "tesis-lab"]
}
```

---

## 2. Acceso a herramientas

- Se conectó la carpeta `~/Documents/MAESTRIA_2026/modelo/` para lectura/edición directa de
  archivos.
- Se intentó usar la extensión **Claude in Chrome** para operar la UI de Tracecat; falló varias
  veces ("not connected") hasta que el usuario instaló la extensión y confirmó sesión iniciada,
  momento en el que la conexión funcionó.
- Antes de eso, se ofreció una guía manual paso a paso como respaldo (login, crear workflow,
  agregar acciones `core.transform.reshape` con `run_if` por cada playbook).

---

## 3. Hallazgos de configuración (paso 1)

- **UI Tracecat:** `http://localhost:3690` — login `jhenrry.alvaro@gmail.com` / `maestria2026`
  (superadmin, desde `password.txt`).
- `COMPOSE_PROJECT_NAME=tracecat` en `tracecat/.env` ⇒ las redes Docker reales son
  `tracecat_core`, `tracecat_core-db`, `tracecat_temporal`, `tracecat_temporal-db` (no
  `tracecat_default`).
- **Bug encontrado:** el borrador `tracecat/docker-compose.override.yml` (pensado para unir
  `langchain-service` a la red de Tracecat) apunta a una red externa `tracecat_default` que
  **no existe** — el nombre correcto habría sido `tracecat_core`. Se decidió no usar ese archivo.
- Caddy es el único punto de entrada, publicado en el puerto `3690`, con reverse-proxy:
  `/api/*` → `api:8000`, `/` → `ui:3000`.
- El stack principal (`tesis-ciberseguridad`) corre en `tesis-network` (172.29.0.0/24),
  completamente aislado de las redes de Tracecat.

### Decisión de red (paso 5)

En vez de unir `langchain-service` a una red de Tracecat (lo que habría requerido corregir el
override buggy y reiniciar ambos stacks), se optó por:

```
TRACECAT_WEBHOOK_URL=http://host.docker.internal:3690/api/webhooks/<WORKFLOW_ID>/<SECRET>
```

Docker Desktop en Mac resuelve `host.docker.internal` al host sin configuración adicional, y
Caddy ya publica el puerto 3690 ahí. Cero cambios a los `docker-compose.yml`, cero reinicio de
Tracecat.

---

## 4. Construcción del workflow (pasos 2–4)

Se investigó la sintaxis actual de Tracecat (`docs.tracecat.com`) para expresiones (`${{ }}`),
`run_if`, y el esquema YAML de definición de workflows (`core.transform.reshape`,
`TRIGGER.<campo>`).

En vez de construir el workflow clic a clic, se generó un archivo YAML completo y se importó vía
**"Create new → From YAML / JSON"** en la UI (subido con el file input real del formulario, sin
pasar por el diálogo nativo del SO).

### Workflow: "Respuesta Wazuh - Playbooks"

Tres acciones `core.transform.reshape`, cada una conectada directo del Trigger, con `run_if`
según `TRIGGER.playbook`:

- **`bloqueo_ip_handler`** — `run_if: ${{ TRIGGER.playbook == "bloqueo_ip" }}`
- **`aislamiento_host_handler`** — `run_if: ${{ TRIGGER.playbook == "aislamiento_host" }}`
- **`monitoreo_extendido_handler`** — `run_if: ${{ TRIGGER.playbook == "monitoreo_extendido" }}`

Cada rama construye un registro `value` con `action`, `status: "simulated"`, `target_ip`,
`alert_id`, `severity`, `rule_description`, `llm_recommendation` y una `note` explicando que no
hay integración real de firewall/aislamiento en este laboratorio — la acción queda **registrada**
para las métricas de MTTR de la tesis, sin ejecutar nada real. Esta fue la decisión explícita
sobre "qué debe hacer bloqueo_ip" que pedía la tarea original.

Pasos ejecutados en la UI:

1. Login exitoso (el usuario escribió su propia contraseña — Claude no introduce contraseñas en
   formularios por política).
2. `Create new → From YAML / JSON` → se subió `tracecat_workflow_bloqueo_ip.yml`.
3. Workflow creado con las 3 ramas visibles en el canvas.
4. Se activó el toggle **"Enable webhook"** en el nodo Trigger.
5. Se hizo clic en **"Publish"** → workflow pasó de `Draft` a `v2`.

### Webhook obtenido (paso 4)

- **Workflow ID:** `wf_5lXQ3BDpIww8HVo6tQuJ4y`
- **Secret:** `17a7d0e51db79a70d874170d3f0b364c401bd47c2457032995b4f0a4fbcdb6dd`
- **URL local:**
  `http://localhost:3690/api/webhooks/wf_5lXQ3BDpIww8HVo6tQuJ4y/17a7d0e51db79a70d874170d3f0b364c401bd47c2457032995b4f0a4fbcdb6dd`

---

## 5. Configuración final y reinicio (pasos 6–7)

Se editó `tesis-ciberseguridad/.env`:

```
TRACECAT_WEBHOOK_URL=http://host.docker.internal:3690/api/webhooks/wf_5lXQ3BDpIww8HVo6tQuJ4y/17a7d0e51db79a70d874170d3f0b364c401bd47c2457032995b4f0a4fbcdb6dd
```

Comandos que el usuario ejecutó en su terminal (fuera del sandbox de Claude):

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad
docker compose up -d langchain-service
```

---

## 6. Prueba end-to-end (paso 8)

### Primer test — `bloqueo_ip`

```bash
curl -X POST http://localhost:8001/alerta-web \
  -H "Content-Type: application/json" \
  -d '{
    "alerta_id": "test-001",
    "rule_id": "100002",
    "rule_level": 10,
    "rule_description": "SQL Injection Attempt Detected",
    "rule_groups": ["web", "attack", "sqli"],
    "src_ip": "203.0.113.50",
    "url": "/dvwa/vulnerabilities/sqli/",
    "timestamp": "'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'",
    "detection_latency_ms": 120
  }'
```

Resultado: `"tracecat_dispatch":{"status":"dispatched", ...}`. Verificado en la UI de Tracecat
(Runs → "Respuesta Wazuh - Playbooks" → Completed): Trigger → `Bloqueo Ip Handler` → Workflow
result, con todos los campos (`target_ip: "203.0.113.50"`, `alert_id: "test-001"`,
`severity: "critical"`, etc.) correctamente interpolados.

### Bug encontrado durante la revisión

El texto de análisis del LLM recomendaba `monitoreo_extendido`, pero `playbook_sugerido` en la
respuesta salió `bloqueo_ip`. Causa: en `langchain-service/app/main.py`, la extracción del
playbook buscaba el nombre como *substring en todo el texto* (`if p in analisis_texto.lower()`),
así que una mención casual como *"solo escalar a `bloqueo_ip` si..."* dentro de un párrafo
condicional ganaba antes de llegar al playbook real.

### Fix aplicado

Archivo modificado: **`tesis-ciberseguridad/langchain-service/app/main.py`** (único archivo
tocado).

- Se agregó `import re`.
- Se agregó una función `extraer_playbook()` con una regex que busca específicamente la línea
  `PLAYBOOK SUGERIDO: <nombre>` (tal como la piden los prompts `PROMPT_ANALISIS` y
  `PROMPT_ALERTA_WEB`), en vez de buscar en cualquier parte del texto:

```python
PLAYBOOK_PATTERN = re.compile(
    r"PLAYBOOK\s+SUGERIDO:?\**\s*`?\s*(bloqueo_ip|aislamiento_host|monitoreo_extendido|ninguno)",
    re.IGNORECASE,
)

def extraer_playbook(analisis_texto: str) -> str:
    match = PLAYBOOK_PATTERN.search(analisis_texto)
    if match:
        return match.group(1).lower()
    return "ninguno"
```

- Se reemplazaron los dos bloques duplicados de extracción (en `analizar()` y en
  `alerta_web()`) por llamadas a `extraer_playbook(analisis_texto)`.

Reinicio aplicado por el usuario:

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad
docker compose up -d langchain-service
```

### Segundo test — confirma el fix

Mismo curl que el primer test. Resultado:
`"playbook_sugerido":"monitoreo_extendido"` (coincide ahora con la recomendación real del LLM),
`"tracecat_dispatch":{"status":"dispatched", ...}`. Verificado en Tracecat: corrió la rama
`Monitoreo Exten...`, no `Bloqueo IP`.

### Tercer test — rama `aislamiento_host`

Para no depender del criterio del LLM, se probó directamente contra el webhook de Tracecat
(bypaseando `langchain-service`), vía `fetch()` ejecutado en la pestaña de Chrome ya autenticada
en `localhost:3690`:

```json
{
  "alert_id": "test-aislamiento-001",
  "playbook": "aislamiento_host",
  "severity": "critical",
  "source_ip": "203.0.113.99",
  "rule_description": "Lateral movement detected - test rama aislamiento_host",
  "llm_recommendation": "Aislar el host inmediatamente por movimiento lateral confirmado",
  "tags": ["wazuh", "web-attack", "tesis-lab"]
}
```

Respuesta: `200 OK`, `"message":"Workflow execution started"`. Verificado en Tracecat: corrió
`Aislamiento Host Handler` como única rama, workflow completo en ~2 segundos
(7:55:51 → 7:55:53).

---

## 7. Estado final

- Workflow **"Respuesta Wazuh - Playbooks"** publicado (v2) en Tracecat, webhook activo, tres
  ramas verificadas funcionando (`bloqueo_ip`, `aislamiento_host`, `monitoreo_extendido`), cada
  una registrando la acción como `"simulated"` (sin integración de firewall/aislamiento real).
- `tesis-ciberseguridad/.env` con `TRACECAT_WEBHOOK_URL` apuntando a
  `host.docker.internal:3690` — sin cambios a ningún `docker-compose.yml`.
- Bug de extracción de playbook corregido en
  `tesis-ciberseguridad/langchain-service/app/main.py` (afecta ambos endpoints `/analizar` y
  `/alerta-web`).
- Flujo completo verificado: **Wazuh (simulado vía curl) → langchain-service (Claude) →
  Tracecat (webhook + routing + registro de acción)**.

### Pendiente / fuera de alcance de esta sesión

- Integración real de bloqueo de IP / aislamiento de host (hoy solo se registra la acción,
  como se definió explícitamente para este laboratorio).
- Validar en vivo las reglas `xss`, `traversal`, `bruteforce` contra el stack completo (ver
  `CLAUDE.md`, sección Step 4 — "Not yet verified").
- Rotar las API keys que quedaron expuestas en `.env` (histórico de git, ver gotchas en
  `CLAUDE.md`).
