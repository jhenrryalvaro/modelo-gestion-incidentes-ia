# Integración Tracecat — Stack Tesis

## Arquitectura de redes Docker

```
┌─────────────────────────────┐    ┌──────────────────────────────┐
│   Tu stack  (tesis_network) │    │  Tracecat (tracecat_default) │
│                             │    │                              │
│  wazuh ──► ml-api :8000     │    │  caddy :80 (UI + API proxy)  │
│             │               │    │  tracecat-api :8000          │
│  langchain-api :8001 ───────┼────┼─► webhook endpoint           │
│             │               │    │  tracecat-worker             │
│            ▼               │    │  temporal :7233              │
│        Claude API           │    │  tracecat-db (postgres)      │
└─────────────────────────────┘    └──────────────────────────────┘
         ↑ ambas redes en langchain-api gracias a override.yml
```

## Pasos para levantar todo

### 1. Primero levanta Tracecat
```bash
chmod +x setup_tracecat.sh
./setup_tracecat.sh
```
Accede a http://localhost → crea tu usuario admin.

### 2. Crear workflow en Tracecat UI
1. Entra a http://localhost
2. Crea un workflow nuevo: **"Respuesta Wazuh - Bloqueo IP"**
3. Agrega trigger tipo **Webhook**
4. Copia la URL del webhook → tiene formato:
   `http://localhost/api/v1/webhooks/<WORKFLOW_ID>/<SECRET>`
5. Pega esa URL en tu `.env` de langchain-api:
   ```
   TRACECAT_WEBHOOK_URL=http://tracecat-api/api/v1/webhooks/<WORKFLOW_ID>/<SECRET>
   ```
   (Usa `tracecat-api` como hostname dentro de Docker, no `localhost`)

### 3. Levanta tu stack principal con override
```bash
# Desde la carpeta raíz de tu proyecto
docker compose -f docker-compose.yml -f docker-compose.override.yml up -d
```

### 4. Verifica conectividad
```bash
# Desde el contenedor de langchain-api
docker exec -it langchain-api curl -s http://tracecat-api/api/health
# Debe retornar {"status": "ok"}
```

## Recursos de RAM (MacBook 2019 Intel 16GB)

| Servicio         | RAM estimada |
|------------------|-------------|
| Wazuh (indexer+manager+dashboard) | ~4 GB |
| Tracecat completo (api+worker+temporal+postgres) | ~2.5 GB |
| ML FastAPI       | ~300 MB     |
| LangChain FastAPI| ~400 MB     |
| DVWA             | ~200 MB     |
| **Total**        | **~7.5 GB** |

Margen suficiente en 16 GB. Si el sistema va lento, detén el Wazuh dashboard:
```bash
docker compose stop wazuh.dashboard
```

## Variables de entorno importantes

| Variable | Dónde | Descripción |
|----------|-------|-------------|
| `TRACECAT_WEBHOOK_URL` | langchain-api `.env` | URL del trigger webhook del workflow |
| `TRACECAT__SERVICE_KEY` | tracecat `.env` | Auto-generado en setup |
| `TRACECAT__SIGNING_SECRET` | tracecat `.env` | Auto-generado en setup |

## Medición de MTTR

El MTTR se mide desde que Tracecat recibe el webhook hasta que el playbook
ejecuta la acción de contención (bloqueo IP / aislamiento). Tracecat registra
timestamps de cada paso del workflow — exportables desde la UI como evidencia
para la tesis.
