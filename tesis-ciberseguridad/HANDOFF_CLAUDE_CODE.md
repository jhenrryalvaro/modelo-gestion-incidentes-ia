# Handoff — Wazuh → LangChain wiring (Paso 1)

Contexto: tesis de maestría en gestión de incidentes de ciberseguridad asistida por IA
(Wazuh + ML + LangChain/Claude API + Tracecat). Stack en
`~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad/`. Repo git raíz un nivel arriba:
`~/Documents/MAESTRIA_2026/modelo/` (remote: `github.com/jhenrryalvaro/modelo-gestion-incidentes-ia`).

Objetivo del Paso 1: verificar que una alerta de Wazuh (ataque web por firma en DVWA)
dispara el active-response, que llama a `langchain-service:8001/alerta-web`, que el LLM
genera el análisis, y que la respuesta trae `tracecat_dispatch: {"status": "no_configurado"}`
(esperado — Tracecat es el Paso 2, aún no configurado).

## Gotcha de nombres en docker-compose

Los `container_name` usan guion (`wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`) pero
los nombres de **servicio** en `docker-compose.yml` usan punto (`wazuh.manager`,
`wazuh.indexer`, `wazuh.dashboard`). `docker exec` usa el container_name (guion);
`docker compose up/restart/build` usa el nombre de servicio (punto). Fácil de confundir.

## Bugs encontrados y ya corregidos en esta sesión

1. **`wazuh/active-response/modelo-ml-ar.sh` no era ejecutable** (permisos `600`). Corregido
   con `chmod 755` — confirmado dentro del contenedor: `-rwxr-xr-x root root`.

2. **Secretos en git**: `tesis-ciberseguridad/.env` y `tracecat/.env` (con API keys reales
   de Anthropic y Google) estaban trackeados y commiteados, pese al comentario "no subir a
   GitHub" en el propio `.env`. Se hizo `git rm --cached` + regla en `.gitignore` (commit
   `b234c0e`). **Pendiente: rotar ambas API keys** — siguen expuestas en el historial de git
   y posiblemente ya en GitHub, el untrack no las borra del historial.

3. **Bug real de arquitectura — `<active-response><location>`**: estaba en `local`, que en
   Wazuh significa "ejecutar en el **agente** que generó la alerta" (contraintuitivo — no es
   "local al manager"). El script solo existe montado en `wazuh-manager`, no en el agente
   `dvwa`, así que el active-response nunca corría. Corregido a
   `<location>server</location>` en `wazuh/config/ossec.conf`.

4. **DVWA logging**: se confirmó (Dockerfile real de `vulnerables/web-dvwa` en Docker Hub)
   que la imagen base es Debian 9.2 + `apt-get install apache2` sin redirección de logs a
   stdout — el `CustomLog` combined por defecto sí escribe a
   `/var/log/apache2/access.log` como archivo real. No hace falta parchear el Dockerfile.
   Confirmado con tráfico real en el log.

## Verificado y funcionando

- Detección de Wazuh funciona: un payload `1' UNION SELECT user, password FROM users #`
  contra `/vulnerabilities/sqli/` generó alerta real, regla `100001` (nivel 10), grupo
  `tesis,web_attacks,sqli,attack,` — confirmado en
  `/var/ossec/logs/alerts/alerts.log` dentro de `wazuh-manager`.
- `python3` existe en `/usr/bin/python3` dentro de `wazuh-manager` (coincide con el shebang
  `#!/usr/bin/env python3` del script).
- El agente `dvwa-local` se registra y conecta contra el manager (aunque su ID cambia en
  cada restart del contenedor `dvwa` — el `entrypoint.sh` da de baja el agente viejo y crea
  uno nuevo cada vez; revisar el ID actual con `agent_control -l`).

### Nota sobre la regla de SQLi (rule 100001)

Solo matchea si la URL contiene `select|union|insert|drop|delete|update|cast|convert|declare|exec`.
El bypass clásico `1' OR '1'='1` **no** la dispara (no tiene ninguna de esas palabras). Usar
un payload tipo UNION para las pruebas.

### Nota sobre DVWA

Primer uso requiere entrar a `http://localhost:8080/setup.php` y click en
"Create / Reset Database" antes de loguear, si no el login "parece" funcionar pero las
páginas de vulnerabilidades redirigen de vuelta al login. También hay que poner
`security.php` en nivel **low** (si no, DVWA bloquea el exploit aunque Wazuh igual
detectaría el string en el log).

## Bloqueador actual — DONDE QUEDAMOS

Después de corregir el `<location>` a `server`, `wazuh-control restart` (dentro del
contenedor) **no recogía el cambio** — `ls -la` dentro del contenedor mostraba el
`ossec.conf` con fecha del 9 de julio (viejo) pese a que el archivo en el host ya estaba
correcto y validado con `xmllint`. Esto fue un bug del bind mount de Docker Desktop en
macOS (inodo obsoleto/huérfano tras editar el archivo — link count `0` en el `ls -la` del
contenedor, síntoma clásico). Un simple `wazuh-control restart` no re-monta el bind mount;
hace falta recrear el contenedor completo:

```bash
docker compose up -d --force-recreate wazuh.manager
```

Esto sí funcionó — el contenedor recreado mostró el `ossec.conf` correcto (fecha de hoy,
`<location>server</location>` cargado). **Pero el contenedor quedó `unhealthy`**:

- `docker compose ps` muestra `wazuh-manager` como `unhealthy`.
- `docker exec wazuh-manager ps aux | grep wazuh-db` no devuelve nada — el proceso
  `wazuh-db` no está corriendo.
- `agent_control -l` falla con `Unable to connect to socket 'queue/db/wdb'`.
- En paralelo, `docker compose logs wazuh.manager` muestra errores repetidos de Filebeat
  intentando escribir a `wazuh.indexer`: `illegal_argument_exception: Action/metadata
  line [1] contains an unknown parameter [_type]` — no está claro todavía si esto es la
  causa raíz (incompatibilidad de plantilla de índice con la versión de OpenSearch) o un
  problema preexistente sin relación. Falta confirmar.

### Próximos pasos para Claude Code

1. Diagnosticar por qué `wazuh-db` no arranca tras el `--force-recreate`:
   ```bash
   docker exec wazuh-manager grep -i "wazuh-db\|wdb" /var/ossec/logs/ossec.log | tail -30
   docker exec wazuh-manager ps aux
   ```
2. Si `wazuh-db` sigue caído, considerar reiniciar todo el stack en orden (`wazuh.indexer`
   sano primero, luego `wazuh.manager`) o revisar si el error de Filebeat/Elasticsearch está
   bloqueando el arranque completo del contenedor.
3. Una vez `wazuh-manager` esté `healthy` y `wazuh-db` corriendo, confirmar:
   ```bash
   docker exec wazuh-manager /var/ossec/bin/agent_control -l   # dvwa-local debe estar Active
   ```
4. Repetir el ataque real: `security.php` → low, luego en `/vulnerabilities/sqli/` enviar
   `1' UNION SELECT user, password FROM users #`.
5. Confirmar el pipeline completo:
   ```bash
   docker exec wazuh-manager tail -20 /var/ossec/logs/active-response/modelo-ml-ar.log
   docker compose logs --tail=40 langchain-service
   ```
   Se espera ver en `modelo-ml-ar.log` la alerta recibida + resultado del POST, y en el log
   de `langchain-service` el análisis del LLM con `tracecat_dispatch: {"status":
   "no_configurado"}` (esperado, no es un bug — Tracecat es el Paso 2, todavía no
   configurado, `TRACECAT_WEBHOOK_URL` vacío a propósito en `.env`).

## Pendiente aparte (seguridad, no bloquea el Paso 1)

- Rotar `ANTHROPIC_API_KEY` y `GOOGLE_API_KEY` (expuestas en historial de git).
- Confirmar si el repo en GitHub es público o privado y decidir si vale la pena purgar el
  historial de git (`git filter-repo` o similar) además de rotar las keys.
