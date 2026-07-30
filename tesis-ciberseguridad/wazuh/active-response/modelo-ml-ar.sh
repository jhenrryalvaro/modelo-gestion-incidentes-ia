#!/usr/bin/env python3
# ============================================================
# TESIS: Modelo de gestión de incidentes de ciberseguridad
# Wazuh Active Response — ruta de ataques web (firma) -> LLM -> SOAR
# Archivo: /var/ossec/active-response/bin/modelo-ml-ar.sh
# ============================================================
#
# Wazuh ejecuta este script LOCALMENTE en el manager (ver
# ossec.conf <active-response><location>local</location>) cada vez
# que se genera una alerta del grupo "attack" (reglas 100001-100006
# de local_rules.xml: sqli, xss, traversal, cmdi, bruteforce).
#
# NOTA DE ARQUITECTURA: esta ruta NO invoca a modelo-ml. Las alertas
# de Wazuh aquí son detecciones por FIRMA a nivel de aplicación web
# (parseadas del access log de Apache) y no contienen las features
# de flujo de red (Flow Duration, SYN Flag Count, IAT, etc.) que
# espera el Random Forest entrenado con CICIDS2017. Intentar rellenar
# esas features desde una alerta web produciría un vector de ceros y
# clasificaciones falsas. El modelo ML queda dedicado a la ruta de
# experimentos con datasets de flujo (DDoS/PortScan/etc.) usada para
# las pruebas comparativas del OE4. Aquí, Wazuh + LLM cubren la
# detección y el análisis semántico directamente.
#
# Formato de entrada (stdin) que Wazuh envía a un script de Active
# Response (ver documentación oficial):
#   {"version":1,"origin":{...},"command":"add",
#    "parameters":{"extra_args":[],"alert":{...},"program":"..."}}
# https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html

import sys
import os
import re
import json
import urllib.request
import urllib.error
from datetime import datetime, timezone

PIPELINE_URL = "http://langchain-service:8001/alerta-web"
LOG_FILE = "/var/ossec/logs/active-response/modelo-ml-ar.log"

# Wazuh emite el timestamp de alerta como "...HH:MM:SS.mmm+HHMM" (offset SIN
# dos puntos, ej. "2026-07-24T04:37:30.484+0000"), nunca con sufijo "Z".
# datetime.fromisoformat() en Python <3.11 (este script corre bajo Python
# 3.8 dentro del contenedor wazuh-manager) exige el offset CON dos puntos
# ("+00:00") y no acepta "+0000" -- por eso el parseo fallaba en silencio
# en cada invocacion (ValueError atrapado por un "except: pass" que dejaba
# sobrevivir el default detection_ms=0.0, ver mas abajo). El .replace("Z", ...)
# que habia antes no arreglaba nada: Wazuh nunca manda "Z", asi que ese
# replace siempre era un no-op.
_OFFSET_SIN_DOSPUNTOS_RE = re.compile(r"^(.*[+-]\d{2})(\d{2})$")


def _parsear_alert_ts(ts_raw: str) -> datetime:
    ts = ts_raw.strip().replace("Z", "+00:00")
    m = _OFFSET_SIN_DOSPUNTOS_RE.match(ts)
    if m:
        ts = f"{m.group(1)}:{m.group(2)}"
    return datetime.fromisoformat(ts)


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"[{ts}] {msg}"
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line, file=sys.stderr)


def main() -> int:
    raw = sys.stdin.readline()
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError as e:
        log(f"ERROR: no se pudo parsear stdin como JSON: {e}")
        return 1

    # La alerta real viene anidada en parameters.alert, no en la raíz
    alerta = envelope.get("parameters", {}).get("alert", {})
    if not alerta:
        log("ERROR: 'parameters.alert' vacío o ausente en el envelope de Wazuh")
        return 1

    rule = alerta.get("rule", {})
    data = alerta.get("data", {})

    alerta_id = alerta.get("id", "N/A")
    alert_ts_raw = alerta.get("timestamp", "")

    # Latencia de detección: alerta generada por Wazuh -> AR recibido.
    # Sirve como proxy de MTTD para la ruta de detección por firma
    # (el análisis semántico + despacho a Tracecat determinan el MTTR).
    detection_ms = 0.0
    ahora_dt = datetime.now(timezone.utc)
    if alert_ts_raw:
        try:
            alert_dt = _parsear_alert_ts(alert_ts_raw)
            detection_ms = round((ahora_dt - alert_dt).total_seconds() * 1000, 2)
        except ValueError as e:
            # No lo dejamos morir en silencio: sin este log, un timestamp
            # sin parsear es indistinguible de una latencia real de 0.0ms.
            log(f"WARN: no se pudo parsear alert_ts_raw='{alert_ts_raw}': {e}")
    else:
        log("WARN: 'timestamp' vacío o ausente en parameters.alert")

    payload = {
        "alerta_id": alerta_id,
        "rule_id": str(rule.get("id", "N/A")),
        "rule_level": rule.get("level", 0),
        "rule_description": rule.get("description", "N/A"),
        "rule_groups": rule.get("groups", []),
        "src_ip": data.get("srcip", alerta.get("agent", {}).get("ip", "N/A")),
        "url": data.get("url", "N/A"),
        "timestamp": alert_ts_raw,
        "detection_latency_ms": detection_ms,
    }

    log(
        f"Alerta recibida: {alerta_id} regla={payload['rule_id']} "
        f"nivel={payload['rule_level']} src_ip={payload['src_ip']} "
        f"detection_ms={detection_ms} alert_ts={alert_ts_raw} "
        f"ar_recibido_ts={ahora_dt.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]}Z"
    )

    req = urllib.request.Request(
        PIPELINE_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as e:
        log(f"ERROR: no se pudo contactar langchain-service: {e}")
        return 1
    except json.JSONDecodeError as e:
        log(f"ERROR: respuesta inválida de langchain-service: {e}")
        return 1

    playbook = body.get("playbook_sugerido", "ninguno")
    mttd_ms = body.get("mttd_ms", detection_ms)
    mttr_ms = body.get("mttr_ms", 0)
    log(f"Resultado: playbook={playbook} mttd={mttd_ms}ms mttr={mttr_ms}ms")

    src_ip = payload["src_ip"]
    if playbook == "bloqueo_ip" and src_ip not in ("N/A", ""):
        log(f"ACCIÓN: bloqueo_ip de {src_ip} delegado a Tracecat (ver tracecat_dispatch en la respuesta)")
    elif playbook == "aislamiento_host":
        log("ACCIÓN: aislamiento_host delegado a Tracecat")
    elif playbook == "monitoreo_extendido":
        log("ACCIÓN: monitoreo_extendido activado")
    else:
        log(f"Sin acción automática (playbook: {playbook})")

    log("Active-response completado")
    return 0


if __name__ == "__main__":
    sys.exit(main())
