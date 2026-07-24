#!/usr/bin/env python3
"""
run_experiment_con_ia.py
=========================
Automatiza las corridas de la condicion "con_ia" para el Paso 4 (OE4) de la tesis.

Cubre las dos rutas ya construidas en los Pasos 1-3:
  - Ruta "firma": dispara ataques reales contra DVWA, y lee mttd_ms/mttr_ms desde
    los logs que ya emite el pipeline (active-response + langchain-service).
  - Ruta "flujo": reenvia filas de CICIDS2017 al endpoint /pipeline de
    langchain-service, que responde sincronicamente con mttd_ms/mttr_ms.

Salida: un CSV incremental (se escribe fila por fila, no al final) con el
esquema:
  trial_id, tipo_ataque, condicion, ruta, mttd_ms, mttr_ms, timestamp, status, detalle

Uso:
  python run_experiment_con_ia.py --ruta firma  --ataque sqli --n 20
  python run_experiment_con_ia.py --ruta flujo  --ataque portscan --n 50 --dataset cicids2017.csv

IMPORTANTE: revisar y ajustar la seccion CONFIG antes de ejecutar. Los ataques
de la ruta "firma" se disparan contra la instancia DVWA propia del laboratorio
(~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad/) — no usar contra
objetivos que no sean de tu propiedad/laboratorio.
"""

import argparse
import csv
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone

import requests

# ============================== CONFIG ======================================

CONFIG = {
    # DVWA (ruta firma)
    "dvwa_base_url": "http://localhost:8080",
    "dvwa_cookie": {"PHPSESSID": "lq4qbiq5agrjrjm4gad5m7a884", "security": "low"},

    # langchain-service (ambas rutas)
    "langchain_base_url": "http://localhost:8001",
    "endpoint_alerta_web": "/alerta-web",   # ruta firma: solo lectura de logs, no se llama directo
    "endpoint_pipeline": "/pipeline",       # ruta flujo: se llama directo, responde sincronico

    # Logs a inspeccionar para la ruta "firma" (ajustar rutas reales del entorno)
    "wazuh_ar_log": "/var/ossec/logs/active-responses.log",
    "langchain_log": os.path.expanduser(
        "~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad/langchain-service/logs/pipeline.log"
    ),

    # Ventana maxima de espera (segundos) para que aparezca el resultado en logs
    "timeout_s": 30,
    "poll_interval_s": 0.5,

    # Pausa entre corridas para no saturar el pipeline / sesgar MTTD por carga
    "sleep_between_trials_s": 3,

    "output_csv": "dataset_con_ia.csv",
}

CSV_FIELDS = ["trial_id", "tipo_ataque", "condicion", "ruta", "mttd_ms",
              "mttr_ms", "timestamp", "status", "detalle"]

# =============================================================================


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def append_row(path, row):
    """Escribe una fila al CSV inmediatamente (no acumula en memoria)."""
    existe = os.path.isfile(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        if not existe:
            w.writeheader()
        w.writerow(row)


# ------------------------------------------------------------------ RUTA FIRMA

# Payloads de ejemplo por tipo de ataque contra DVWA (nivel de seguridad "low").
# Ajustar segun la version/config real de la DVWA del laboratorio.
PAYLOADS_DVWA = {
    "sqli": {
        "path": "/vulnerabilities/sqli/",
        "params": {"id": "1' OR '1'='1", "Submit": "Submit"},
        "method": "GET",
    },
    "xss": {
        "path": "/vulnerabilities/xss_r/",
        "params": {"name": "<script>alert(1)</script>"},
        "method": "GET",
    },
    "traversal": {
        "path": "/vulnerabilities/fi/",
        "params": {"page": "../../../../etc/passwd"},
        "method": "GET",
    },
    "cmdi": {
        "path": "/vulnerabilities/exec/",
        "params": {"ip": "127.0.0.1; cat /etc/passwd", "Submit": "Submit"},
        "method": "POST",
    },
    "bruteforce": {
        "path": "/vulnerabilities/brute/",
        "params": {"username": "admin", "password": "wrongpass", "Login": "Login"},
        "method": "GET",
        "repetir": 5,  # el bruteforce necesita varios intentos para disparar la regla
    },
}


def disparar_ataque_dvwa(tipo_ataque):
    """Envia el request(s) que genera la alerta en Wazuh. Devuelve el timestamp
    de disparo (T0), que se usa para correlacionar con los logs despues."""
    cfg = PAYLOADS_DVWA[tipo_ataque]
    url = CONFIG["dvwa_base_url"] + cfg["path"]
    n_reps = cfg.get("repetir", 1)
    t0 = time.time()
    for _ in range(n_reps):
        try:
            if cfg["method"] == "GET":
                requests.get(url, params=cfg["params"],
                             cookies=CONFIG["dvwa_cookie"], timeout=5)
            else:
                requests.post(url, data=cfg["params"],
                              cookies=CONFIG["dvwa_cookie"], timeout=5)
        except requests.RequestException as e:
            # No abortamos: si el ataque parcialmente no llego, se marcara
            # status=fail mas abajo si tampoco aparece en logs.
            print(f"  [warn] request fallo durante disparo: {e}")
    return t0


def leer_resultado_logs(t0, tipo_ataque, timeout_s, poll_interval_s):
    """
    Espera y parsea el log de active-response de Wazuh y el log de
    langchain-service para extraer mttd_ms y mttr_ms de la corrida disparada
    en t0. Asume que ambos procesos ya escriben entradas JSON con un campo
    de timestamp que permite correlacionar por cercania temporal a t0
    (ajustar el parseo si el formato real difiere).
    """
    deadline = time.time() + timeout_s
    mttd_ms = None
    mttr_ms = None

    while time.time() < deadline and (mttd_ms is None or mttr_ms is None):
        # --- 1) mttd desde el log de active-response de Wazuh ---
        if mttd_ms is None and os.path.isfile(CONFIG["wazuh_ar_log"]):
            mttd_ms = _buscar_mttd_wazuh(CONFIG["wazuh_ar_log"], t0)

        # --- 2) mttr desde el log de langchain-service (analisis LLM + Tracecat) ---
        if mttr_ms is None and os.path.isfile(CONFIG["langchain_log"]):
            mttr_ms = _buscar_mttr_langchain(CONFIG["langchain_log"], t0)

        if mttd_ms is None or mttr_ms is None:
            time.sleep(poll_interval_s)

    return mttd_ms, mttr_ms


def _buscar_mttd_wazuh(log_path, t0, ventana_s=30):
    """Busca la ultima linea del log de AR posterior a t0 dentro de la ventana.
    Se asume que el script modelo-ml-ar.sh loguea un JSON con 'alert_time' y
    'ar_received_time' en epoch. Ajustar la clave/formato al log real."""
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            lineas = f.readlines()[-200:]  # solo las ultimas, por performance
    except OSError:
        return None

    for linea in reversed(lineas):
        m = re.search(r"\{.*\}", linea)
        if not m:
            continue
        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            continue
        alert_time = data.get("alert_time") or data.get("timestamp")
        ar_time = data.get("ar_received_time")
        if alert_time is None or ar_time is None:
            continue
        if alert_time >= t0 - 1 and alert_time <= t0 + ventana_s:
            return round((ar_time - alert_time) * 1000, 2)
    return None


def _buscar_mttr_langchain(log_path, t0, ventana_s=60):
    """Busca en el log de langchain-service la entrada correspondiente al
    analisis + despacho a Tracecat disparado despues de t0. Se asume que el
    servicio loguea un JSON con 'received_time' y 'dispatch_done_time' (epoch)
    por cada alerta procesada via /alerta-web. Ajustar al formato real."""
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            lineas = f.readlines()[-200:]
    except OSError:
        return None

    for linea in reversed(lineas):
        m = re.search(r"\{.*\}", linea)
        if not m:
            continue
        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            continue
        recv = data.get("received_time")
        done = data.get("dispatch_done_time")
        if recv is None or done is None:
            continue
        if recv >= t0 - 1 and recv <= t0 + ventana_s:
            return round((done - t0) * 1000, 2)
    return None


def correr_trial_firma(tipo_ataque):
    trial_id = str(uuid.uuid4())[:8]
    t0 = disparar_ataque_dvwa(tipo_ataque)
    mttd_ms, mttr_ms = leer_resultado_logs(
        t0, tipo_ataque, CONFIG["timeout_s"], CONFIG["poll_interval_s"])

    if mttd_ms is None or mttr_ms is None:
        return {
            "trial_id": trial_id, "tipo_ataque": tipo_ataque, "condicion": "con_ia",
            "ruta": "firma", "mttd_ms": mttd_ms, "mttr_ms": mttr_ms,
            "timestamp": now_iso(), "status": "timeout",
            "detalle": "no se encontro entrada correlacionada en logs dentro del timeout",
        }

    return {
        "trial_id": trial_id, "tipo_ataque": tipo_ataque, "condicion": "con_ia",
        "ruta": "firma", "mttd_ms": mttd_ms, "mttr_ms": mttr_ms,
        "timestamp": now_iso(), "status": "ok", "detalle": "",
    }


# ------------------------------------------------------------------ RUTA FLUJO

def cargar_filas_dataset(dataset_path, tipo_ataque, n, label_col="Label"):
    """Carga n filas del CICIDS2017 filtradas por etiqueta de ataque.
    Ajustar label_col y los valores de mapeo segun el CSV real (los nombres de
    columnas/labels varian entre las versiones publicadas de CICIDS2017)."""
    import pandas as pd

    mapeo_labels = {
        "portscan": "PortScan",
        "ddos": "DDoS",
        "web_attack": "Web Attack",   # puede requerir match parcial (Brute Force/XSS/Sql Injection)
        "botnet": "Bot",
    }
    target_label = mapeo_labels.get(tipo_ataque, tipo_ataque)

    df = pd.read_csv(dataset_path)
    df.columns = [c.strip() for c in df.columns]

    if tipo_ataque == "web_attack":
        subset = df[df[label_col].str.contains("Web Attack", case=False, na=False)]
    else:
        subset = df[df[label_col].str.strip() == target_label]

    if len(subset) < n:
        print(f"  [warn] solo hay {len(subset)} filas disponibles para "
              f"'{tipo_ataque}', se pedian {n}. Se usaran todas las disponibles.")
        n = len(subset)

    return subset.sample(n=n, random_state=None).to_dict(orient="records")


def correr_trial_flujo(tipo_ataque, fila, langchain_url):
    trial_id = str(uuid.uuid4())[:8]
    t0 = time.time()
    try:
        resp = requests.post(langchain_url, json=fila, timeout=CONFIG["timeout_s"])
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as e:
        return {
            "trial_id": trial_id, "tipo_ataque": tipo_ataque, "condicion": "con_ia",
            "ruta": "flujo", "mttd_ms": None, "mttr_ms": None,
            "timestamp": now_iso(), "status": "fail", "detalle": str(e)[:200],
        }

    mttd_ms = data.get("mttd_ms")
    mttr_ms = data.get("mttr_ms")
    status = "ok" if (mttd_ms is not None and mttr_ms is not None) else "fail"
    detalle = "" if status == "ok" else "respuesta de /pipeline sin mttd_ms/mttr_ms"

    return {
        "trial_id": trial_id, "tipo_ataque": tipo_ataque, "condicion": "con_ia",
        "ruta": "flujo", "mttd_ms": mttd_ms, "mttr_ms": mttr_ms,
        "timestamp": now_iso(), "status": status, "detalle": detalle,
    }


# ------------------------------------------------------------------------ MAIN

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ruta", choices=["firma", "flujo"], required=True)
    ap.add_argument("--ataque", required=True,
                     help="firma: sqli|xss|traversal|cmdi|bruteforce ; "
                          "flujo: portscan|ddos|web_attack|botnet")
    ap.add_argument("--n", type=int, required=True, help="numero de repeticiones")
    ap.add_argument("--dataset", help="ruta al CSV de CICIDS2017 (solo ruta=flujo)")
    ap.add_argument("--output", default=CONFIG["output_csv"])
    args = ap.parse_args()

    if args.ruta == "firma" and args.ataque not in PAYLOADS_DVWA:
        raise SystemExit(f"Tipo de ataque '{args.ataque}' no definido en PAYLOADS_DVWA")

    if args.ruta == "flujo":
        if not args.dataset:
            raise SystemExit("--dataset es obligatorio para --ruta flujo")
        filas = cargar_filas_dataset(args.dataset, args.ataque, args.n)

    print(f"Iniciando {args.n} corridas | ruta={args.ruta} | ataque={args.ataque} "
          f"| condicion=con_ia")

    for i in range(args.n):
        if args.ruta == "firma":
            fila_result = correr_trial_firma(args.ataque)
        else:
            if i >= len(filas):
                print("  [info] se agotaron las filas disponibles del dataset, deteniendo.")
                break
            url = CONFIG["langchain_base_url"] + CONFIG["endpoint_pipeline"]
            fila_result = correr_trial_flujo(args.ataque, filas[i], url)

        append_row(args.output, fila_result)
        print(f"  [{i+1}/{args.n}] trial={fila_result['trial_id']} "
              f"status={fila_result['status']} "
              f"mttd_ms={fila_result['mttd_ms']} mttr_ms={fila_result['mttr_ms']}")

        time.sleep(CONFIG["sleep_between_trials_s"])

    print(f"Listo. Resultados en: {args.output}")


if __name__ == "__main__":
    main()
