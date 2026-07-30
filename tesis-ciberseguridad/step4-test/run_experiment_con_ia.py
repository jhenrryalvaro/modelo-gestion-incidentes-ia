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
import os
import re
import subprocess
import time
import uuid
from datetime import datetime, timezone

import requests

# ============================== CONFIG ======================================

CONFIG = {
    # DVWA (ruta firma)
    "dvwa_base_url": "http://localhost:8080",
    "dvwa_cookie": {"PHPSESSID": "lq4qbiq5agrjrjm4gad5m7a884", "security": "low"},
    # El port-forward host->contenedor de DVWA en Docker Desktop (macOS) puede
    # tardar bastante mas de 5s de forma intermitente aunque el request
    # termine llegando -- con un timeout corto se descartan disparos que en
    # realidad si generan la alerta (falso "request fallo" cuando el problema
    # es solo de latencia del proxy de red, no de DVWA en si).
    "dvwa_request_timeout_s": 15,

    # langchain-service (ruta flujo)
    "langchain_base_url": "http://localhost:8001",
    "endpoint_pipeline": "/pipeline",

    # Log real de mttd/mttr para la ruta "firma": lo escribe
    # wazuh/active-response/modelo-ml-ar.sh DENTRO del contenedor
    # wazuh-manager, en el volumen Docker nombrado "wazuh-manager-logs"
    # (ver docker-compose.yml) que NO esta bindeado al host -- no existe
    # como archivo accesible directamente desde este script, hay que leerlo
    # via `docker exec`. langchain-service en si no escribe ningun log a
    # archivo: mttd_ms/mttr_ms solo existen en el cuerpo JSON de su
    # respuesta HTTP a modelo-ml-ar.sh, que a su vez los vuelca en la misma
    # linea "Resultado:" de este log -- por eso una sola fuente alcanza
    # para ambas metricas.
    "wazuh_manager_container": "wazuh-manager",
    "wazuh_ar_log_path": "/var/ossec/logs/active-response/modelo-ml-ar.log",
    "wazuh_ar_log_tail_lines": 200,

    # Contenedor donde bloqueo-ip-tesis.sh aplica el DROP real de iptables
    # cuando el playbook es bloqueo_ip (ver _limpiar_bloqueo_ip).
    "dvwa_container": "dvwa",
    # Cuanto esperar (polling) a que Tracecat aplique ese DROP antes de
    # revertirlo -- el despacho a Tracecat es asincrono respecto a mttr.
    "bloqueo_ip_cleanup_wait_s": 30,

    # Ventana maxima de espera (segundos) para que aparezca el resultado en logs
    "timeout_s": 30,
    "poll_interval_s": 1.0,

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
        # OJO: el clasico bypass 1' OR '1'='1 NO dispara la regla 100001
        # (solo matchea select|union|insert|drop|delete|update|cast|
        # convert|declare|exec en la URL, ver local_rules.xml) -- con ese
        # payload el ataque llega a DVWA pero Wazuh nunca genera alerta,
        # asi que ninguna corrida puede terminar en status=ok. Se usa un
        # UNION-based que si matchea y ademas exfiltra credenciales reales
        # (columnas user, password de la tabla users, esquema DVWA v1.10).
        "path": "/vulnerabilities/sqli/",
        "params": {"id": "1' UNION SELECT user, password FROM users-- -",
                   "Submit": "Submit"},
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
        # DVWA's vulnerabilities/exec/source/low.php solo procesa el
        # formulario si isset($_POST['Submit']) -- Submit debe ir en el
        # body -- pero lee el comando via $_REQUEST['ip'], que tambien
        # acepta querystring. Apache NUNCA loguea el body de un POST (ver
        # decoder web-accesslog: solo parsea la linea de request "METHOD
        # /path?query HTTP/1.1"), asi que un 'ip' mandado por body es
        # invisible para cualquier regla de Wazuh basada en <url> -- por
        # eso 'ip' va en la querystring y solo 'Submit' en el body.
        #
        # OJO: no alcanza con pasar 'ip' via params= (dict) -- requests
        # url-encodea "/" a "%2F" al armar la querystring desde un dict,
        # y la regla 100004 busca el string LITERAL "/bin/sh" (sin
        # encodear) contra la URL cruda tal como Apache la logueo. Con
        # params= el payload llega a DVWA igual (PHP decodifica %2F sin
        # problema) pero Wazuh nunca ve "/bin/sh" y la regla no dispara.
        # Por eso 'ip' va como string ya armado (url_query_literal), con
        # espacios escapados a %20 pero las barras de /bin/sh sin tocar,
        # para que sobrevivan literales en el access log.
        "path": "/vulnerabilities/exec/",
        "url_query_literal": "ip=127.0.0.1;%20/bin/sh%20-c%20id",
        "params": {"Submit": "Submit"},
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
    # url_query_literal (si existe) se pega tal cual a la URL -- a
    # diferencia de params=, esto NO pasa por el url-encoder de requests,
    # asi que caracteres como "/" llegan literales al access log de Apache
    # (necesario para que las reglas de Wazuh basadas en <url> los vean).
    query_literal = cfg.get("url_query_literal")
    if query_literal:
        url = f"{url}?{query_literal}"
    n_reps = cfg.get("repetir", 1)
    t0 = time.time()
    for _ in range(n_reps):
        try:
            if cfg["method"] == "GET":
                requests.get(url, params=cfg["params"],
                             cookies=CONFIG["dvwa_cookie"],
                             timeout=CONFIG["dvwa_request_timeout_s"])
            else:
                # 'params' (ademas de lo que ya haya en url_query_literal)
                # va en el body del POST.
                requests.post(url, data=cfg["params"],
                              cookies=CONFIG["dvwa_cookie"],
                              timeout=CONFIG["dvwa_request_timeout_s"])
        except requests.RequestException as e:
            # No abortamos: si el ataque parcialmente no llego, se marcara
            # status=fail mas abajo si tampoco aparece en logs.
            print(f"  [warn] request fallo durante disparo: {e}")
    return t0


# modelo-ml-ar.sh emite, en una sola linea de texto (no JSON), tanto mttd
# como mttr una vez que langchain-service respondio:
#   [2026-07-24T03:05:16Z] Resultado: playbook=bloqueo_ip mttd=0.0ms mttr=8769.59ms
# La linea "Alerta recibida:" que la precede trae el src_ip -- se necesita
# para poder revertir el bloqueo real de IP que dispara el playbook
# bloqueo_ip (ver _limpiar_bloqueo_ip).
LINEA_RESULTADO_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\s+Resultado:\s+playbook=(?P<playbook>\S+)\s+"
    r"mttd=(?P<mttd>[\d.]+)ms\s+mttr=(?P<mttr>[\d.]+)ms"
)
LINEA_ALERTA_RECIBIDA_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\s+Alerta recibida:.*\bsrc_ip=(?P<src_ip>\S+)"
)


def _parsear_ts_ar(ts_str):
    """Formato emitido por modelo-ml-ar.sh: '%Y-%m-%dT%H:%M:%SZ' (UTC)."""
    return (datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc).timestamp())


def _leer_lineas_ar_log(debug=False):
    """Lee las ultimas N lineas del log de modelo-ml-ar.sh. Ese archivo vive
    DENTRO del contenedor wazuh-manager, en un volumen Docker nombrado sin
    bind-mount al host (ver CONFIG) -- no hay forma de abrirlo con open(),
    se lee via `docker exec`."""
    cmd = [
        "docker", "exec", CONFIG["wazuh_manager_container"],
        "tail", "-n", str(CONFIG["wazuh_ar_log_tail_lines"]),
        CONFIG["wazuh_ar_log_path"],
    ]
    try:
        resultado = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (subprocess.SubprocessError, OSError) as e:
        if debug:
            print(f"    [debug] fallo al ejecutar '{' '.join(cmd)}': {e}")
        return []

    if resultado.returncode != 0:
        if debug:
            print(f"    [debug] docker exec devolvio codigo {resultado.returncode}: "
                  f"{resultado.stderr.strip()}")
        return []

    lineas = resultado.stdout.splitlines()
    if debug:
        print(f"    [debug] leidas {len(lineas)} lineas de "
              f"{CONFIG['wazuh_manager_container']}:{CONFIG['wazuh_ar_log_path']}")
    return lineas


def _buscar_resultado_ar(t0, ventana_s=60, debug=False):
    """Busca la linea 'Resultado:' mas cercana y posterior a t0, dentro de
    la ventana. mttd y mttr vienen juntos en esa misma linea; el src_ip se
    saca de la linea 'Alerta recibida:' mas cercana que la precede (misma
    invocacion del active-response)."""
    lineas = _leer_lineas_ar_log(debug=debug)
    candidatos = []

    for idx, linea in enumerate(lineas):
        m = LINEA_RESULTADO_RE.search(linea)
        if not m:
            continue
        try:
            ts_epoch = _parsear_ts_ar(m.group("ts"))
        except ValueError:
            if debug:
                print(f"    [debug] timestamp invalido, se descarta: {linea.strip()}")
            continue

        if ts_epoch < t0 - 2:
            continue  # linea vieja, de antes de este disparo
        if ts_epoch > t0 + ventana_s:
            if debug:
                print(f"    [debug] linea fuera de ventana "
                      f"(+{ts_epoch - t0:.1f}s > {ventana_s}s), se descarta: "
                      f"{linea.strip()}")
            continue
        candidatos.append((ts_epoch, idx, m))

    if not candidatos:
        if debug:
            print(f"    [debug] ninguna linea 'Resultado:' matcheo dentro de "
                  f"[t0-2, t0+{ventana_s}]s (t0={t0:.3f})")
        return None, None, None, None

    ts_epoch, idx, m = min(candidatos, key=lambda c: c[0])
    mttd_ms = float(m.group("mttd"))
    mttr_ms = float(m.group("mttr"))
    playbook = m.group("playbook")

    src_ip = None
    for linea_prev in reversed(lineas[:idx]):
        m_alerta = LINEA_ALERTA_RECIBIDA_RE.search(linea_prev)
        if m_alerta:
            src_ip = m_alerta.group("src_ip")
            break

    if debug:
        print(f"    [debug] match: ts={m.group('ts')} playbook={playbook} "
              f"mttd={mttd_ms}ms mttr={mttr_ms}ms src_ip={src_ip}")
    return mttd_ms, mttr_ms, playbook, src_ip


def _limpiar_bloqueo_ip(src_ip, debug=False):
    """Revierte el DROP de iptables que bloqueo-ip-tesis.sh aplica dentro
    del propio contenedor DVWA cuando el playbook es bloqueo_ip.

    Necesario porque el trafico de prueba (este script) y el 'atacante'
    simulado salen de la misma maquina: Docker Desktop en macOS enruta el
    trafico host->contenedor con una IP de NAT (172.29.0.1 / 192.168.65.1)
    que es indistinguible de una IP de atacante real. Sin este cleanup, la
    primera corrida que dispare bloqueo_ip deja bloqueado al propio host y
    todas las corridas siguientes de la tanda fallarian por timeout (no por
    ningun problema del pipeline, sino porque el bloqueo ya aplicado se lo
    impide). En produccion el atacante real tendria una IP distinta a la
    del analista, asi que este auto-unblock no maquilla la metrica: mttr ya
    se capturo con el bloqueo realmente aplicado, esto solo evita que el
    laboratorio se bloquee a si mismo entre corridas.

    El despacho a Tracecat (y por lo tanto la aplicacion real del DROP) es
    asincrono respecto a la linea 'Resultado:' -- mttr se captura cuando
    langchain-service responde, pero Tracecat todavia no termino de llamar
    a la API de Wazuh para ejecutar bloqueo-ip-tesis.sh en el agente DVWA.
    Por eso se hace polling de la regla en vez de un solo intento de borrado
    inmediato (que casi siempre llega demasiado temprano y no encuentra
    nada que borrar)."""
    if not src_ip or src_ip in ("N/A", ""):
        return

    check_cmd = ["docker", "exec", CONFIG["dvwa_container"],
                 "iptables", "-C", "INPUT", "-s", src_ip, "-j", "DROP"]
    delete_cmd = ["docker", "exec", CONFIG["dvwa_container"],
                  "iptables", "-D", "INPUT", "-s", src_ip, "-j", "DROP"]
    max_wait_s = CONFIG["bloqueo_ip_cleanup_wait_s"]
    deadline = time.time() + max_wait_s

    if debug:
        print(f"    [debug] esperando hasta {max_wait_s}s a que Tracecat aplique "
              f"el DROP real para {src_ip} (el despacho es asincrono, llega "
              f"despues de que mttr ya se capturo)")

    while time.time() < deadline:
        try:
            chk = subprocess.run(check_cmd, capture_output=True, text=True, timeout=10)
        except (subprocess.SubprocessError, OSError) as e:
            if debug:
                print(f"    [debug] fallo al chequear regla DROP para {src_ip}: {e}")
            return
        if chk.returncode == 0:
            try:
                subprocess.run(delete_cmd, capture_output=True, text=True, timeout=10)
            except (subprocess.SubprocessError, OSError) as e:
                if debug:
                    print(f"    [debug] fallo al limpiar bloqueo_ip para {src_ip}: {e}")
                return
            if debug:
                print(f"    [debug] regla DROP para {src_ip} removida de "
                      f"{CONFIG['dvwa_container']}")
            return
        time.sleep(1.0)

    if debug:
        print(f"    [debug] no aparecio ninguna regla DROP para {src_ip} en "
              f"{CONFIG['dvwa_container']} dentro de {max_wait_s}s -- puede que "
              f"Tracecat no la haya aplicado todavia, o que TRACECAT_WEBHOOK_URL "
              f"no este configurada")


def leer_resultado_logs(t0, tipo_ataque, timeout_s, poll_interval_s, debug=False):
    """Hace polling sobre el log de modelo-ml-ar.sh (dentro de wazuh-manager)
    hasta encontrar la linea 'Resultado:' de la corrida disparada en t0, o
    hasta agotar timeout_s. Si el playbook resultante fue bloqueo_ip,
    revierte el DROP de iptables para que la siguiente corrida no quede
    bloqueada (ver _limpiar_bloqueo_ip)."""
    deadline = time.time() + timeout_s
    mttd_ms = None
    mttr_ms = None
    playbook = None
    src_ip = None
    intento = 0

    while time.time() < deadline and (mttd_ms is None or mttr_ms is None):
        intento += 1
        if debug:
            print(f"  [debug] intento {intento} (t+{time.time() - t0:.1f}s desde disparo)")
        mttd_ms, mttr_ms, playbook, src_ip = _buscar_resultado_ar(t0, debug=debug)
        if mttd_ms is None or mttr_ms is None:
            time.sleep(poll_interval_s)

    if playbook == "bloqueo_ip" and src_ip:
        if debug:
            print(f"  [debug] playbook=bloqueo_ip detectado, limpiando DROP de {src_ip}")
        _limpiar_bloqueo_ip(src_ip, debug=debug)

    return mttd_ms, mttr_ms


def correr_trial_firma(tipo_ataque, debug=False):
    trial_id = str(uuid.uuid4())[:8]
    t0 = disparar_ataque_dvwa(tipo_ataque)
    mttd_ms, mttr_ms = leer_resultado_logs(
        t0, tipo_ataque, CONFIG["timeout_s"], CONFIG["poll_interval_s"], debug=debug)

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
    ap.add_argument("--debug", action="store_true",
                     help="en cada intento de polling, imprime que archivo/comando "
                          "se esta leyendo, cuantas lineas se parsearon, y por que "
                          "una entrada no matcheo")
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
            fila_result = correr_trial_firma(args.ataque, debug=args.debug)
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
