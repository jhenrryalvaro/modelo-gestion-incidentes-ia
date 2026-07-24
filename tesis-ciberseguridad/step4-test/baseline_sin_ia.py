#!/usr/bin/env python3
"""
baseline_sin_ia.py
====================
Instrumento de cronometraje guiado para la condicion "sin_ia" (linea base),
en sus dos variantes:

  - sin_ia_semi   : guion fijo documentado (ver protocolo_experimental.md, S3),
                    fuente principal de datos para la prueba estadistica del Paso 5.
  - sin_ia_manual : submuestra de validacion de validez externa (n=5 por tipo),
                    el investigador actua como analista end-to-end sin guion fijo.

No automatiza la respuesta (a proposito: aqui la variable de interes es la
ausencia de automatizacion). Lo que SI automatiza es:
  1) el disparo del ataque (T0), reutilizando el mismo mecanismo que la
     condicion con_ia para que la deteccion inicial sea identica en ambos
     grupos;
  2) la captura de marcas de tiempo via teclado, para que el operador no tenga
     que calcular tiempos a mano ni anotar en otro lado;
  3. la escritura inmediata al CSV con el mismo esquema que run_experiment_con_ia.py.

Uso:
  python baseline_sin_ia.py --condicion sin_ia_semi   --ruta firma --ataque sqli
  python baseline_sin_ia.py --condicion sin_ia_manual --ruta flujo --ataque ddos

El operador presiona ENTER en cada paso indicado por consola; el script mide
los deltas.
"""

import argparse
import csv
import os
import time
import uuid
from datetime import datetime, timezone

# Reutiliza el disparador de ataques DVWA del script "con IA" para que el
# mecanismo de disparo (T0) sea identico en ambas condiciones.
from run_experiment_con_ia import disparar_ataque_dvwa, PAYLOADS_DVWA

CSV_FIELDS = ["trial_id", "tipo_ataque", "condicion", "ruta", "mttd_ms",
              "mttr_ms", "timestamp", "status", "detalle"]

GUION_SEMI = [
    ("T1", "Revisa el dashboard de Wazuh (recarga manual) hasta IDENTIFICAR "
           "la alerta correspondiente a este ataque. Presiona ENTER en el "
           "instante exacto en que la identificas."),
    ("T2", "Consulta manualmente la IP/usuario/endpoint involucrado en la "
           "alerta (sin resumen de LLM). Presiona ENTER al terminar."),
    ("T3", "Decide la accion segun el runbook estatico de la organizacion "
           "(bloqueo de IP / deshabilitar cuenta / etc). Presiona ENTER "
           "cuando hayas decidido."),
    ("T4", "Ejecuta el bloqueo A MANO (ej. iptables/comando equivalente al "
           "que ejecutaria Tracecat). Presiona ENTER en el instante en que "
           "el bloqueo queda aplicado."),
]

GUION_MANUAL = [
    ("T1", "Actua como analista end-to-end: revisa el dashboard, investiga, "
           "decide y ejecuta el bloqueo, SIN guion fijo (a tu criterio como "
           "lo harias en un SOC real). Presiona ENTER cuando identifiques la "
           "alerta (marca de MTTD)."),
    ("T4", "Presiona ENTER en el instante en que el bloqueo queda aplicado "
           "(marca de MTTR)."),
]


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def append_row(path, row):
    existe = os.path.isfile(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        if not existe:
            w.writeheader()
        w.writerow(row)


def correr_trial_manual(tipo_ataque, ruta, condicion):
    trial_id = str(uuid.uuid4())[:8]
    guion = GUION_SEMI if condicion == "sin_ia_semi" else GUION_MANUAL

    print(f"\n=== Trial {trial_id} | ataque={tipo_ataque} | condicion={condicion} ===")
    input("Presiona ENTER para disparar el ataque (T0)... ")

    if ruta == "firma":
        t0 = disparar_ataque_dvwa(tipo_ataque)
    else:
        # Ruta flujo en condicion manual: se simula la inyeccion del evento
        # (ej. reproducir la fila del CICIDS2017 como si fuera trafico real,
        # o notificar al operador que "ahora ocurre" el evento X). t0 se toma
        # como el instante de disparo declarado por el investigador.
        print(f"  [ruta=flujo] Simula ahora el evento '{tipo_ataque}' segun "
              f"el mecanismo definido en tu entorno (replay de paquetes / "
              f"insercion de evento). T0 se toma al presionar ENTER arriba.")
        t0 = time.time()

    marcas = {}
    for clave, instruccion in guion:
        input(f"\n[{clave}] {instruccion}\n>> ")
        marcas[clave] = time.time()

    mttd_ms = round((marcas["T1"] - t0) * 1000, 2)
    mttr_ms = round((marcas["T4"] - t0) * 1000, 2)

    if mttr_ms < mttd_ms:
        status = "fail"
        detalle = "mttr menor que mttd: revisar marcas de tiempo del operador"
    else:
        status = "ok"
        detalle = ""

    return {
        "trial_id": trial_id, "tipo_ataque": tipo_ataque, "condicion": condicion,
        "ruta": ruta, "mttd_ms": mttd_ms, "mttr_ms": mttr_ms,
        "timestamp": now_iso(), "status": status, "detalle": detalle,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--condicion", choices=["sin_ia_semi", "sin_ia_manual"], required=True)
    ap.add_argument("--ruta", choices=["firma", "flujo"], required=True)
    ap.add_argument("--ataque", required=True)
    ap.add_argument("--n", type=int, default=1,
                     help="numero de corridas consecutivas de este tipo (default 1, "
                          "recomendado correr de a una para no perder foco entre trials)")
    ap.add_argument("--output", default="dataset_sin_ia.csv")
    args = ap.parse_args()

    if args.ruta == "firma" and args.ataque not in PAYLOADS_DVWA:
        raise SystemExit(f"Tipo de ataque '{args.ataque}' no definido en PAYLOADS_DVWA "
                          f"(revisar run_experiment_con_ia.py)")

    for i in range(args.n):
        fila = correr_trial_manual(args.ataque, args.ruta, args.condicion)
        append_row(args.output, fila)
        print(f"\n  Trial guardado: mttd_ms={fila['mttd_ms']} mttr_ms={fila['mttr_ms']} "
              f"status={fila['status']}")
        if i < args.n - 1:
            input("\nPresiona ENTER cuando estes listo para el siguiente trial "
                  "(tomate el tiempo que necesites, no se cronometra este descanso)... ")

    print(f"\nListo. Resultados en: {args.output}")


if __name__ == "__main__":
    main()
