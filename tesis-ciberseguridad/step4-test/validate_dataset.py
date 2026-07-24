#!/usr/bin/env python3
"""
validate_dataset.py
=====================
Consolida los CSV de con_ia y sin_ia, valida integridad, detecta outliers y
corridas incompletas, y deja un dataset limpio listo para el analisis
estadistico del Paso 5.

Uso:
  python validate_dataset.py --con-ia dataset_con_ia.csv --sin-ia dataset_sin_ia.csv \
      --out dataset_final_limpio.csv --report reporte_validacion.md

Que hace:
  1. Carga y concatena los CSV de entrada (deben tener el esquema comun).
  2. Verifica trial_id unicos (detecta duplicados/reintentos accidentales).
  3. Marca como invalidas las filas con status != 'ok', mttd_ms/mttr_ms nulos,
     o mttr_ms < mttd_ms (inconsistencia logica).
  4. Detecta outliers por grupo (tipo_ataque x condicion) con el metodo IQR
     (1.5x rango intercuartilico), los marca pero NO los elimina automaticamente
     (se listan para revision manual, ya que un outlier real puede ser un
     hallazgo legitimo, ej. un caso de deteccion tardia).
  5. Verifica balance del diseño (conteos por grupo vs lo planificado en el
     protocolo) y avisa si algun grupo quedo por debajo del n objetivo.
  6. Escribe el dataset limpio (solo filas validas) + un reporte en Markdown
     con todo lo anterior para anexar a la tesis como evidencia de curaduria
     de datos.
"""

import argparse
import sys

import numpy as np
import pandas as pd

# n objetivo por grupo, segun protocolo_experimental.md (S2), para chequeo de balance.
N_OBJETIVO = {
    ("firma", "con_ia"): 20,
    ("firma", "sin_ia_semi"): 15,
    ("flujo", "con_ia"): 50,
    ("flujo", "sin_ia_semi"): 50,
    ("firma", "sin_ia_manual"): 5,
    ("flujo", "sin_ia_manual"): 5,
}


def cargar_y_consolidar(paths):
    dfs = []
    for p in paths:
        df = pd.read_csv(p)
        dfs.append(df)
    full = pd.concat(dfs, ignore_index=True)
    return full


def validar_duplicados(df, reporte):
    dup = df[df.duplicated(subset=["trial_id"], keep=False)]
    if len(dup) > 0:
        reporte.append(f"## Duplicados de trial_id\n\n"
                        f"Se encontraron {len(dup)} filas con trial_id duplicado. "
                        f"Se conserva solo la primera ocurrencia.\n")
        reporte.append(dup.to_markdown(index=False))
        df = df.drop_duplicates(subset=["trial_id"], keep="first")
    else:
        reporte.append("## Duplicados de trial_id\n\nNo se encontraron duplicados.\n")
    return df


def marcar_invalidas(df, reporte):
    """Devuelve (df_validas, df_invalidas) segun status/nulos/inconsistencias."""
    razones = []

    cond_status = df["status"] != "ok"
    cond_nulos = df["mttd_ms"].isna() | df["mttr_ms"].isna()
    cond_logica = (df["mttr_ms"] < df["mttd_ms"])

    invalida = cond_status | cond_nulos | cond_logica
    df = df.copy()
    df["motivo_invalidez"] = ""
    df.loc[cond_status, "motivo_invalidez"] += "status!=ok; "
    df.loc[cond_nulos, "motivo_invalidez"] += "mttd/mttr nulo; "
    df.loc[cond_logica, "motivo_invalidez"] += "mttr<mttd; "

    df_invalidas = df[invalida]
    df_validas = df[~invalida].drop(columns=["motivo_invalidez"])

    reporte.append(f"## Corridas invalidas / incompletas\n\n"
                    f"{len(df_invalidas)} de {len(df)} filas descartadas "
                    f"({len(df_invalidas)/len(df)*100:.1f}%).\n")
    if len(df_invalidas) > 0:
        reporte.append(df_invalidas[["trial_id", "tipo_ataque", "condicion",
                                      "ruta", "status", "motivo_invalidez",
                                      "detalle"]].to_markdown(index=False))

    return df_validas, df_invalidas


def detectar_outliers(df, reporte):
    """Metodo IQR por grupo (tipo_ataque x condicion), sobre mttr_ms.
    Solo reporta, no elimina."""
    reporte.append("## Outliers detectados (metodo IQR, 1.5x rango intercuartilico)\n\n"
                    "Se listan para revision manual; no se eliminan automaticamente.\n")

    outlier_ids = []
    for (tipo, cond), grupo in df.groupby(["tipo_ataque", "condicion"]):
        if len(grupo) < 4:
            continue  # IQR poco confiable con muestras muy chicas
        q1 = grupo["mttr_ms"].quantile(0.25)
        q3 = grupo["mttr_ms"].quantile(0.75)
        iqr = q3 - q1
        lo, hi = q1 - 1.5 * iqr, q3 + 1.5 * iqr
        outliers = grupo[(grupo["mttr_ms"] < lo) | (grupo["mttr_ms"] > hi)]
        if len(outliers) > 0:
            reporte.append(f"\n**{tipo} / {cond}** (rango normal: {lo:.1f} - {hi:.1f} ms):\n")
            reporte.append(outliers[["trial_id", "mttd_ms", "mttr_ms"]].to_markdown(index=False))
            outlier_ids.extend(outliers["trial_id"].tolist())

    if not outlier_ids:
        reporte.append("\nNo se detectaron outliers segun el criterio IQR.\n")

    return outlier_ids


def verificar_balance(df, reporte):
    reporte.append("## Balance del diseño (conteos vs n objetivo)\n\n")
    conteos = df.groupby(["ruta", "condicion"]).size()
    filas = []
    for (ruta, cond), objetivo in N_OBJETIVO.items():
        actual = conteos.get((ruta, cond), 0)
        estado = "OK" if actual >= objetivo else "FALTAN"
        filas.append({"ruta": ruta, "condicion": cond,
                       "n_actual": actual, "n_objetivo": objetivo, "estado": estado})
    tabla = pd.DataFrame(filas)
    reporte.append(tabla.to_markdown(index=False))
    faltantes = tabla[tabla["estado"] == "FALTAN"]
    if len(faltantes) > 0:
        reporte.append(f"\n**Atencion:** {len(faltantes)} grupo(s) por debajo del n "
                        f"objetivo. Repetir corridas antes de pasar al Paso 5.\n")
    return tabla


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--con-ia", required=True, help="CSV de la condicion con_ia")
    ap.add_argument("--sin-ia", required=True, help="CSV de la condicion sin_ia (semi + manual)")
    ap.add_argument("--out", default="dataset_final_limpio.csv")
    ap.add_argument("--report", default="reporte_validacion.md")
    args = ap.parse_args()

    reporte = ["# Reporte de validacion y limpieza — Paso 4 (OE4)\n"]

    df = cargar_y_consolidar([args.con_ia, args.sin_ia])
    reporte.append(f"Filas cargadas (crudo, antes de validar): {len(df)}\n")

    df = validar_duplicados(df, reporte)
    df_validas, df_invalidas = marcar_invalidas(df, reporte)
    outlier_ids = detectar_outliers(df_validas, reporte)
    tabla_balance = verificar_balance(df_validas, reporte)

    df_validas.to_csv(args.out, index=False)

    with open(args.report, "w", encoding="utf-8") as f:
        f.write("\n".join(reporte))

    print(f"Dataset limpio: {args.out}  ({len(df_validas)} filas validas)")
    print(f"Reporte de validacion: {args.report}")
    print(f"Outliers marcados para revision manual: {len(outlier_ids)}")
    if (tabla_balance["estado"] == "FALTAN").any():
        print("ATENCION: hay grupos por debajo del n objetivo. Ver reporte.")
        sys.exit(1)


if __name__ == "__main__":
    main()
