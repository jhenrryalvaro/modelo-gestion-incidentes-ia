#!/usr/bin/env python3
"""
analisis_hipotesis.py
=======================
Comprobacion de hipotesis (Capitulo IV, 4.2.1): compara MTTD/MTTR de la
condicion con_ia vs sin_ia_semi, por tipo de ataque, usando Mann-Whitney U
(prueba no parametrica, ya definida como la principal en protocolo_experimental.md
dado el tamano de muestra chico y sin garantia de normalidad).

Reporta: estadistica descriptiva, prueba de normalidad (Shapiro-Wilk, solo
como diagnostico -- Mann-Whitney no la requiere), Mann-Whitney U de dos colas,
tamano del efecto (r biserial por rangos), y reduccion porcentual de medianas.
Aplica correccion de Bonferroni sobre el total de pruebas (10: 4 tipos x 2
metricas + 1 agregado x 2 metricas) para el umbral de significancia ajustado.
"""

import csv
import statistics as st
from scipy import stats

CON_IA_CSV = "dataset_con_ia_local_20260802.csv"
SIN_IA_CSV = "dataset_sin_ia.csv"
TIPOS = ["sqli", "cmdi", "xss", "traversal"]
ALPHA = 0.05


def cargar(path, condicion_esperada=None):
    rows = list(csv.DictReader(open(path)))
    rows = [r for r in rows if r["status"] == "ok"]
    return rows


def valores(rows, tipo, metrica):
    return [float(r[metrica]) for r in rows if r["tipo_ataque"] == tipo]


def descriptivos(vals):
    return {
        "n": len(vals),
        "media": st.mean(vals),
        "mediana": st.median(vals),
        "std": st.stdev(vals) if len(vals) > 1 else 0.0,
        "min": min(vals),
        "max": max(vals),
    }


def mann_whitney(con_ia_vals, sin_ia_vals):
    """H1: con_ia < sin_ia (la IA reduce el tiempo). One-sided 'less'."""
    u_stat, p_two = stats.mannwhitneyu(con_ia_vals, sin_ia_vals, alternative="two-sided")
    _, p_one = stats.mannwhitneyu(con_ia_vals, sin_ia_vals, alternative="less")
    n1, n2 = len(con_ia_vals), len(sin_ia_vals)
    # Tamano del efecto: correlacion biserial por rangos (r = 1 - 2U/(n1*n2))
    r_biserial = 1 - (2 * u_stat) / (n1 * n2)
    return {
        "U": u_stat, "p_two_sided": p_two, "p_one_sided_less": p_one,
        "r_biserial": r_biserial, "n1": n1, "n2": n2,
    }


def shapiro(vals):
    if len(vals) < 3:
        return None
    try:
        stat, p = stats.shapiro(vals)
        return {"stat": stat, "p": p}
    except Exception:
        return None


def reduccion_pct(mediana_sin_ia, mediana_con_ia):
    return (mediana_sin_ia - mediana_con_ia) / mediana_sin_ia * 100


def main():
    con_ia = cargar(CON_IA_CSV)
    sin_ia = cargar(SIN_IA_CSV)

    n_pruebas_total = (len(TIPOS) + 1) * 2  # 4 tipos + 1 agregado, x 2 metricas (mttd, mttr)
    alpha_bonferroni = ALPHA / n_pruebas_total

    print("=" * 78)
    print("COMPROBACION DE HIPOTESIS -- con_ia vs sin_ia_semi (Mann-Whitney U)")
    print("=" * 78)
    print(f"Alpha nominal: {ALPHA} | Pruebas totales: {n_pruebas_total} | "
          f"Alpha ajustado (Bonferroni): {alpha_bonferroni:.5f}")
    print()

    resultados = {}

    for metrica, etiqueta in [("mttd_ms", "MTTD"), ("mttr_ms", "MTTR")]:
        print(f"\n{'#' * 78}")
        print(f"# {etiqueta}")
        print(f"{'#' * 78}")

        agregados_con_ia, agregados_sin_ia = [], []

        for tipo in TIPOS:
            v_con = valores(con_ia, tipo, metrica)
            v_sin = valores(sin_ia, tipo, metrica)
            agregados_con_ia.extend(v_con)
            agregados_sin_ia.extend(v_sin)

            d_con = descriptivos(v_con)
            d_sin = descriptivos(v_sin)
            mw = mann_whitney(v_con, v_sin)
            sh_con = shapiro(v_con)
            sh_sin = shapiro(v_sin)
            reduccion = reduccion_pct(d_sin["mediana"], d_con["mediana"])

            sig = "SI" if mw["p_two_sided"] < alpha_bonferroni else (
                  "si (nominal, no tras Bonferroni)" if mw["p_two_sided"] < ALPHA else "NO")

            print(f"\n--- {tipo} | {etiqueta} ---")
            print(f"  con_ia:  n={d_con['n']:2d}  mediana={d_con['mediana']:>10.2f}  "
                  f"media={d_con['media']:>10.2f}  std={d_con['std']:>9.2f}  "
                  f"[{d_con['min']:.2f} - {d_con['max']:.2f}]")
            print(f"  sin_ia:  n={d_sin['n']:2d}  mediana={d_sin['mediana']:>10.2f}  "
                  f"media={d_sin['media']:>10.2f}  std={d_sin['std']:>9.2f}  "
                  f"[{d_sin['min']:.2f} - {d_sin['max']:.2f}]")
            print(f"  Shapiro-Wilk (normalidad) con_ia: "
                  f"{'p=%.4f' % sh_con['p'] if sh_con else 'n/a'}  | "
                  f"sin_ia: {'p=%.4f' % sh_sin['p'] if sh_sin else 'n/a'}")
            print(f"  Mann-Whitney U={mw['U']:.1f}  p(dos colas)={mw['p_two_sided']:.6f}  "
                  f"p(una cola, con_ia<sin_ia)={mw['p_one_sided_less']:.6f}")
            print(f"  Tamano del efecto (r biserial por rangos) = {mw['r_biserial']:.3f}")
            print(f"  Reduccion de mediana: {reduccion:.1f}%")
            print(f"  Significativo (alpha={ALPHA}): {sig}")

            resultados[(tipo, metrica)] = {
                "con_ia": d_con, "sin_ia": d_sin, "mw": mw, "reduccion_pct": reduccion,
            }

        # Agregado (todos los tipos pooled)
        d_con_agg = descriptivos(agregados_con_ia)
        d_sin_agg = descriptivos(agregados_sin_ia)
        mw_agg = mann_whitney(agregados_con_ia, agregados_sin_ia)
        reduccion_agg = reduccion_pct(d_sin_agg["mediana"], d_con_agg["mediana"])
        sig_agg = "SI" if mw_agg["p_two_sided"] < alpha_bonferroni else (
                  "si (nominal, no tras Bonferroni)" if mw_agg["p_two_sided"] < ALPHA else "NO")

        print(f"\n--- AGREGADO (todos los tipos) | {etiqueta} ---")
        print(f"  con_ia:  n={d_con_agg['n']:2d}  mediana={d_con_agg['mediana']:>10.2f}  "
              f"media={d_con_agg['media']:>10.2f}")
        print(f"  sin_ia:  n={d_sin_agg['n']:2d}  mediana={d_sin_agg['mediana']:>10.2f}  "
              f"media={d_sin_agg['media']:>10.2f}")
        print(f"  Mann-Whitney U={mw_agg['U']:.1f}  p(dos colas)={mw_agg['p_two_sided']:.6f}")
        print(f"  Tamano del efecto (r biserial) = {mw_agg['r_biserial']:.3f}")
        print(f"  Reduccion de mediana: {reduccion_agg:.1f}%")
        print(f"  Significativo (alpha={ALPHA}): {sig_agg}")

        resultados[("AGREGADO", metrica)] = {
            "con_ia": d_con_agg, "sin_ia": d_sin_agg, "mw": mw_agg,
            "reduccion_pct": reduccion_agg,
        }

    return resultados


if __name__ == "__main__":
    main()
