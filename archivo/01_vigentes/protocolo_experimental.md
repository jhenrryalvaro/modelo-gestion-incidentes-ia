# Protocolo Experimental — Paso 4 (OE4)
## Comparación "con IA" vs "sin IA" — MTTD/MTTR

---

## 1. Tipos de ataque y rutas de prueba

Se mantienen las dos rutas ya validadas en los Pasos 1–3, porque cambiar de instrumento de medición a mitad de tesis invalidaría la comparabilidad con lo ya construido.

| Ruta | Tipos de ataque | Origen | Justificación |
|---|---|---|---|
| **Por firma** (DVWA → Wazuh → LLM) | SQLi, XSS (reflejado), Path Traversal, Command Injection, Fuerza bruta (login) | Ataques activos contra DVWA propio | Cubre OWASP Top 10 web, coherente con "sistemas web" del título de tesis |
| **Por flujo** (CICIDS2017 → modelo-ml → LLM) | PortScan, DDoS, Web Attack (Brute Force, XSS, SQL Injection dentro del propio dataset), Botnet | Filas reales del dataset público | Cubre tráfico de red/infraestructura híbrida, dataset ya usado y citable en la literatura |

Total: **9 tipos de ataque distintos** agrupados en 2 rutas. Esto permite en el Paso 5 hacer tanto un análisis global (con IA vs sin IA, todas las muestras) como un análisis por tipo de ataque (relevante para discutir en qué escenarios la IA aporta más).

**No se agregan tipos de ataque nuevos** en este paso: agregar variantes no probadas en el pipeline de Pasos 1–3 introduciría una fuente de fallos de pipeline (parsers de Wazuh, reglas de detección) que contaminaría la comparación de tiempos, que es lo que aquí se mide — no la cobertura de detección.

---

## 2. Tamaño de muestra (repeticiones)

Regla aplicada: para pruebas no paramétricas (Mann-Whitney U) con tamaño de efecto medio-grande esperado (la literatura de SOAR reporta reducciones de MTTR de 50-90%, es decir efectos grandes), **n≥15 por grupo ya da potencia razonable (~0.8, α=0.05)**; se usa n mayor donde el costo marginal de repetir es bajo.

| Ruta | Condición | n por tipo de ataque | n total por condición |
|---|---|---|---|
| Por firma (DVWA) | Con IA | 20 | 100 (5 tipos × 20) |
| Por firma (DVWA) | Sin IA (semi-simulada) | 15 | 75 (5 tipos × 15) |
| Por flujo (CICIDS2017) | Con IA | 50 | 200 (4 tipos × 50) |
| Por flujo (CICIDS2017) | Sin IA (semi-simulada) | 50 | 200 |

Justificación de la asimetría: la ruta DVWA "sin IA" requiere ejecución manual cronometrada por el propio investigador (costo alto por repetición), por eso n=15 en vez de 20. La ruta CICIDS2017 es barata de repetir en ambas condiciones porque no requiere ataque activo real — se reemplaza al modelo por una regla estática (ver §3) — así que se sube a n=50 para robustecer la prueba estadística.

**Total: ~575 corridas**. Se recomienda ejecutar en bloques (por ejemplo 25 corridas por sesión) con un `sleep` entre corridas para no saturar Wazuh/DVWA y no introducir artefactos de carga que sesguen el MTTD.

---

## 3. Decisión de línea base "sin IA"

### Análisis de las tres opciones

- **Línea base manual real** (el investigador como analista end-to-end): es la más válida externamente, pero no es reproducible con rigor a n=15-50 por tipo de ataque — el cansancio, la familiaridad creciente con el dashboard, y la variabilidad de atención del investigador introducen una fuente de varianza no controlada que compite con el efecto que se quiere medir.
- **Línea base de literatura**: es la más débil para este diseño. Las pruebas t-Student/Mann-Whitney asumen que ambas muestras vienen del **mismo entorno experimental** (mismo Wazuh, mismo DVWA, misma red). Cifras de SOCs de terceros tienen entornos, definiciones de "MTTD" y cargas de trabajo distintas — no son comparables estadísticamente, solo sirven como referencia narrativa en la discusión.
- **Línea base semi-simulada**: mismo flujo hasta la alerta de Wazuh (garantizando que la detección inicial es idéntica en ambas condiciones), con un guion fijo y documentado de respuesta manual, cronometrado de forma consistente. Es reproducible, mantiene el mismo entorno (control de la variable "infraestructura"), y aísla la variable de interés (automatización de análisis + respuesta) sin la variabilidad humana de un analista real completo.

### Decisión

Se adopta la **línea base semi-simulada como fuente principal de datos** para la comparación estadística del Paso 5, por ser la que permite un diseño de dos grupos verdaderamente comparables (misma detección, misma infraestructura, mismo tipo de ataque).

**Como control de validez externa**, se ejecuta adicionalmente una **submuestra de validación con línea base manual real**: 5 corridas por tipo de ataque (45 corridas totales), ejecutadas por el investigador end-to-end sin guion fijo, cronometradas igual. Estas NO entran en la prueba principal Mann-Whitney/t-Student; se reportan aparte en la tesis como evidencia de que el guion semi-simulado no subestima artificialmente los tiempos "sin IA" (se compara la mediana semi-simulada vs la mediana manual-real; si son similares, se refuerza la validez del uso de la semi-simulada como proxy).

La línea base de literatura se usa **solo en la discusión** (capítulo de resultados/discusión), citando 2-3 estudios de MTTD/MTTR en SOCs tradicionales, sin mezclarla con los datos experimentales.

### Guion fijo — condición "sin IA" (semi-simulada)

Pasos idénticos para toda corrida, documentados para que cualquier persona pueda reproducirlos (esto es lo que se automatiza como cronómetro guiado en `baseline_sin_ia.py`):

1. **T0**: se dispara el ataque (mismo mecanismo que en "con IA": mismo request DVWA o misma fila CICIDS2017 inyectada como evento simulado).
2. **T1 (→ MTTD manual)**: el operador revisa el dashboard de Wazuh (recarga manual, sin auto-refresh asistido por IA) hasta identificar la alerta correspondiente. Se marca el instante en que la identifica.
3. **T2**: el operador consulta manualmente la IP/usuario/endpoint involucrado (sin LLM que se lo resuma).
4. **T3**: el operador decide la acción (bloqueo de IP / deshabilitar cuenta / etc.) siguiendo un runbook estático de la organización (documento fijo, sin razonamiento asistido).
5. **T4 (→ MTTR manual)**: el operador ejecuta el bloqueo a mano (por ejemplo `iptables` o el mecanismo de bloqueo equivalente al que ejecuta Tracecat en la condición con IA, para que la acción final sea comparable). Se marca el instante en que el bloqueo queda aplicado.

`mttd_ms = T1 - T0`, `mttr_ms = T4 - T0`. Mismas fórmulas que en la condición "con IA", garantizando comparabilidad directa.

---

## 4. Esquema de datos (ambas condiciones)

```
trial_id, tipo_ataque, condicion, ruta, mttd_ms, mttr_ms, timestamp, status, detalle
```

- `condicion`: `con_ia` | `sin_ia_semi` | `sin_ia_manual` (submuestra de validación)
- `ruta`: `firma` (DVWA) | `flujo` (CICIDS2017)
- `status`: `ok` | `fail` | `timeout` — para poder filtrar corridas incompletas antes del análisis
- `detalle`: texto libre (motivo de fallo, notas del operador)

Las columnas `trial_id, tipo_ataque, condicion, mttd_ms, mttr_ms, timestamp` son las mínimas pedidas; `ruta`, `status`, `detalle` son adiciones necesarias para poder auditar y limpiar el dataset en el paso de validación, y se pueden ignorar/eliminar antes de exportar a los scripts de estadística del Paso 5 si se prefiere el esquema mínimo exacto.

---

## 5. Alineación con las pruebas estadísticas del Paso 5 (referencia, no se ejecuta aquí)

- Comparación principal: `con_ia` vs `sin_ia_semi`, por tipo de ataque y agregada, con Mann-Whitney U (no se asume normalidad a priori; se corre Shapiro-Wilk antes de decidir entre t-Student y Mann-Whitney, tal como indica la metodología).
- Grupos independientes (no pareados): cada corrida "con IA" y cada corrida "sin IA" son eventos distintos, no el mismo evento medido dos veces — por eso Mann-Whitney U (independiente) y no Wilcoxon (pareado).
- La submuestra manual-real se reporta con estadística descriptiva únicamente (mediana, IQR), no con prueba de hipótesis formal, dado su n reducido (5 por tipo).
