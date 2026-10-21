# Reporte consolidado — Capítulo IV (Marco Práctico)

Generado: 2026-08-02/03, actualizado 2026-08-03 con la comprobación de hipótesis completa.
Fuente: sesión de verificación y recolección de datos en el laboratorio `tesis-ciberseguridad`.
Este documento consolida todo lo verificado en vivo contra el stack real, incluyendo el análisis
estadístico completo (§6) — listo para redactar 4.1 (Metodología) y 4.2 (Validación de
resultados / Comprobación de la Hipótesis) en prosa final.

---

## 1. Estado del stack (4.1 — Metodología de desarrollo de la solución)

Verificado en vivo el 2026-08-02/03, `docker compose ps` / health checks:

| Servicio | Estado | Puerto |
|---|---|---|
| wazuh-indexer | healthy | 9200 (interno) |
| wazuh-manager | healthy | 1514-1515, 55000 |
| wazuh-dashboard | up | 443 |
| modelo-ml | healthy | 8000 |
| langchain-service | healthy | 8001 |
| dvwa (local) | up | 8080 |

```
GET /health (modelo-ml)          -> {"status":"ok","model_loaded":true}
GET /health (langchain-service)  -> {"status":"ok"}
```

### Arquitectura multi-agente (nuevo — extensión de esta sesión)

El script `step4-test/run_experiment_con_ia.py` se extendió con un flag `--target
{local,gcp,azure}` para atacar tres instancias DVWA independientes, todas registradas como
agentes Wazuh y verificadas **Active** simultáneamente:

| Target | Agente Wazuh | Alcance |
|---|---|---|
| local | dvwa-local (Docker, red `tesis-network`) | contenedor Docker local |
| gcp | dvwa-gcp-new (VM GCP, Tailscale) | VM GCP con DVWA en Docker |
| azure | vm-metasploitable (VM Azure, Tailscale) | VM Azure con DVWA en Docker |

**Todos los agentes corren sobre TCP/1514** (no UDP) — se descubrió y corrigió un problema de
ruta asimétrica UDP a través de un relay de Tailscale + NAT de Docker Desktop, que impedía que
GCP y Azure completaran el handshake con el manager. El manager (`wazuh/config/ossec.conf`)
ahora acepta `tcp,udp`; cada agente remoto tiene `<protocol>tcp</protocol>`.

Verificación en cualquier momento sin el dashboard:
```
docker exec wazuh-manager /var/ossec/bin/agent_control -l
```

---

## 2. Resultados del entrenamiento del modelo Random Forest (OE4 — ruta ML)

Fuente: `entrenamiento/modelo_output/comparativa_modelos.csv` y `graficas_evaluacion.png`.
Target binario (`label_binaria`: 0=BENIGN, 1=ATAQUE), test set 20% de CICIDS2017.

### Tabla comparativa de modelos

| Modelo | Precisión | Exhaustividad (Recall) | F1-Score | AUC-ROC |
|---|---|---|---|---|
| **Random Forest** | 0.9955 | 0.9951 | 0.9953 | 0.9999 |
| Decision Tree | 0.9934 | 0.9976 | 0.9955 | 0.9987 |
| Logistic Regression | 0.7346 | 0.9724 | 0.8369 | 0.9871 |

### Matriz de confusión — Random Forest (test set)

| | Predicho: BENIGN | Predicho: ATAQUE |
|---|---|---|
| **Real: BENIGN** | 83,035 | 76 |
| **Real: ATAQUE** | 83 | 16,806 |

Falsos positivos: 76. Falsos negativos: 83. Sobre ~100,000 muestras de test.

### Top features por importancia (Random Forest)

1. Bwd Packet Length Std (0.0712)
2. Average Packet Size (0.0629)
3. Packet Length Variance (0.0629)
4. Packet Length Mean (0.0569)
5. Packet Length Std (0.0478)

---

## 3. Verificación de reglas Wazuh (ruta por firma — DVWA)

Cada tipo de ataque fue verificado en vivo contra la instancia local (`--n 1 --debug`),
confirmando que dispara la regla Wazuh **correcta** (no una regla adyacente por error, que fue
un problema real encontrado y corregido en sesiones anteriores para sqli/cmdi).

| Tipo de ataque | Regla Wazuh | Descripción de la regla | Estado |
|---|---|---|---|
| `sqli` | 100001 (nivel 10) | Posible SQL Injection | ✅ Verificado |
| `cmdi` | 100004 (nivel 12) | Posible Command Injection | ✅ Verificado |
| `xss` | 100002 (nivel 8) | Posible Cross-Site Scripting | ✅ Verificado (2026-08-02) |
| `traversal` | 100003 (nivel 9) | Posible Path Traversal / LFI | ✅ Verificado (2026-08-02), requirió fix |
| `bruteforce` | 100006 (nivel 10) | Posible fuerza bruta al login | ❌ Regla no dispara (ver §6) |

### Fixes aplicados a payloads de prueba (2026-08-02)

- **traversal**: la librería `requests` codifica `/` a `%2F` al construir la query string desde
  un dict (`params=`), y la regla 100003 busca el patrón literal `../` o `etc/passwd` sin
  codificar contra la URL cruda del log de Apache. El payload llegaba a DVWA igual (PHP
  decodifica sin problema, HTTP 200), pero Wazuh nunca veía el patrón y el trial siempre daba
  timeout. Corregido construyendo la query string a mano (mismo patrón ya usado para `cmdi`).

---

## 4. Dataset "con IA" — ruta por firma, target local (2026-08-02/03)

Archivo: `dataset_con_ia_local_20260802.csv`. **80 corridas, 100% exitosas (status=ok)**, cero
timeouts, cero contaminación por tráfico externo (ver salvaguarda §5).

### Estadísticas por tipo de ataque (todas en milisegundos)

| Tipo | n | MTTD medio | MTTD mediana | MTTD σ | MTTR medio | MTTR mediana | MTTR σ |
|---|---|---|---|---|---|---|---|
| sqli | 20 | 81.12 | 72.16 | 34.58 | 8757.66 | 8640.23 | 1651.61 |
| cmdi | 20 | 69.59 | 66.09 | 14.23 | 8011.61 | 7855.52 | 696.11 |
| xss | 20 | 65.72 | 65.58 | 8.20 | 8406.51 | 8459.88 | 504.73 |
| traversal | 20 | 73.08 | 70.06 | 11.61 | 8542.89 | 8188.77 | 1446.12 |
| **Total** | **80** | **72.38** | **68.16** | — | **8429.67** | **8259.58** | — |

### Distribución de playbooks sugeridos por el LLM (sobre el total de corridas del día,
incluye las de sanity-check)

| Playbook | Frecuencia |
|---|---|
| monitoreo_extendido | 34 |
| ninguno | 19 |
| bloqueo_ip | 16 |
| aislamiento_host | 16 |

(Nota: la variabilidad del playbook para el mismo tipo de ataque repetido es esperable — el LLM
no es determinista; puede ser un punto de discusión en el capítulo.)

---

## 5. Dataset "sin IA" — línea base semi-simulada (2026-08-03)

Archivo: `dataset_sin_ia.csv`. Generado con `baseline_sin_ia.py --condicion sin_ia_semi --ruta
firma`, cronometrado manualmente por el investigador (guion fijo T1-T4: identificar alerta,
investigar IP/endpoint, decidir acción según runbook estático, ejecutar bloqueo a mano).

### n por tipo de ataque (reducido respecto al protocolo original por restricción de tiempo)

| Tipo | n ejecutado | n del protocolo original |
|---|---|---|
| sqli | 15 | 15 |
| cmdi | 8 | 15 |
| xss | 8 | 15 |
| traversal | 8 | 15 |
| **Total** | **39** | 60 |

`sqli` se corrió primero, antes de decidir reducir el n para los tipos restantes dado el tiempo
disponible — de ahí la asimetría. n desigual entre tipos no invalida Mann-Whitney (se compara
por tipo, no se agrupa entre tipos con distinto n salvo en el agregado, que sí lo permite).

### Desviaciones metodológicas respecto al protocolo original (declarar explícitamente)

1. **Sustitución del dashboard de Wazuh por el log de active-response**: el protocolo asumía que
   el investigador identifica la alerta (T1) revisando el dashboard web de Wazuh. Se descubrió
   que el dashboard nunca muestra alertas (ver §8, limitación de Filebeat) — el investigador
   identificó la alerta en su lugar monitoreando en vivo
   `docker exec wazuh-manager tail -f /var/ossec/logs/active-response/modelo-ml-ar.log` en una
   terminal separada. Sigue siendo inspección manual sin resumen de IA (preserva la variable de
   interés del experimento), solo cambia la interfaz.
2. **Limpieza obligatoria entre corridas**: se descubrió que el propio tráfico de prueba del
   investigador llega a DVWA con la IP de NAT de Docker Desktop (`192.168.65.1`), la misma que
   la propia app bloquea en T4 (y que Tracecat bloquea automáticamente en paralelo, porque el
   pipeline con IA sigue corriendo en vivo durante los trials sin IA). Sin limpiar esa regla
   entre corridas, el investigador queda auto-bloqueado de su propio DVWA. Se agregó
   `docker exec dvwa iptables -D INPUT -s 192.168.65.1 -j DROP` como paso obligatorio (no
   cronometrado) entre cada trial. Esto es un artefacto de la topología de red del laboratorio
   (NAT local), no ocurriría contra un atacante real con IP propia en un despliegue de
   producción — vale la pena una nota al pie.
3. **3 corridas descartadas**: durante la sesión, 3 trials de `sqli` quedaron con tiempos sin
   sentido (el ataque nunca llegó a DVWA porque el bloqueo de IP mencionado arriba ya estaba
   activo) — se identificaron cruzando el timestamp de cada fila contra el log de acceso de
   Apache (que no tuvo ninguna request nueva en esa ventana) y se eliminaron del CSV antes del
   análisis.

---

## 6. Comprobación de Hipótesis — Mann-Whitney U (con_ia vs sin_ia_semi)

Análisis: `analisis_hipotesis.py`. Prueba no paramétrica de dos colas (ya definida como principal
en `protocolo_experimental.md` dado el tamaño de muestra chico, sin garantía de normalidad —
confirmado abajo con Shapiro-Wilk). Se aplica corrección de Bonferroni sobre 10 pruebas totales
(4 tipos × 2 métricas + 1 agregado × 2 métricas): **α ajustado = 0.005**.

### Resultado principal

**Separación completa en las 10 comparaciones** (U=0 en todos los casos): cada valor individual
de `con_ia` fue menor que cada valor individual de `sin_ia`, sin una sola excepción. Tamaño del
efecto máximo posible (r biserial por rangos = 1.000) en los 10 casos. Todos los resultados
significativos incluso tras la corrección de Bonferroni (p ≈ 0.000001, muy por debajo de 0.005).

### MTTD (tiempo medio de detección)

| Tipo | con_ia (mediana, ms) | sin_ia (mediana, ms) | Reducción | p (dos colas) |
|---|---|---|---|---|
| sqli | 72.16 | 51,797.27 | 99.9% | <0.000001 |
| cmdi | 66.09 | 51,902.18 | 99.9% | <0.000001 |
| xss | 65.58 | 54,914.01 | 99.9% | <0.000001 |
| traversal | 70.06 | 61,132.16 | 99.9% | <0.000001 |
| **Agregado** | **68.16** | **54,461.51** | **99.9%** | **<0.000001** |

### MTTR (tiempo medio de respuesta)

| Tipo | con_ia (mediana, ms) | sin_ia (mediana, ms) | Reducción | p (dos colas) |
|---|---|---|---|---|
| sqli | 8,640.23 | 141,122.23 | 93.9% | <0.000001 |
| cmdi | 7,855.52 | 139,037.58 | 94.4% | <0.000001 |
| xss | 8,459.88 | 157,164.20 | 94.6% | <0.000001 |
| traversal | 8,188.77 | 141,844.77 | 94.2% | <0.000001 |
| **Agregado** | **8,259.58** | **143,885.99** | **94.3%** | **<0.000001** |

### Diagnóstico de normalidad (Shapiro-Wilk, justifica el uso de Mann-Whitney sobre t-Student)

Varias distribuciones `con_ia` rechazan normalidad (p<0.05): sqli MTTD (p=0.0000), cmdi MTTD
(p=0.0000), traversal MTTD (p=0.0471), sqli MTTR (p=0.0001), traversal MTTR (p=0.0002). Un
t-Student hubiera sido metodológicamente cuestionable para estos casos — confirma que Mann-Whitney
era la elección correcta ya definida en el protocolo.

### Interpretación (para 4.2.1) y advertencia metodológica honesta

La hipótesis de que la asistencia por IA reduce significativamente el MTTD y el MTTR frente a la
respuesta manual **se confirma con evidencia estadística robusta** para los 4 tipos de ataque
evaluados. En términos prácticos: la detección pasó de decenas de segundos (mediana ~52-61 mil
ms manual) a milisegundos (~65-72 ms con IA); la respuesta completa pasó de ~2.3-2.6 minutos
manuales a ~8-8.7 segundos con IA.

**Advertencia que debe ir en el capítulo, no ocultarse**: con n tan chico (n=8 para 3 de los 4
tipos), un resultado de separación perfecta (U=0) es consistente con un efecto real y grande,
pero el intervalo de confianza del tamaño del efecto es amplio dado el n — no debe presentarse
con la misma certeza que tendría un n=100. La magnitud del efecto observado (2-3 órdenes de
magnitud de diferencia) es lo que permite que incluso un n chico alcance significancia robusta,
pero replicar con mayor n fortalecería la conclusión para la defensa final.

---

## 7. Salvaguarda de integridad de datos (hallazgo + fix, 2026-08-02)

Durante las pruebas se detectó tráfico real de un bot de escaneo automatizado de internet
(user-agent `libredtail-http`) contra la VM de GCP (IP pública expuesta), intentando RCE
conocidos (CVE-2017-9841 PHPUnit eval-stdin, CVE-2024-4577 PHP CGI args-injection, ThinkPHP RCE,
etc.). Ninguno tuvo éxito (DVWA no tiene esos endpoints), pero el pipeline sí lo detectó y
bloqueó automáticamente vía `bloqueo_ip` — validación real, no sintética, de que el sistema
responde a amenazas genuinas.

**Riesgo metodológico identificado**: el script correlaciona resultados por ventana de tiempo
después de disparar el payload, no por IP — un escaneo externo que cayera dentro de esa ventana
se atribuiría incorrectamente al trial. **Corregido**: `_buscar_resultado_ar()` ahora descarta
cualquier resultado cuyo `src_ip` no pertenezca a una lista de IPs de tráfico propio conocidas
(NAT de Docker Desktop / IP Tailscale del investigador), buscando el siguiente candidato válido
dentro de la ventana en su lugar.

**Pendiente (aceptado como riesgo por el investigador dado el plazo de entrega)**: restringir el
firewall de GCP para que el puerto 80 no sea público (solo Tailscale) — mitigaría la exposición
en origen, no solo en el análisis de datos.

---

## 8. Limitaciones conocidas (para declarar explícitamente en el capítulo)

1. **`bruteforce` no funcional**: la regla Wazuh 100006 usa una condición de correlación
   (`if_matched_group web`, `frequency=8`, `timeframe=60`) que no dispara ni con 10 repeticiones
   del payload ni con espaciado entre requests — indica un problema en la regla misma (grupo de
   correlación demasiado amplio o mal diseñado), no en el payload de prueba. Requiere editar
   `wazuh/config/local_rules.xml`. No corregido, deprioridad post-entrega.
2. **Dashboard de Wazuh no funcional (Filebeat atascado)**: el índice `wazuh-alerts-*` nunca se
   crea en el indexer. Diagnóstico: el harvester de Filebeat sobre `alerts.json` queda con
   `offset:0` permanentemente (confirmado en el registro de Filebeat), incluso tras reiniciar el
   proceso y el contenedor completo del manager. Parece un problema de compatibilidad
   Filebeat/filesystem overlay de Docker Desktop en macOS. **No se corrigió** — se usó el log de
   active-response como sustituto funcional para la recolección de datos (ver §5, desviación
   metodológica #1). Importante corregir antes de cualquier despliegue real en una organización,
   ya que ahí sí se depende del dashboard para operación normal del SOC.
3. **Ruta "por flujo" (CICIDS2017 → modelo-ml) no probada en esta ronda** — solo se trabajó la
   ruta "por firma" (DVWA → Wazuh → LLM).
4. **Alcance de esta entrega limitado a target=local**: aunque GCP y Azure están verificados
   funcionando end-to-end (con al menos `sqli` probado en vivo en ambos), los batches completos
   de con_ia solo se corrieron contra local, y sin_ia solo se corrió contra local. Los otros dos
   targets quedan como extensión natural post-entrega.
5. **`bloqueo_ip` no es target-aware**: el playbook de bloqueo de IP real (vía Tracecat) siempre
   aplica el `iptables DROP` en el contenedor DVWA local, sin importar qué agente (local/gcp/
   azure) generó la alerta — limitación conocida de la implementación del Paso 3, no afecta la
   validez de mttd/mttr (se capturan antes del despacho a Tracecat) pero sí implica que el bloqueo
   real solo se demuestra en el escenario local. Es también la causa del auto-bloqueo descrito en
   §5.
6. **GCP sigue con el puerto 80 expuesto públicamente** — riesgo aceptado explícitamente por el
   investigador dado el plazo de entrega, no corregido en esta ronda.
7. **n reducido en la condición sin_ia** para 3 de los 4 tipos de ataque (n=8 en vez de 15) por
   restricción de tiempo — ver §5 y la advertencia metodológica en §6.

---

## 9. Próximos pasos

**Para esta entrega (completado)**:
1. ~~Ejecutar `baseline_sin_ia.py` para los 4 tipos de ataque~~ — hecho 2026-08-03.
2. ~~Correr Mann-Whitney U por tipo de ataque y agregado~~ — hecho, ver §6.
3. Redactar 4.2.1 con estos resultados (pendiente, texto de prosa — este reporte da los datos y
   la interpretación, falta el redactado final del capítulo).

**Post-entrega**:
4. Corregir Filebeat de raíz (§8.2) — importante para que el modelo sea evaluable en despliegues
   reales de empresas, no solo en este laboratorio.
5. Arreglar la regla 100006 (bruteforce).
6. Extender los batches (con_ia y sin_ia) a los targets GCP/Azure.
7. Correr la ruta "por flujo" (CICIDS2017).
8. Restringir el firewall de GCP a Tailscale-only.
9. Considerar ampliar el n de sin_ia (especialmente cmdi/xss/traversal) si se dispone de más
   tiempo antes de la defensa final, para fortalecer la robustez estadística más allá de lo
   estrictamente necesario para significancia.
