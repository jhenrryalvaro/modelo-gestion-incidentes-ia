# Tesis: Modelo de gestión de incidentes de ciberseguridad asistida por IA
## Guía completa de instalación del laboratorio — macOS Intel

---

## Requisitos previos

- Docker Desktop instalado y configurado:
  - RAM: 10 GB
  - CPUs: 4
  - Disco virtual: 60 GB
- Python 3.9+ instalado en el sistema
- API key de Anthropic (producción): https://console.anthropic.com — costo ~$5
- Opcional (desarrollo): API key de Google AI Studio (gratis): https://aistudio.google.com/apikey

---

## Estructura de carpetas

```
~/Documents/MAESTRIA_2026/modelo/         ← carpeta padre
├── config/
│   └── wazuh_indexer_ssl_certs/          ← certificados SSL (generados en Paso 2)
│       ├── root-ca.pem
│       ├── root-ca-manager.pem
│       ├── admin.pem
│       ├── admin-key.pem
│       ├── wazuh.indexer.pem
│       ├── wazuh.indexer-key.pem
│       ├── wazuh.manager.pem
│       ├── wazuh.manager-key.pem
│       ├── wazuh.dashboard.pem
│       └── wazuh.dashboard-key.pem
├── generate-indexer-certs.yml            ← descargado en Paso 2
├── tesis-ciberseguridad/                 ← stack principal
│   ├── docker-compose.yml
│   ├── .env
│   ├── modelo-ml/
│   │   ├── Dockerfile
│   │   ├── requirements.txt
│   │   ├── app/main.py
│   │   └── modelo_output/               ← generado en Paso 1
│   │       ├── modelo_rf_cicids2017.pkl
│   │       ├── scaler.pkl
│   │       ├── feature_cols.json
│   │       ├── cicids2017_limpio.csv
│   │       └── mapeo_clases.csv
│   ├── langchain-service/
│   │   ├── Dockerfile
│   │   ├── requirements.txt
│   │   └── app/main.py
│   └── wazuh/
│       ├── config/
│       │   ├── ossec.conf
│       │   ├── local_rules.xml
│       │   └── wazuh_indexer.yml
│       └── active-response/
│           └── modelo-ml-ar.sh
└── tracecat/                             ← stack Tracecat SOAR
    ├── docker-compose.yml
    └── .env
```

---

## Paso 1 — Entrenar el modelo ML

Ejecutar en la Mac directamente (no en Docker).

```bash
# Activar entorno virtual
python3 -m venv /tmp/tesis-train
source /tmp/tesis-train/bin/activate
pip install pandas numpy scikit-learn matplotlib seaborn joblib

# Descargar dataset CICIDS2017:
# https://www.unb.ca/cic/datasets/ids-2017.html
# → Descargar carpeta "MachineLearningCSV" (~2.8 GB)
# → Colocar los CSVs en la carpeta cicids2017/

# Ejecutar entrenamiento
python3 01_preprocesamiento_cicids2017.py
python3 02_entrenamiento_modelo.py

# Verificar artefactos generados
ls -la modelo_output/
# Debe contener: modelo_rf_cicids2017.pkl, scaler.pkl, feature_cols.json

# Copiar al servicio Docker
cp -r modelo_output/ tesis-ciberseguridad/modelo-ml/modelo_output/
```

---

## Paso 2 — Generar certificados SSL para Wazuh

Ejecutar UNA SOLA VEZ desde la carpeta padre.

```bash
cd ~/Documents/MAESTRIA_2026/modelo

# Descargar generador oficial de Wazuh
curl -sL https://raw.githubusercontent.com/wazuh/wazuh-docker/v4.7.3/single-node/generate-indexer-certs.yml \
  -o generate-indexer-certs.yml

# Crear configuración de nodos
mkdir -p config/wazuh_indexer_ssl_certs

cat > config/certs.yml << 'EOF'
nodes:
  indexer:
    - name: wazuh.indexer
      ip: wazuh.indexer
  server:
    - name: wazuh.manager
      ip: wazuh.manager
  dashboard:
    - name: wazuh.dashboard
      ip: wazuh.dashboard
EOF

# Generar certificados
docker compose -f generate-indexer-certs.yml run --rm generator

# Verificar (deben aparecer 10+ archivos .pem)
ls -la config/wazuh_indexer_ssl_certs/
```

---

## Paso 3 — Configurar variables de entorno

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad
nano .env
```

Contenido del `.env`:

```env
# ── LLM Provider ──────────────────────────────────────────
# Para producción/tesis oficial:
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-tu_key_aqui

# Para desarrollo (si tienes key de Google con billing):
# LLM_PROVIDER=google
# GOOGLE_API_KEY=tu_key_de_aistudio

# ── Wazuh ─────────────────────────────────────────────────
WAZUH_INDEXER_PASSWORD=admin
WAZUH_API_PASSWORD=wazuh
```

---

## Paso 4 — Levantar Wazuh (primera vez)

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad

# 1. Levantar indexer
docker compose up -d wazuh.indexer
echo "Esperando que el indexer inicie..."
sleep 60
docker ps --format "table {{.Names}}\t{{.Status}}"
# Esperar: wazuh-indexer   Up X minutes (healthy)

# 2. Inicializar índice de seguridad (UNA SOLA VEZ)
docker exec wazuh-indexer bash -c "
  export JAVA_HOME=/usr/share/wazuh-indexer/jdk && \
  bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
    -cd /usr/share/wazuh-indexer/opensearch-security/ \
    -nhnv \
    -cacert /usr/share/wazuh-indexer/certs/root-ca.pem \
    -cert /usr/share/wazuh-indexer/certs/admin.pem \
    -key /usr/share/wazuh-indexer/certs/admin-key.pem \
    -p 9200 \
    -h 127.0.0.1
"
# Debe terminar con: Done with success

# 3. Levantar manager
docker compose up -d wazuh.manager
sleep 60
docker ps --format "table {{.Names}}\t{{.Status}}"

# 4. Inicializar archivos requeridos por el manager (UNA SOLA VEZ)
docker exec wazuh-manager bash -c "
  mkdir -p /var/ossec/etc/shared && \
  touch /var/ossec/etc/shared/ar.conf && \
  touch /var/ossec/etc/client.keys && \
  chmod 640 /var/ossec/etc/client.keys && \
  /var/ossec/bin/wazuh-control restart
"
sleep 30
docker ps --format "table {{.Names}}\t{{.Status}}"
# Esperar: wazuh-manager   Up X minutes (healthy)

# 5. Levantar dashboard
docker compose up -d wazuh.dashboard
sleep 90
docker ps --format "table {{.Names}}\t{{.Status}}"
```

---

## Paso 5 — Configurar API en el dashboard de Wazuh

1. Abrir: **https://localhost**
2. Usuario: `admin` / Contraseña: `admin`
3. Ir a **https://localhost/app/wazuh#/manager**
4. Verificar que la API tiene:
   - URL: `https://wazuh.manager`
   - Puerto: `55000`
   - Usuario: `wazuh`
   - Contraseña: `wazuh`
5. Hacer clic en **Check connection**

Si la conexión falla con error 500, ejecutar:

```bash
docker exec wazuh-manager bash -c "touch /var/ossec/etc/client.keys && chmod 640 /var/ossec/etc/client.keys"
```

Luego recargar la página del navegador.

---

## Paso 6 — Levantar modelo ML, LangChain y DVWA

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad

# Primera vez (construye las imágenes Docker ~5 min)
docker compose up -d modelo-ml langchain-service dvwa

# Verificar
docker ps --format "table {{.Names}}\t{{.Status}}"
# Esperar: modelo-ml (healthy), langchain-service (healthy), dvwa (Up)
```

---

## Paso 7 — Levantar Tracecat (SOAR)

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tracecat
docker compose up -d
sleep 30
docker ps --format "table {{.Names}}\t{{.Status}}"
```

Acceder a: **http://localhost:3690**
Registrarse con el email configurado en `TRACECAT__AUTH_SUPERADMIN_EMAIL`.

---

## Paso 8 — Verificar pipeline completo

```bash
# Activar entorno Python
source /tmp/tesis-train/bin/activate
# Si no existe: python3 -m venv /tmp/tesis-train && source /tmp/tesis-train/bin/activate && pip install pandas

cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad

# Test con muestra real de ataque PortScan del dataset
python3 -c "
import pandas as pd, json
df = pd.read_csv('modelo-ml/modelo_output/cicids2017_limpio.csv')
ataque = df[df['label_multiclase'] == 10].head(1)
features = ataque.drop(['label_binaria','label_multiclase'], axis=1).iloc[0].to_dict()
print(json.dumps({'alerta_id': 'TEST-PORTSCAN-001', 'features': features}))
" | curl -X POST http://localhost:8001/pipeline \
  -H "Content-Type: application/json" \
  -d @-
```

Respuesta esperada:
- `etiqueta`: ATAQUE
- `probabilidad_ataque`: ~1.0
- `severidad`: critical
- `analisis`: análisis del LLM en español
- `mttd_ms`: tiempo de detección (< 200ms)
- `mttr_ms`: tiempo total del pipeline

---

## Inicio diario del stack (después de la primera vez)

```bash
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad

# Iniciar Wazuh en orden
docker compose start wazuh.indexer
sleep 30
docker compose start wazuh.manager
sleep 60

# El manager puede quedar unhealthy al reiniciar — ejecutar siempre:
docker exec wazuh-manager bash -c "
  mkdir -p /var/ossec/etc/shared && \
  touch /var/ossec/etc/shared/ar.conf && \
  touch /var/ossec/etc/client.keys && \
  chmod 640 /var/ossec/etc/client.keys && \
  /var/ossec/bin/wazuh-control restart
"
sleep 30

# Iniciar resto del stack
docker compose start wazuh.dashboard modelo-ml langchain-service dvwa

# Iniciar Tracecat
cd ~/Documents/MAESTRIA_2026/modelo/tracecat
docker compose start
```

---

## Detener el stack

```bash
# Stack principal
cd ~/Documents/MAESTRIA_2026/modelo/tesis-ciberseguridad
docker compose stop

# Tracecat
cd ~/Documents/MAESTRIA_2026/modelo/tracecat
docker compose stop
```

---

## Comandos útiles

```bash
# Ver estado de todos los contenedores
docker ps --format "table {{.Names}}\t{{.Status}}"

# Ver logs en tiempo real
docker compose logs -f modelo-ml
docker compose logs -f langchain-service
docker compose logs -f wazuh.manager

# Verificar health del modelo ML
curl http://localhost:8000/health

# Verificar health del LangChain service
curl http://localhost:8001/health

# Ver features que usa el modelo
curl http://localhost:8000/features

# Reiniciar un servicio con nuevas variables de entorno
docker compose up -d --force-recreate langchain-service
```

---

## Solución de problemas frecuentes

**Error: Pool overlaps with other one on this address space**
```bash
# Ver subredes en uso
docker network inspect $(docker network ls -q) \
  --format '{{.Name}}: {{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null | grep -v ": $"
# Cambiar subnet en docker-compose.yml a una libre (ej. 172.30.0.0/24)
```

**Wazuh manager unhealthy después de reiniciar**
```bash
docker exec wazuh-manager bash -c "
  mkdir -p /var/ossec/etc/shared && \
  touch /var/ossec/etc/shared/ar.conf && \
  touch /var/ossec/etc/client.keys && \
  chmod 640 /var/ossec/etc/client.keys && \
  /var/ossec/bin/wazuh-control restart
"
```

**Dashboard Wazuh: 500 - Wazuh Internal Error**
```bash
docker exec wazuh-manager bash -c "touch /var/ossec/etc/client.keys && chmod 640 /var/ossec/etc/client.keys"
# Recargar página del navegador
```

**Wazuh indexer: OpenSearch Security not initialized**
```bash
docker exec wazuh-indexer bash -c "
  export JAVA_HOME=/usr/share/wazuh-indexer/jdk && \
  bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
    -cd /usr/share/wazuh-indexer/opensearch-security/ \
    -nhnv \
    -cacert /usr/share/wazuh-indexer/certs/root-ca.pem \
    -cert /usr/share/wazuh-indexer/certs/admin.pem \
    -key /usr/share/wazuh-indexer/certs/admin-key.pem \
    -p 9200 -h 127.0.0.1
"
```

**LangChain: API key no configurada**
```bash
# Verificar variables en el contenedor
docker exec langchain-service env | grep -E "LLM|GOOGLE|ANTHROPIC"

# Si faltan, editar .env y recrear el contenedor
docker compose up -d --force-recreate langchain-service
```

**Entorno Python /tmp/tesis-train no existe**
```bash
python3 -m venv /tmp/tesis-train
source /tmp/tesis-train/bin/activate
pip install pandas --quiet
```

---

## Notas para la tesis

- **MTTD**: medido en `tiempo_inferencia_ms` del endpoint `/predecir` del modelo ML
- **MTTR**: medido en `mttr_ms` del endpoint `/pipeline` (tiempo total hasta recomendación)
- Tracecat registra timestamps de cada paso del playbook — evidencia adicional de MTTR
- Experimentos oficiales: usar `LLM_PROVIDER=anthropic` (Claude Sonnet 4.6)
- El LLM no se invoca para tráfico BENIGN con alta confianza (optimización de tokens)
- Tipos de ataque en el dataset: ver `modelo-ml/modelo_output/mapeo_clases.csv`



# Ejecutar los contenedores wazuh

```bash
docker compose start wazuh.indexer
sleep 30
docker compose start wazuh.manager
sleep 30
# Si el manager queda unhealthy:
docker exec wazuh-manager bash -c "mkdir -p /var/ossec/etc/shared && touch /var/ossec/etc/shared/ar.conf && touch /var/ossec/etc/client.keys && chmod 640 /var/ossec/etc/client.keys && /var/ossec/bin/wazuh-control restart"
sleep 30
docker compose start wazuh.dashboard
```

To verify the status

```bash
docker ps --format "table {{.Names}}\t{{.Status}}"
```

To start model

```bash
docker compose start modelo-ml langchain-service dvwa
```

To stop model

```bash
docker compose stop modelo-ml langchain-service dvwa
```

To start all stack model

```bash
docker compose start
```

