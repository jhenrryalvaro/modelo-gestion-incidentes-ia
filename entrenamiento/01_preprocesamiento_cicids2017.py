"""
TESIS: Modelo de gestión de incidentes de ciberseguridad asistida por IA
ETAPA 1 y 2: Descarga, exploración y preprocesamiento de CICIDS2017
Autor: estudiante maestría ciberseguridad
Entorno: CPU laptop, Python 3.9+
"""

# ─────────────────────────────────────────────
# INSTALACIÓN (ejecutar una sola vez en terminal)
# pip install pandas numpy scikit-learn matplotlib seaborn joblib
# ─────────────────────────────────────────────

import pandas as pd
import numpy as np
import os
import warnings
warnings.filterwarnings('ignore')

# ─────────────────────────────────────────────
# PASO 1: DESCARGAR CICIDS2017
# ─────────────────────────────────────────────
# El dataset está disponible gratuitamente en:
# https://www.unb.ca/cic/datasets/ids-2017.html
#
# Archivos a descargar (carpeta MachineLearningCSV):
#   - Monday-WorkingHours.pcap_ISCX.csv       (tráfico normal)
#   - Tuesday-WorkingHours.pcap_ISCX.csv      (FTP-Patator, SSH-Patator)
#   - Wednesday-WorkingHours.pcap_ISCX.csv    (DoS, Heartbleed)
#   - Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv  (Web Attacks)
#   - Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
#   - Friday-WorkingHours-Morning.pcap_ISCX.csv  (PortScan)
#   - Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
#   - Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
#
# IMPORTANTE: Coloca todos los CSV en una carpeta llamada 'cicids2017/'
# en el mismo directorio que este script.

DATA_DIR = "cicids2017/"   # <-- ajusta esta ruta si es necesario
OUTPUT_DIR = "modelo_output/"
os.makedirs(OUTPUT_DIR, exist_ok=True)


# ─────────────────────────────────────────────
# PASO 2: CARGAR Y UNIR TODOS LOS ARCHIVOS CSV
# ─────────────────────────────────────────────
print("=" * 60)
print("CARGANDO DATASET CICIDS2017...")
print("=" * 60)

archivos = [f for f in os.listdir(DATA_DIR) if f.endswith('.csv')]
print(f"Archivos encontrados: {len(archivos)}")

dataframes = []
for archivo in archivos:
    ruta = os.path.join(DATA_DIR, archivo)
    print(f"  Cargando: {archivo}...")
    try:
        df_temp = pd.read_csv(ruta, encoding='utf-8', low_memory=False)
        dataframes.append(df_temp)
        print(f"    Filas: {len(df_temp):,}  |  Columnas: {len(df_temp.columns)}")
    except Exception as e:
        print(f"    ERROR al cargar {archivo}: {e}")

df = pd.concat(dataframes, ignore_index=True)
print(f"\nDataset completo: {len(df):,} filas x {len(df.columns)} columnas")


# ─────────────────────────────────────────────
# PASO 3: EXPLORACIÓN INICIAL
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("EXPLORACIÓN INICIAL")
print("=" * 60)

# Limpiar espacios en nombres de columnas (CICIDS2017 los tiene)
df.columns = df.columns.str.strip()

# Ver columna objetivo
label_col = ' Label'   # CICIDS2017 usa ' Label' con espacio al inicio
if label_col not in df.columns:
    label_col = 'Label'  # algunas versiones sin espacio

print(f"\nColumna objetivo: '{label_col}'")
print("\nDistribución de clases:")
distribucion = df[label_col].value_counts()
print(distribucion.to_string())

# Guardar resumen
distribucion.to_csv(os.path.join(OUTPUT_DIR, "distribucion_clases.csv"))
print(f"\nResumen guardado en: {OUTPUT_DIR}distribucion_clases.csv")


# ─────────────────────────────────────────────
# PASO 4: LIMPIEZA DE DATOS
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("LIMPIEZA DE DATOS")
print("=" * 60)

filas_inicial = len(df)

# 4.1 Valores infinitos (muy comunes en CICIDS2017)
print(f"\nAntes de limpiar: {filas_inicial:,} filas")

cols_numericas = df.select_dtypes(include=[np.number]).columns
infinitos_antes = np.isinf(df[cols_numericas]).sum().sum()
print(f"Valores infinitos encontrados: {infinitos_antes:,}")

df.replace([np.inf, -np.inf], np.nan, inplace=True)

# 4.2 Valores NaN
nan_antes = df.isnull().sum().sum()
print(f"Valores NaN encontrados: {nan_antes:,}")

df.dropna(inplace=True)

filas_final = len(df)
print(f"Después de limpiar: {filas_final:,} filas")
print(f"Filas eliminadas: {filas_inicial - filas_final:,} ({(filas_inicial-filas_final)/filas_inicial*100:.1f}%)")

# 4.3 Duplicados
duplicados = df.duplicated().sum()
print(f"Filas duplicadas: {duplicados:,}")
df.drop_duplicates(inplace=True)
print(f"Después de eliminar duplicados: {len(df):,} filas")


# ─────────────────────────────────────────────
# PASO 5: CODIFICACIÓN DE ETIQUETAS
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("CODIFICACIÓN DE ETIQUETAS")
print("=" * 60)

# Opción A: Clasificación BINARIA (BENIGN vs ATAQUE)
# Más simple, directamente mapeable a alertas de Wazuh
df['label_binaria'] = df[label_col].apply(
    lambda x: 0 if x.strip() == 'BENIGN' else 1
)

conteo_binario = df['label_binaria'].value_counts()
print("\nClasificación BINARIA:")
print(f"  BENIGN (0): {conteo_binario.get(0, 0):,}")
print(f"  ATAQUE (1): {conteo_binario.get(1, 0):,}")
print(f"  Balance: {conteo_binario.get(1,0)/len(df)*100:.1f}% ataques")

# Opción B: Clasificación MULTICLASE (tipo de ataque específico)
# Más compleja, pero enriquece el triaje automático
from sklearn.preprocessing import LabelEncoder
le = LabelEncoder()
df['label_multiclase'] = le.fit_transform(df[label_col].str.strip())

print("\nClasificación MULTICLASE:")
for idx, clase in enumerate(le.classes_):
    count = (df['label_multiclase'] == idx).sum()
    print(f"  {idx}: {clase} → {count:,} muestras")

# Guardar mapeo de clases para uso posterior
mapeo = pd.DataFrame({
    'codigo': range(len(le.classes_)),
    'etiqueta': le.classes_
})
mapeo.to_csv(os.path.join(OUTPUT_DIR, "mapeo_clases.csv"), index=False)
print(f"\nMapeo guardado en: {OUTPUT_DIR}mapeo_clases.csv")


# ─────────────────────────────────────────────
# PASO 6: SELECCIÓN DE FEATURES
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("SELECCIÓN DE FEATURES")
print("=" * 60)

# Columnas a excluir: identificadores, timestamps y la etiqueta
cols_excluir = [label_col, 'label_binaria', 'label_multiclase',
                'Flow ID', 'Source IP', 'Destination IP',
                'Source Port', 'Destination Port', 'Timestamp',
                ' Flow ID', ' Source IP', ' Destination IP',
                ' Source Port', ' Destination Port', ' Timestamp']

# Filtrar solo las que existen en el dataframe
cols_excluir = [c for c in cols_excluir if c in df.columns]

# Features numéricas disponibles
feature_cols = [c for c in df.select_dtypes(include=[np.number]).columns
                if c not in cols_excluir]

print(f"Features disponibles: {len(feature_cols)}")
print(f"Primeras 10 features: {feature_cols[:10]}")

# Guardar lista de features seleccionadas
with open(os.path.join(OUTPUT_DIR, "features_seleccionadas.txt"), 'w') as f:
    for feat in feature_cols:
        f.write(feat + "\n")
print(f"\nLista de features guardada en: {OUTPUT_DIR}features_seleccionadas.txt")


# ─────────────────────────────────────────────
# PASO 7: GUARDAR DATASET LIMPIO
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("GUARDANDO DATASET LIMPIO...")
print("=" * 60)

# Para laptop con poca RAM: usar una muestra representativa
# (eliminar esta línea si tienes más de 16GB de RAM)
MUESTRA_MAX = 500_000  # 500k filas es suficiente para entrenar bien

if len(df) > MUESTRA_MAX:
    # Muestra estratificada para mantener proporción de clases
    df_muestra = df.groupby('label_binaria', group_keys=False).apply(
        lambda x: x.sample(
            min(len(x), int(MUESTRA_MAX * len(x) / len(df))),
            random_state=42
        )
    )
    print(f"Muestra estratificada: {len(df_muestra):,} filas (de {len(df):,})")
    df_final = df_muestra
else:
    df_final = df

# Guardar
ruta_limpio = os.path.join(OUTPUT_DIR, "cicids2017_limpio.csv")
df_final[feature_cols + ['label_binaria', 'label_multiclase']].to_csv(
    ruta_limpio, index=False
)
print(f"Dataset limpio guardado en: {ruta_limpio}")
print(f"Tamaño del archivo: {os.path.getsize(ruta_limpio)/1024/1024:.1f} MB")

print("\n" + "=" * 60)
print("PREPROCESAMIENTO COMPLETADO")
print("Siguiente paso: ejecutar 02_entrenamiento_modelo.py")
print("=" * 60)
