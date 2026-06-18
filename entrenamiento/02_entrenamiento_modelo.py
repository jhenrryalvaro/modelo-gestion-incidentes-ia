"""
TESIS: Modelo de gestión de incidentes de ciberseguridad asistida por IA
ETAPA 3 y 4: Entrenamiento del modelo ML y evaluación con métricas de tesis
Autor: estudiante maestría ciberseguridad
Entorno: CPU laptop, Python 3.9+
Ejecutar DESPUÉS de: 01_preprocesamiento_cicids2017.py
"""

import pandas as pd
import numpy as np
import os
import joblib
import json
import warnings
warnings.filterwarnings('ignore')

from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report, confusion_matrix,
    precision_score, recall_score, f1_score,
    roc_auc_score, roc_curve
)
import matplotlib.pyplot as plt
import seaborn as sns

OUTPUT_DIR = "modelo_output/"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# ─────────────────────────────────────────────
# PASO 1: CARGAR DATASET LIMPIO
# ─────────────────────────────────────────────
print("=" * 60)
print("CARGANDO DATASET LIMPIO...")
print("=" * 60)

df = pd.read_csv(os.path.join(OUTPUT_DIR, "cicids2017_limpio.csv"))
print(f"Filas: {len(df):,}  |  Columnas: {len(df.columns)}")

# Separar features y etiqueta
TARGET = 'label_binaria'   # 0=BENIGN, 1=ATAQUE
feature_cols = [c for c in df.columns if c not in ['label_binaria', 'label_multiclase']]

X = df[feature_cols].values
y = df[TARGET].values

print(f"\nFeatures: {len(feature_cols)}")
print(f"Muestras BENIGN: {(y==0).sum():,}")
print(f"Muestras ATAQUE: {(y==1).sum():,}")


# ─────────────────────────────────────────────
# PASO 2: DIVISIÓN TRAIN / TEST
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("DIVISIÓN TRAIN / TEST (80% / 20%)")
print("=" * 60)

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y   # mantiene proporción de clases
)

print(f"Train: {len(X_train):,} muestras")
print(f"Test:  {len(X_test):,} muestras")


# ─────────────────────────────────────────────
# PASO 3: NORMALIZACIÓN
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("NORMALIZANDO FEATURES...")
print("=" * 60)

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)  # fit SOLO en train
X_test_scaled  = scaler.transform(X_test)        # transform en test

# Guardar scaler para usar en producción (Wazuh)
joblib.dump(scaler, os.path.join(OUTPUT_DIR, "scaler.pkl"))
print("Scaler guardado: modelo_output/scaler.pkl")

# Guardar lista de features en orden (importante para la API)
with open(os.path.join(OUTPUT_DIR, "feature_cols.json"), 'w') as f:
    json.dump(feature_cols, f)
print("Lista de features guardada: modelo_output/feature_cols.json")


# ─────────────────────────────────────────────
# PASO 4: ENTRENAR MODELOS
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("ENTRENANDO MODELOS...")
print("=" * 60)

modelos = {
    # Random Forest: modelo principal de la tesis
    # n_estimators=100 es un buen balance velocidad/precisión en CPU
    # n_jobs=-1 usa todos los núcleos del CPU
    "Random Forest": RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        n_jobs=-1,
        class_weight='balanced'  # maneja desbalance de clases
    ),
    # Decision Tree: baseline simple
    "Decision Tree": DecisionTreeClassifier(
        max_depth=15,
        random_state=42,
        class_weight='balanced'
    ),
    # Logistic Regression: baseline lineal
    "Logistic Regression": LogisticRegression(
        max_iter=500,
        random_state=42,
        n_jobs=-1,
        class_weight='balanced'
    )
}

resultados = {}

for nombre, modelo in modelos.items():
    print(f"\nEntrenando {nombre}...")
    modelo.fit(X_train_scaled, y_train)
    print(f"  Entrenamiento completado.")

    # Predicciones
    y_pred      = modelo.predict(X_test_scaled)
    y_pred_prob = modelo.predict_proba(X_test_scaled)[:, 1]

    # ── MÉTRICAS DE LA TESIS ──────────────────────────────────
    precision  = precision_score(y_test, y_pred)
    recall     = recall_score(y_test, y_pred)      # = Exhaustividad
    f1         = f1_score(y_test, y_pred)
    auc_roc    = roc_auc_score(y_test, y_pred_prob)
    # ─────────────────────────────────────────────────────────

    resultados[nombre] = {
        "Precisión":     round(precision, 4),
        "Exhaustividad": round(recall, 4),
        "F1-Score":      round(f1, 4),
        "AUC-ROC":       round(auc_roc, 4)
    }

    print(f"\n  ── Métricas de tesis ──────────────────────")
    print(f"  Precisión:     {precision:.4f}")
    print(f"  Exhaustividad: {recall:.4f}")
    print(f"  F1-Score:      {f1:.4f}")
    print(f"  AUC-ROC:       {auc_roc:.4f}")
    print(f"  ──────────────────────────────────────────")

    print(f"\n  Reporte completo:")
    print(classification_report(y_test, y_pred,
                                 target_names=['BENIGN', 'ATAQUE'],
                                 digits=4))


# ─────────────────────────────────────────────
# PASO 5: TABLA COMPARATIVA DE MODELOS
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("TABLA COMPARATIVA DE MODELOS")
print("=" * 60)

df_resultados = pd.DataFrame(resultados).T
df_resultados.index.name = "Modelo"
print(df_resultados.to_string())

df_resultados.to_csv(os.path.join(OUTPUT_DIR, "comparativa_modelos.csv"))
print(f"\nTabla guardada en: {OUTPUT_DIR}comparativa_modelos.csv")


# ─────────────────────────────────────────────
# PASO 6: GUARDAR MEJOR MODELO (Random Forest)
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("GUARDANDO MODELO PRINCIPAL (Random Forest)...")
print("=" * 60)

modelo_rf = modelos["Random Forest"]
ruta_modelo = os.path.join(OUTPUT_DIR, "modelo_rf_cicids2017.pkl")
joblib.dump(modelo_rf, ruta_modelo)

tamanio_mb = os.path.getsize(ruta_modelo) / 1024 / 1024
print(f"Modelo guardado en: {ruta_modelo}")
print(f"Tamaño del modelo: {tamanio_mb:.1f} MB")


# ─────────────────────────────────────────────
# PASO 7: GRÁFICAS PARA LA TESIS
# ─────────────────────────────────────────────
print("\n" + "=" * 60)
print("GENERANDO GRÁFICAS PARA LA TESIS...")
print("=" * 60)

fig, axes = plt.subplots(1, 3, figsize=(18, 5))
fig.suptitle("Evaluación del Modelo de Detección — CICIDS2017", fontsize=14)

# Gráfica 1: Comparativa de métricas
ax1 = axes[0]
df_resultados.plot(kind='bar', ax=ax1, rot=15)
ax1.set_title("Comparativa de Modelos")
ax1.set_ylabel("Valor")
ax1.set_ylim(0.5, 1.05)
ax1.legend(loc='lower right', fontsize=8)
ax1.grid(axis='y', alpha=0.3)

# Gráfica 2: Matriz de confusión (Random Forest)
ax2 = axes[1]
y_pred_rf = modelo_rf.predict(X_test_scaled)
cm = confusion_matrix(y_test, y_pred_rf)
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax2,
            xticklabels=['BENIGN', 'ATAQUE'],
            yticklabels=['BENIGN', 'ATAQUE'])
ax2.set_title("Matriz de Confusión\n(Random Forest)")
ax2.set_ylabel("Real")
ax2.set_xlabel("Predicho")

# Gráfica 3: Curva ROC
ax3 = axes[2]
for nombre, modelo in modelos.items():
    y_prob = modelo.predict_proba(X_test_scaled)[:, 1]
    fpr, tpr, _ = roc_curve(y_test, y_prob)
    auc = roc_auc_score(y_test, y_prob)
    ax3.plot(fpr, tpr, label=f"{nombre} (AUC={auc:.3f})")
ax3.plot([0,1], [0,1], 'k--', label="Aleatorio")
ax3.set_title("Curva ROC")
ax3.set_xlabel("Tasa de Falsos Positivos")
ax3.set_ylabel("Tasa de Verdaderos Positivos")
ax3.legend(fontsize=8)
ax3.grid(alpha=0.3)

plt.tight_layout()
ruta_graficas = os.path.join(OUTPUT_DIR, "graficas_evaluacion.png")
plt.savefig(ruta_graficas, dpi=150, bbox_inches='tight')
plt.close()
print(f"Gráficas guardadas en: {ruta_graficas}")


# ─────────────────────────────────────────────
# PASO 8: IMPORTANCIA DE FEATURES (para la tesis)
# ─────────────────────────────────────────────
importancias = pd.Series(
    modelo_rf.feature_importances_,
    index=feature_cols
).sort_values(ascending=False)

print("\nTop 10 features más importantes:")
print(importancias.head(10).to_string())

importancias.head(20).to_csv(os.path.join(OUTPUT_DIR, "importancia_features.csv"))

plt.figure(figsize=(10, 6))
importancias.head(20).plot(kind='barh')
plt.title("Top 20 Features más importantes — Random Forest")
plt.xlabel("Importancia")
plt.tight_layout()
plt.savefig(os.path.join(OUTPUT_DIR, "importancia_features.png"), dpi=150)
plt.close()
print(f"\nGráfica de importancia guardada en: {OUTPUT_DIR}importancia_features.png")

print("\n" + "=" * 60)
print("ENTRENAMIENTO COMPLETADO")
print("Archivos generados en modelo_output/:")
print("  - modelo_rf_cicids2017.pkl  (modelo entrenado)")
print("  - scaler.pkl                (normalizador)")
print("  - feature_cols.json         (orden de features)")
print("  - comparativa_modelos.csv   (tabla para tesis)")
print("  - graficas_evaluacion.png   (figuras para tesis)")
print("  - importancia_features.png  (figura para tesis)")
print("\nSiguiente paso: ejecutar 03_api_modelo.py")
print("=" * 60)
