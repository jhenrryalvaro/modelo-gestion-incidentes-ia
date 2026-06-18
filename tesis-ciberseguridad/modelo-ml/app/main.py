"""
TESIS: Modelo de gestión de incidentes de ciberseguridad asistida por IA
Servicio: modelo-ml  (contenedor Docker)
Puerto:   8000
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Dict, Optional
import joblib, json, numpy as np, os, time
from datetime import datetime

# ── Cargar artefactos del modelo ──────────────────────────
MODEL_PATH    = os.getenv("MODEL_PATH",    "/app/modelo_output/modelo_rf_cicids2017.pkl")
SCALER_PATH   = os.getenv("SCALER_PATH",   "/app/modelo_output/scaler.pkl")
FEATURES_PATH = os.getenv("FEATURES_PATH", "/app/modelo_output/feature_cols.json")

try:
    modelo       = joblib.load(MODEL_PATH)
    scaler       = joblib.load(SCALER_PATH)
    with open(FEATURES_PATH) as f:
        feature_cols = json.load(f)
    MODEL_LOADED = True
    print(f"✓ Modelo cargado  — {len(feature_cols)} features")
except FileNotFoundError:
    MODEL_LOADED = False
    feature_cols = []
    print("⚠ Modelo no encontrado. Ejecuta primero 02_entrenamiento_modelo.py")
    print("  y copia modelo_output/ dentro de modelo-ml/modelo_output/")

# ── App ───────────────────────────────────────────────────
app = FastAPI(
    title="Modelo de Detección de Incidentes",
    description="Random Forest entrenado con CICIDS2017 · Tesis maestría ciberseguridad",
    version="1.0.0"
)

# ── Schemas ───────────────────────────────────────────────
class AlertaRequest(BaseModel):
    alerta_id:  str = "N/A"
    timestamp:  str = ""
    features:   Dict[str, float]

class PrediccionResponse(BaseModel):
    alerta_id:             str
    prediccion:            int
    etiqueta:              str
    probabilidad_ataque:   float
    confianza:             str
    severidad:             str
    tiempo_inferencia_ms:  float
    timestamp_respuesta:   str
    modelo_disponible:     bool

# ── Endpoints ────────────────────────────────────────────
@app.get("/")
def root():
    return {
        "servicio": "modelo-ml",
        "estado":   "activo" if MODEL_LOADED else "sin modelo",
        "features": len(feature_cols),
        "docs":     "http://localhost:8000/docs"
    }

@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": MODEL_LOADED,
            "timestamp": datetime.now().isoformat()}

@app.post("/predecir", response_model=PrediccionResponse)
def predecir(alerta: AlertaRequest):
    inicio = time.time()

    if not MODEL_LOADED:
        # Modo demo: devuelve predicción aleatoria para pruebas
        # sin modelo entrenado
        import random
        pred = random.randint(0, 1)
        return PrediccionResponse(
            alerta_id=alerta.alerta_id,
            prediccion=pred,
            etiqueta="ATAQUE" if pred else "BENIGN",
            probabilidad_ataque=round(random.uniform(0.7, 0.99) if pred else random.uniform(0.01, 0.3), 4),
            confianza="demo",
            severidad="critical" if pred else "info",
            tiempo_inferencia_ms=round((time.time()-inicio)*1000, 2),
            timestamp_respuesta=datetime.now().isoformat(),
            modelo_disponible=False
        )

    try:
        vector = [alerta.features.get(col, 0.0) for col in feature_cols]
        X = np.array(vector).reshape(1, -1)
        X_scaled = scaler.transform(X)

        pred     = int(modelo.predict(X_scaled)[0])
        prob     = float(modelo.predict_proba(X_scaled)[0][1])
        tiempo   = (time.time() - inicio) * 1000

        confianza = "alta" if prob > 0.85 or prob < 0.15 else \
                    "media" if prob > 0.70 or prob < 0.30 else "baja"

        return PrediccionResponse(
            alerta_id=alerta.alerta_id,
            prediccion=pred,
            etiqueta="ATAQUE" if pred else "BENIGN",
            probabilidad_ataque=round(prob, 4),
            confianza=confianza,
            severidad="critical" if pred else "info",
            tiempo_inferencia_ms=round(tiempo, 2),
            timestamp_respuesta=datetime.now().isoformat(),
            modelo_disponible=True
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/features")
def features():
    return {"total": len(feature_cols), "features": feature_cols}
