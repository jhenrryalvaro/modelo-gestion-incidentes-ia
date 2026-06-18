"""
TESIS: Modelo de gestión de incidentes de ciberseguridad asistida por IA
ETAPA 5: Microservicio FastAPI — expone el modelo entrenado a Wazuh
Autor: estudiante maestría ciberseguridad
Entorno: CPU laptop, Python 3.9+
Ejecutar DESPUÉS de: 02_entrenamiento_modelo.py

Instalación:
  pip install fastapi uvicorn joblib numpy

Ejecución:
  uvicorn 03_api_modelo:app --host 0.0.0.0 --port 8000 --reload

Wazuh enviará alertas a:
  POST http://localhost:8000/predecir
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Dict, Any
import joblib
import json
import numpy as np
import os
import time
from datetime import datetime

# ─────────────────────────────────────────────
# CARGAR MODELO Y ARTEFACTOS
# ─────────────────────────────────────────────
OUTPUT_DIR = "modelo_output/"

try:
    modelo  = joblib.load(os.path.join(OUTPUT_DIR, "modelo_rf_cicids2017.pkl"))
    scaler  = joblib.load(os.path.join(OUTPUT_DIR, "scaler.pkl"))
    with open(os.path.join(OUTPUT_DIR, "feature_cols.json")) as f:
        feature_cols = json.load(f)
    print(f"Modelo cargado correctamente. Features: {len(feature_cols)}")
except FileNotFoundError as e:
    print(f"ERROR: {e}")
    print("Ejecuta primero 01_preprocesamiento_cicids2017.py y 02_entrenamiento_modelo.py")
    raise


# ─────────────────────────────────────────────
# MAPEO DE ETIQUETAS
# ─────────────────────────────────────────────
ETIQUETAS = {
    0: "BENIGN",
    1: "ATAQUE"
}

SEVERIDAD = {
    0: "info",
    1: "critical"
}


# ─────────────────────────────────────────────
# MODELOS DE DATOS (Pydantic)
# ─────────────────────────────────────────────
class AlertaWazuh(BaseModel):
    """
    Estructura que Wazuh enviará al modelo.
    Los campos corresponden a features del dataset CICIDS2017.
    Wazuh los extrae de los logs de red vía active-response.
    """
    features: Dict[str, float]    # nombre_feature: valor
    alerta_id: str = "N/A"        # ID de la alerta en Wazuh
    timestamp: str = ""           # timestamp del evento


class PrediccionResponse(BaseModel):
    """Respuesta del modelo de vuelta a Wazuh"""
    alerta_id: str
    prediccion: int               # 0=BENIGN, 1=ATAQUE
    etiqueta: str                 # "BENIGN" o "ATAQUE"
    probabilidad_ataque: float    # 0.0 a 1.0
    confianza: str                # "alta", "media", "baja"
    severidad: str                # "info" o "critical"
    tiempo_inferencia_ms: float   # MTTD: tiempo de clasificación
    timestamp_respuesta: str


# ─────────────────────────────────────────────
# APLICACIÓN FASTAPI
# ─────────────────────────────────────────────
app = FastAPI(
    title="Modelo de Detección de Incidentes — Tesis Maestría",
    description="Clasifica alertas de Wazuh usando Random Forest entrenado con CICIDS2017",
    version="1.0.0"
)


@app.get("/")
def raiz():
    return {
        "servicio": "Modelo de Detección de Incidentes",
        "estado": "activo",
        "features_esperadas": len(feature_cols),
        "modelo": "Random Forest — CICIDS2017"
    }


@app.get("/health")
def health_check():
    """Wazuh usa este endpoint para verificar que el servicio está vivo"""
    return {"status": "ok", "timestamp": datetime.now().isoformat()}


@app.post("/predecir", response_model=PrediccionResponse)
def predecir(alerta: AlertaWazuh):
    """
    Endpoint principal: recibe features de una alerta de Wazuh
    y devuelve la clasificación en milisegundos.

    Ejemplo de uso desde Wazuh active-response o desde prueba manual:

    curl -X POST http://localhost:8000/predecir \\
         -H "Content-Type: application/json" \\
         -d '{
           "alerta_id": "WAZUH-001",
           "features": {
             "Flow Duration": 1234567,
             "Total Fwd Packets": 10,
             "Total Backward Packets": 5,
             ...
           }
         }'
    """
    inicio = time.time()

    try:
        # Construir vector de features en el orden correcto
        # (CRÍTICO: debe coincidir con el orden de entrenamiento)
        vector = []
        features_faltantes = []

        for col in feature_cols:
            if col in alerta.features:
                vector.append(alerta.features[col])
            else:
                # Si falta una feature, usar 0.0
                # (en producción se debería manejar mejor)
                vector.append(0.0)
                features_faltantes.append(col)

        if features_faltantes:
            print(f"Advertencia: features faltantes: {features_faltantes[:5]}...")

        # Normalizar y predecir
        X = np.array(vector).reshape(1, -1)
        X_scaled = scaler.transform(X)

        prediccion = int(modelo.predict(X_scaled)[0])
        probabilidades = modelo.predict_proba(X_scaled)[0]
        prob_ataque = float(probabilidades[1])

        # Calcular tiempo de inferencia (componente del MTTD)
        tiempo_ms = (time.time() - inicio) * 1000

        # Determinar confianza
        if prob_ataque > 0.85 or prob_ataque < 0.15:
            confianza = "alta"
        elif prob_ataque > 0.70 or prob_ataque < 0.30:
            confianza = "media"
        else:
            confianza = "baja"

        return PrediccionResponse(
            alerta_id=alerta.alerta_id,
            prediccion=prediccion,
            etiqueta=ETIQUETAS[prediccion],
            probabilidad_ataque=round(prob_ataque, 4),
            confianza=confianza,
            severidad=SEVERIDAD[prediccion],
            tiempo_inferencia_ms=round(tiempo_ms, 2),
            timestamp_respuesta=datetime.now().isoformat()
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error en predicción: {str(e)}"
        )


@app.post("/predecir/lote")
def predecir_lote(alertas: list[AlertaWazuh]):
    """
    Clasificación en lote — útil para validación con datasets.
    Recibe múltiples alertas y devuelve predicciones para todas.
    """
    resultados = []
    for alerta in alertas:
        resultado = predecir(alerta)
        resultados.append(resultado)
    return {"total": len(resultados), "predicciones": resultados}


@app.get("/features")
def listar_features():
    """Lista las features que espera el modelo (útil para integración con Wazuh)"""
    return {
        "total": len(feature_cols),
        "features": feature_cols
    }


# ─────────────────────────────────────────────
# EJECUCIÓN DIRECTA
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    print("Iniciando microservicio de detección...")
    print("Documentación interactiva: http://localhost:8000/docs")
    uvicorn.run(app, host="0.0.0.0", port=8000)
