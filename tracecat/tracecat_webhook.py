# tracecat_webhook.py
# Fragmento para integrar en tu FastAPI de LangChain (:8001)
# Envía la alerta procesada a Tracecat vía webhook HTTP

import httpx
import os
from typing import Optional

TRACECAT_WEBHOOK_URL = os.getenv(
    "TRACECAT_WEBHOOK_URL",
    "http://tracecat-api/api/v1/webhooks/<WORKFLOW_ID>/<SECRET>"
    # Reemplaza <WORKFLOW_ID> y <SECRET> después de crear el workflow en Tracecat UI
)

async def send_to_tracecat(
    alert_id: str,
    classification: str,       # output del modelo ML
    confidence: float,         # probabilidad Random Forest
    llm_recommendation: str,   # output de Claude API
    source_ip: str,
    rule_description: str,
    severity: str = "high",
) -> Optional[dict]:
    """
    Envía una alerta enriquecida a Tracecat para ejecución de playbook.
    Llamar desde el endpoint POST /analyze de langchain-api.
    """
    payload = {
        "alert_id": alert_id,
        "classification": classification,
        "confidence": round(confidence, 4),
        "severity": severity,
        "source_ip": source_ip,
        "rule_description": rule_description,
        "llm_recommendation": llm_recommendation,
        # Tracecat usa estos campos para routing de playbooks
        "tags": ["wazuh", "ml-classified", "tesis-lab"],
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(TRACECAT_WEBHOOK_URL, json=payload)
            response.raise_for_status()
            return {"status": "dispatched", "tracecat_response": response.json()}
    except httpx.HTTPStatusError as e:
        return {"status": "error", "detail": str(e)}
    except httpx.RequestError as e:
        # No bloquear el flujo si Tracecat no está disponible
        return {"status": "unreachable", "detail": str(e)}


# ─── Ejemplo de uso en tu endpoint de LangChain ───────────────────────────────
# @app.post("/analyze")
# async def analyze(alert: AlertSchema):
#     classification = ml_model.predict(alert)
#     llm_rec = await langchain_chain.ainvoke(alert)
#     tracecat_result = await send_to_tracecat(
#         alert_id=alert.id,
#         classification=classification.label,
#         confidence=classification.probability,
#         llm_recommendation=llm_rec,
#         source_ip=alert.src_ip,
#         rule_description=alert.rule_desc,
#     )
#     return {"classification": classification, "soar": tracecat_result}
