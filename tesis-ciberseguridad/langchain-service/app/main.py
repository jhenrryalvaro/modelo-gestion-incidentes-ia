"""
TESIS: Modelo de gestión de incidentes de ciberseguridad asistida por IA
Servicio: langchain-service  (contenedor Docker)
Puerto:   8001
Función:  Análisis semántico de incidentes detectados por el modelo ML
          usando LangChain + LLM configurable (Claude API o Google Gemini)

Proveedores soportados (variable LLM_PROVIDER en .env):
  - anthropic  → Claude claude-sonnet-4-6 (producción / tesis oficial)
  - google     → Gemini 1.5 Flash         (desarrollo / tier gratuito)
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any
import httpx, os, time, re
from datetime import datetime

from langchain.prompts import ChatPromptTemplate
from langchain.schema import StrOutputParser

# ── Configuración ────────────────────────────────────────
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
GOOGLE_API_KEY    = os.getenv("GOOGLE_API_KEY", "")
MODELO_ML_URL     = os.getenv("MODELO_ML_URL", "http://modelo-ml:8000")
LLM_PROVIDER      = os.getenv("LLM_PROVIDER", "anthropic").lower()  # "anthropic" o "google"

# URL del webhook de Tracecat (se obtiene al crear el workflow en la UI:
# Workflows -> Create -> Webhooks -> Copy URL). Mientras no esté
# configurada, el despacho a Tracecat se reporta como "no_configurado"
# y no bloquea el pipeline.
TRACECAT_WEBHOOK_URL = os.getenv("TRACECAT_WEBHOOK_URL", "")

# ── Selección de proveedor LLM ────────────────────────────
if LLM_PROVIDER == "google":
    from langchain_google_genai import ChatGoogleGenerativeAI
    if not GOOGLE_API_KEY:
        print("⚠ GOOGLE_API_KEY no configurada.")
        print("  Obtén tu key gratis en: https://aistudio.google.com/apikey")
    llm = ChatGoogleGenerativeAI(
        model="gemini-2.0-flash-lite",
        google_api_key=GOOGLE_API_KEY,
        max_output_tokens=1000,
        temperature=0
    )
    LLM_MODEL_NAME = "gemini-2.0-flash-lite"
    print(f"✓ LLM: Google Gemini 1.5 Flash (desarrollo)")

else:  # anthropic (default — usado en experimentos oficiales de tesis)
    from langchain_anthropic import ChatAnthropic
    if not ANTHROPIC_API_KEY:
        print("⚠ ANTHROPIC_API_KEY no configurada.")
        print("  Agrega tu API key en el archivo .env")
    llm = ChatAnthropic(
        model="claude-sonnet-5",
        api_key=ANTHROPIC_API_KEY,
        max_tokens=1000
    )
    LLM_MODEL_NAME = "claude-sonnet-5"
    print(f"✓ LLM: Anthropic Claude Sonnet 5 (producción)")

# Prompt de análisis de incidentes de seguridad en sistemas web
PROMPT_ANALISIS = ChatPromptTemplate.from_messages([
    ("system", """Eres un analista de ciberseguridad especializado en incidentes 
en sistemas web. Tu función es analizar alertas de seguridad y generar 
un análisis estructurado para apoyar la respuesta al incidente.
Responde SIEMPRE en español. Sé conciso y técnicamente preciso."""),

    ("human", """Analiza el siguiente incidente de seguridad detectado en un sistema web:

ALERTA ID: {alerta_id}
CLASIFICACIÓN ML: {etiqueta} (probabilidad: {probabilidad:.1%})
CONFIANZA DEL MODELO: {confianza}
TIMESTAMP: {timestamp}
FEATURES RELEVANTES DEL TRÁFICO:
{features_resumen}

Proporciona un análisis estructurado con exactamente estas secciones:

1. TIPO DE ATAQUE PROBABLE: (técnica MITRE ATT&CK si aplica)
2. NIVEL DE RIESGO: (Crítico / Alto / Medio / Bajo) con justificación breve
3. ACTIVOS EN RIESGO: qué componentes del sistema web pueden estar afectados
4. INDICADORES CLAVE: las 3 features más sospechosas y por qué
5. ACCIÓN RECOMENDADA: qué debe hacer el analista en los próximos 5 minutos
6. PLAYBOOK SUGERIDO: nombre del playbook de respuesta (bloqueo_ip / aislamiento_host / monitoreo_extendido / ninguno)

Sé directo y accionable. Máximo 200 palabras.""")
])

cadena_analisis = PROMPT_ANALISIS | llm | StrOutputParser()

# Prompt de análisis para alertas de Wazuh detectadas POR FIRMA
# (ataques web: SQLi, XSS, traversal, cmdi, bruteforce — ver
# local_rules.xml). No hay clasificación de modelo-ml en esta ruta:
# el LLM analiza directamente la regla y metadata de la alerta.
PROMPT_ALERTA_WEB = ChatPromptTemplate.from_messages([
    ("system", """Eres un analista de ciberseguridad especializado en incidentes
en sistemas web. Tu función es analizar alertas de seguridad detectadas
por firma (reglas de Wazuh) y generar un análisis estructurado para
apoyar la respuesta al incidente.
Responde SIEMPRE en español. Sé conciso y técnicamente preciso."""),

    ("human", """Analiza el siguiente incidente de seguridad detectado por firma en un sistema web:

ALERTA ID: {alerta_id}
REGLA WAZUH: {rule_id} (nivel {rule_level})
DESCRIPCIÓN: {rule_description}
CATEGORÍA: {rule_groups}
IP ORIGEN: {src_ip}
URL/RECURSO AFECTADO: {url}
TIMESTAMP: {timestamp}

Proporciona un análisis estructurado con exactamente estas secciones:

1. TIPO DE ATAQUE: (técnica MITRE ATT&CK si aplica)
2. NIVEL DE RIESGO: (Crítico / Alto / Medio / Bajo) con justificación breve
3. ACTIVOS EN RIESGO: qué componentes del sistema web pueden estar afectados
4. ACCIÓN RECOMENDADA: qué debe hacer el analista en los próximos 5 minutos
5. PLAYBOOK SUGERIDO: nombre del playbook de respuesta (bloqueo_ip / aislamiento_host / monitoreo_extendido / ninguno)

Sé directo y accionable. Máximo 200 palabras.""")
])

cadena_alerta_web = PROMPT_ALERTA_WEB | llm | StrOutputParser()


# Busca específicamente la línea "PLAYBOOK SUGERIDO: <nombre>" que piden
# los prompts (PROMPT_ANALISIS sección 6, PROMPT_ALERTA_WEB sección 5),
# en vez de buscar el nombre del playbook en cualquier parte del texto.
# Antes, un `"bloqueo_ip" in analisis_texto.lower()` sobre el texto
# completo capturaba falsos positivos cuando el LLM solo mencionaba otro
# playbook en una frase condicional (p.ej. "solo escalar a bloqueo_ip
# si se confirma...") aunque su recomendación real fuera otra.
PLAYBOOK_PATTERN = re.compile(
    r"PLAYBOOK\s+SUGERIDO:?\**\s*`?\s*(bloqueo_ip|aislamiento_host|monitoreo_extendido|ninguno)",
    re.IGNORECASE,
)


def extraer_playbook(analisis_texto: str) -> str:
    if not analisis_texto:
        return "ninguno"
    match = PLAYBOOK_PATTERN.search(analisis_texto)
    if match:
        return match.group(1).lower()
    return "ninguno"


async def despachar_tracecat(
    alerta_id: str,
    playbook: str,
    severidad: str,
    src_ip: str,
    rule_description: str,
    analisis: str,
) -> Dict[str, Any]:
    """
    Envía la alerta ya analizada a Tracecat para ejecutar el playbook via
    webhook. TRACECAT_WEBHOOK_URL se obtiene al crear el workflow en la
    UI de Tracecat (Webhooks -> Create -> Copy URL). Si no está
    configurada, o si Tracecat no responde, esto NO bloquea el pipeline:
    se reporta el estado y el analista puede actuar manualmente.
    """
    if not TRACECAT_WEBHOOK_URL:
        return {"status": "no_configurado"}

    payload = {
        "alert_id": alerta_id,
        "playbook": playbook,
        "severity": severidad,
        "source_ip": src_ip,
        "rule_description": rule_description,
        "llm_recommendation": analisis,
        "tags": ["wazuh", "web-attack", "tesis-lab"],
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.post(TRACECAT_WEBHOOK_URL, json=payload)
            r.raise_for_status()
            return {"status": "dispatched", "tracecat_response": r.json()}
    except httpx.HTTPStatusError as e:
        return {"status": "error", "detail": str(e)}
    except httpx.RequestError as e:
        return {"status": "unreachable", "detail": str(e)}

# ── App ───────────────────────────────────────────────────
app = FastAPI(
    title="LangChain Service — Análisis de Incidentes",
    description="Análisis semántico de incidentes de seguridad web · Tesis maestría",
    version="1.0.0"
)

# ── Schemas ───────────────────────────────────────────────
class IncidenteRequest(BaseModel):
    alerta_id:           str
    etiqueta:            str            # BENIGN o ATAQUE
    probabilidad_ataque: float
    confianza:           str
    features:            Dict[str, float]
    timestamp:           str = ""

class AnalisisResponse(BaseModel):
    alerta_id:              str
    analisis:               str         # texto del LLM
    playbook_sugerido:      str
    tiempo_analisis_ms:     float
    timestamp_respuesta:    str
    llm_disponible:         bool

class WebAlertaRequest(BaseModel):
    """
    Alerta de Wazuh detectada POR FIRMA (reglas locales de ataques web:
    sqli, xss, traversal, cmdi, bruteforce — ver local_rules.xml).
    No pasa por modelo-ml (no hay features de flujo de red disponibles
    en una alerta a nivel de aplicación). Enviada por
    wazuh/active-response/modelo-ml-ar.sh.
    """
    alerta_id:              str
    rule_id:                str
    rule_level:              int
    rule_description:        str
    rule_groups:             list = []
    src_ip:                  str = "N/A"
    url:                     str = "N/A"
    timestamp:               str = ""
    detection_latency_ms:    float = 0.0


class PipelineRequest(BaseModel):
    """
    Endpoint principal del pipeline completo:
    recibe features crudas → llama al modelo ML → analiza con LLM
    Un solo endpoint que orquesta todo.
    """
    alerta_id:  str = "N/A"
    timestamp:  str = ""
    features:   Dict[str, float]

# ── Endpoints ────────────────────────────────────────────
@app.get("/")
def root():
    return {
        "servicio":    "langchain-service",
        "llm_provider": LLM_PROVIDER,
        "llm_model":   LLM_MODEL_NAME,
        "modelo_ml":   MODELO_ML_URL,
        "api_key_ok":  bool(GOOGLE_API_KEY) if LLM_PROVIDER == "google" else bool(ANTHROPIC_API_KEY)
    }

@app.get("/health")
def health():
    return {"status": "ok", "timestamp": datetime.now().isoformat()}


@app.post("/analizar", response_model=AnalisisResponse)
async def analizar(incidente: IncidenteRequest):
    """
    Recibe la predicción ya hecha por modelo-ml
    y genera el análisis semántico con el LLM.
    """
    inicio = time.time()

    # Verificar que la API key del proveedor activo esté configurada
    api_key_activa = GOOGLE_API_KEY if LLM_PROVIDER == "google" else ANTHROPIC_API_KEY
    if not api_key_activa:
        proveedor_msg = "GOOGLE_API_KEY (https://aistudio.google.com/apikey)" \
            if LLM_PROVIDER == "google" else "ANTHROPIC_API_KEY (https://console.anthropic.com)"
        return AnalisisResponse(
            alerta_id=incidente.alerta_id,
            analisis=f"⚠ API key no configurada. Agrega {proveedor_msg} en .env",
            playbook_sugerido="ninguno",
            tiempo_analisis_ms=0,
            timestamp_respuesta=datetime.now().isoformat(),
            llm_disponible=False
        )

    try:
        # Resumir las features más relevantes para el prompt
        # (evitar enviar 80 features al LLM — solo las top 10 por valor absoluto)
        features_ordenadas = sorted(
            incidente.features.items(),
            key=lambda x: abs(x[1]),
            reverse=True
        )[:10]
        features_resumen = "\n".join(
            f"  - {k}: {v:.4f}" for k, v in features_ordenadas
        )

        # Llamar al LLM
        analisis_texto = await cadena_analisis.ainvoke({
            "alerta_id":       incidente.alerta_id,
            "etiqueta":        incidente.etiqueta,
            "probabilidad":    incidente.probabilidad_ataque,
            "confianza":       incidente.confianza,
            "timestamp":       incidente.timestamp or datetime.now().isoformat(),
            "features_resumen": features_resumen
        })

        # Extraer playbook sugerido del texto
        playbook = extraer_playbook(analisis_texto)

        tiempo = (time.time() - inicio) * 1000

        return AnalisisResponse(
            alerta_id=incidente.alerta_id,
            analisis=analisis_texto,
            playbook_sugerido=playbook,
            tiempo_analisis_ms=round(tiempo, 2),
            timestamp_respuesta=datetime.now().isoformat(),
            llm_disponible=True
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error LLM: {str(e)}")


@app.post("/pipeline")
async def pipeline_completo(request: PipelineRequest):
    """
    Pipeline completo en un solo endpoint:
    features → modelo-ml → LLM → respuesta unificada

    Este es el endpoint que Wazuh llama para el ciclo completo.
    Mide MTTD (tiempo hasta predicción ML) y
    MTTR (tiempo total hasta recomendación de respuesta).
    """
    inicio_total = time.time()

    # PASO 1: Llamar al modelo ML
    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            r = await client.post(
                f"{MODELO_ML_URL}/predecir",
                json={
                    "alerta_id": request.alerta_id,
                    "timestamp": request.timestamp,
                    "features":  request.features
                }
            )
            prediccion = r.json()
        except Exception as e:
            raise HTTPException(
                status_code=503,
                detail=f"No se pudo contactar modelo-ml: {str(e)}"
            )

    mttd_ms = prediccion.get("tiempo_inferencia_ms", 0)

    # PASO 2: Si es BENIGN con alta confianza, no gastar tokens LLM
    if prediccion["etiqueta"] == "BENIGN" and prediccion["confianza"] == "alta":
        return {
            "alerta_id":        request.alerta_id,
            "prediccion":       prediccion,
            "analisis":         None,
            "playbook":         "ninguno",
            "mttd_ms":          mttd_ms,
            "mttr_ms":          round((time.time()-inicio_total)*1000, 2),
            "pipeline_completo": True
        }

    # PASO 3: Analizar con LLM solo si es ATAQUE o confianza baja
    analisis_req = IncidenteRequest(
        alerta_id=request.alerta_id,
        etiqueta=prediccion["etiqueta"],
        probabilidad_ataque=prediccion["probabilidad_ataque"],
        confianza=prediccion["confianza"],
        features=request.features,
        timestamp=request.timestamp
    )
    analisis = await analizar(analisis_req)

    mttr_ms = round((time.time() - inicio_total) * 1000, 2)

    return {
        "alerta_id":         request.alerta_id,
        "prediccion":        prediccion,
        "analisis":          analisis.analisis,
        "playbook":          analisis.playbook_sugerido,
        "mttd_ms":           mttd_ms,          # ← métrica MTTD de tu tesis
        "mttr_ms":           mttr_ms,           # ← métrica MTTR de tu tesis
        "pipeline_completo": True
    }


@app.post("/alerta-web")
async def alerta_web(alerta: WebAlertaRequest):
    """
    Ruta para alertas de Wazuh detectadas POR FIRMA (ataques web: sqli,
    xss, traversal, cmdi, bruteforce). Llamada por
    wazuh/active-response/modelo-ml-ar.sh cuando una alerta del grupo
    "attack" se genera en el manager.

    NO invoca modelo-ml — ver nota de arquitectura en modelo-ml-ar.sh.
    Analiza directamente con el LLM y despacha el playbook a Tracecat.

    MTTD = detection_latency_ms (alerta Wazuh -> Active Response recibido)
    MTTR = MTTD + tiempo de análisis LLM + tiempo de despacho a Tracecat
    """
    inicio = time.time()

    api_key_activa = GOOGLE_API_KEY if LLM_PROVIDER == "google" else ANTHROPIC_API_KEY
    if not api_key_activa:
        proveedor_msg = "GOOGLE_API_KEY (https://aistudio.google.com/apikey)" \
            if LLM_PROVIDER == "google" else "ANTHROPIC_API_KEY (https://console.anthropic.com)"
        return {
            "alerta_id":          alerta.alerta_id,
            "rule_id":            alerta.rule_id,
            "analisis":           f"⚠ API key no configurada. Agrega {proveedor_msg} en .env",
            "playbook_sugerido":  "ninguno",
            "mttd_ms":            alerta.detection_latency_ms,
            "mttr_ms":            round((time.time() - inicio) * 1000 + alerta.detection_latency_ms, 2),
            "tracecat_dispatch":  None,
            "timestamp_respuesta": datetime.now().isoformat(),
        }

    try:
        analisis_texto = await cadena_alerta_web.ainvoke({
            "alerta_id":         alerta.alerta_id,
            "rule_id":           alerta.rule_id,
            "rule_level":        alerta.rule_level,
            "rule_description":  alerta.rule_description,
            "rule_groups":       ", ".join(alerta.rule_groups) or "N/A",
            "src_ip":            alerta.src_ip,
            "url":               alerta.url,
            "timestamp":         alerta.timestamp or datetime.now().isoformat(),
        })
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error LLM: {str(e)}")

    playbook = extraer_playbook(analisis_texto)

    tracecat_result = None
    if playbook != "ninguno":
        tracecat_result = await despachar_tracecat(
            alerta_id=alerta.alerta_id,
            playbook=playbook,
            severidad="critical" if alerta.rule_level >= 10 else "high",
            src_ip=alerta.src_ip,
            rule_description=alerta.rule_description,
            analisis=analisis_texto,
        )

    mttr_ms = round((time.time() - inicio) * 1000 + alerta.detection_latency_ms, 2)

    return {
        "alerta_id":          alerta.alerta_id,
        "rule_id":            alerta.rule_id,
        "analisis":           analisis_texto,
        "playbook_sugerido":  playbook,
        "mttd_ms":            alerta.detection_latency_ms,   # ← MTTD: firma Wazuh -> AR recibido
        "mttr_ms":            mttr_ms,                        # ← MTTR: + análisis LLM + despacho SOAR
        "tracecat_dispatch":  tracecat_result,
        "timestamp_respuesta": datetime.now().isoformat(),
    }