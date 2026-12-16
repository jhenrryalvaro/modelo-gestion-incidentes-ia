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
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator
from typing import Optional, Dict, Any, Literal
import httpx, os, time, re, logging, json
from datetime import datetime
from pathlib import Path

from anthropic import AsyncAnthropic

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

LOGS_DIR = Path(__file__).resolve().parent / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)
LOG_DECISIONES_PATH = LOGS_DIR / "decisiones_incidentes.jsonl"


class DecisionIncidente(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tipo_incidente: str
    severidad: Literal["baja", "media", "alta", "critica"]
    tecnica_mitre: str
    confianza: Literal["baja", "media", "alta"]
    accion_recomendada: Literal[
        "bloqueo_ip",
        "aislamiento_host",
        "monitoreo_extendido",
        "ninguno",
    ]
    justificacion: str
    requiere_aprobacion_humana: bool

    @field_validator("tecnica_mitre")
    @classmethod
    def validar_tecnica_mitre(cls, value: str) -> str:
        valor = value.strip()
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", valor):
            raise ValueError("La técnica MITRE debe seguir el formato T#### o T####.###")
        return valor


def _build_tool_registrar_decision() -> Dict[str, Any]:
    schema = {
        "type": "object",
        "properties": {
            "tipo_incidente": {"type": "string"},
            "severidad": {
                "type": "string",
                "enum": ["baja", "media", "alta", "critica"],
            },
            "tecnica_mitre": {
                "type": "string",
                "pattern": r"^T\d{4}(\.\d{3})?$",
            },
            "confianza": {
                "type": "string",
                "enum": ["baja", "media", "alta"],
            },
            "accion_recomendada": {
                "type": "string",
                "enum": [
                    "bloqueo_ip",
                    "aislamiento_host",
                    "monitoreo_extendido",
                    "ninguno",
                ],
            },
            "justificacion": {"type": "string"},
            "requiere_aprobacion_humana": {"type": "boolean"},
        },
        "required": [
            "tipo_incidente",
            "severidad",
            "tecnica_mitre",
            "confianza",
            "accion_recomendada",
            "justificacion",
            "requiere_aprobacion_humana",
        ],
        "additionalProperties": False,
    }
    return {
        "name": "registrar_decision_incidente",
        "description": (
            "Registra la clasificación, severidad, técnica MITRE, acción recomendada "
            "y justificación de un incidente de seguridad para apoyo a la decisión."
        ),
        "input_schema": schema,
    }


TOOL_REGISTRAR_DECISION = _build_tool_registrar_decision()


def fallback_decision(motivo: str = "salida_invalida") -> DecisionIncidente:
    """
    `motivo` distingue en el log JSONL un fallback por error real de
    infraestructura/API ("error_llm") de uno por salida del modelo que no
    pasó la validación Pydantic ("salida_invalida") — ambos se despachan
    igual (ninguno / requiere aprobación humana) pero no deben leerse como
    si el LLM hubiera decidido genuinamente "no hacer nada".
    """
    return DecisionIncidente(
        tipo_incidente="no_determinada",
        severidad="baja",
        tecnica_mitre="T1190",
        confianza="baja",
        accion_recomendada="ninguno",
        justificacion=(
            f"[{motivo}] La decisión no pudo obtenerse/validarse de forma segura "
            "y se exige revisión humana."
        ),
        requiere_aprobacion_humana=True,
    )


def registrar_decision_log(decision: DecisionIncidente, alert_id: str, modelo_llm: str, latencia_llm_ms: float, despacho_tracecat_ok: bool) -> None:
    payload = {
        "timestamp_utc": datetime.utcnow().isoformat() + "Z",
        "alert_id": alert_id,
        "modelo_llm": modelo_llm,
        "tipo_incidente": decision.tipo_incidente,
        "severidad": decision.severidad,
        "tecnica_mitre": decision.tecnica_mitre,
        "confianza": decision.confianza,
        "accion_recomendada": decision.accion_recomendada,
        "requiere_aprobacion_humana": decision.requiere_aprobacion_humana,
        "justificacion": decision.justificacion,
        "latencia_llm_ms": round(latencia_llm_ms, 2),
        "despacho_tracecat_ok": despacho_tracecat_ok,
    }
    with LOG_DECISIONES_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, ensure_ascii=False) + "\n")


def parsear_decision_tool(response_obj: Any) -> Optional[DecisionIncidente]:
    content = getattr(response_obj, "content", [])
    for block in content:
        block_type = getattr(block, "type", None)
        block_name = getattr(block, "name", None)
        if block_type == "tool_use" and block_name == "registrar_decision_incidente":
            try:
                return DecisionIncidente(**getattr(block, "input", {}))
            except ValidationError as exc:
                logging.exception("Salida estructurada de Claude inválida: %s", exc)
                return None
    return None

async def despachar_tracecat(
    alerta_id: str,
    playbook: str,
    severidad: str,
    src_ip: str,
    rule_description: str,
    analisis: str,
    decision: Optional[DecisionIncidente] = None,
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
    if decision is not None:
        payload["tecnica_mitre"] = decision.tecnica_mitre
        payload["confianza"] = decision.confianza
        payload["justificacion"] = decision.justificacion
        payload["requiere_aprobacion_humana"] = decision.requiere_aprobacion_humana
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
    tecnica_mitre:          Optional[str] = None
    confianza:              Optional[str] = None
    justificacion:          Optional[str] = None
    requiere_aprobacion_humana: Optional[bool] = None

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


SYSTEM_PROMPT_DECISION = """Eres un analista de ciberseguridad. Debes responder \
únicamente usando el tool registrar_decision_incidente, cumpliendo cinco \
funciones sobre la alerta recibida:
1. Clasificar el tipo de incidente (tipo_incidente).
2. Evaluar la severidad (severidad).
3. Mapear la técnica MITRE ATT&CK correspondiente (tecnica_mitre). Usa como \
guía orientativa el siguiente mapeo para los vectores validados en el \
laboratorio — contrástalo contra el contexto real de la alerta, no lo cites \
de memoria sin mirar la evidencia:
   - SQL Injection, XSS, Path Traversal e inyección de comandos, como \
intentos de explotación de la aplicación pública → T1190 (Exploit \
Public-Facing Application).
   - Si el contexto de la alerta indica ejecución de comandos posterior a \
la explotación inicial → T1059 (Command and Scripting Interpreter).
   - Fuerza bruta de credenciales → T1110 (Brute Force).
4. Elegir una acción del catálogo permitido: bloqueo_ip, aislamiento_host, \
monitoreo_extendido, ninguno.
5. Justificar la decisión en 1-3 frases (justificacion), basada en la \
evidencia disponible en el contexto, no en suposiciones."""


async def _llm_decision_tool_use(
    alerta_id: str, prompt: str, contexto: str
) -> tuple[DecisionIncidente, float]:
    if LLM_PROVIDER != "anthropic":
        raise HTTPException(status_code=400, detail="La validación estructurada por tool use está implementada solo para Anthropic en esta rama.")

    client = AsyncAnthropic(api_key=ANTHROPIC_API_KEY)
    inicio = time.perf_counter()
    try:
        respuesta = await client.messages.create(
            model=LLM_MODEL_NAME,
            max_tokens=1000,
            system=SYSTEM_PROMPT_DECISION,
            messages=[{"role": "user", "content": prompt + "\n\nCONTEXTO DE ALERTA:\n" + contexto}],
            tools=[TOOL_REGISTRAR_DECISION],
            tool_choice={"type": "tool", "name": "registrar_decision_incidente"},
        )
        decision = parsear_decision_tool(respuesta)
        if decision is None:
            decision = fallback_decision(motivo="salida_invalida")
        if decision.confianza == "baja":
            decision.requiere_aprobacion_humana = True
        if decision.accion_recomendada == "aislamiento_host":
            decision.requiere_aprobacion_humana = True
        return decision, (time.perf_counter() - inicio) * 1000
    except Exception as exc:
        logging.exception("Error en tool use de Claude: %s", exc)
        return fallback_decision(motivo="error_llm"), (time.perf_counter() - inicio) * 1000

@app.post("/analizar", response_model=AnalisisResponse)
async def analizar(incidente: IncidenteRequest):
    """
    Recibe la predicción ya hecha por modelo-ml
    y genera el análisis semántico con el LLM.
    """
    inicio = time.time()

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
        features_ordenadas = sorted(
            incidente.features.items(),
            key=lambda x: abs(x[1]),
            reverse=True
        )[:10]
        features_resumen = "\n".join(
            f"  - {k}: {v:.4f}" for k, v in features_ordenadas
        )
        contexto = (
            f"ALERTA ID: {incidente.alerta_id}\n"
            f"CLASIFICACIÓN ML: {incidente.etiqueta} (probabilidad: {incidente.probabilidad_ataque:.1%})\n"
            f"CONFIANZA DEL MODELO: {incidente.confianza}\n"
            f"TIMESTAMP: {incidente.timestamp or datetime.now().isoformat()}\n"
            f"FEATURES RELEVANTES DEL TRÁFICO:\n{features_resumen}"
        )
        prompt = (
            "Analiza el siguiente incidente de seguridad detectado en un sistema web. "
            "Devuelve la decisión usando el tool registrar_decision_incidente. "
            "Clasifica, evalúa severidad, contextualiza técnicamente con MITRE si existe evidencia suficiente, "
            "elige una acción del catálogo permitido y Justifica la decisión en 1-3 frases."
        )
        decision, latencia_llm_ms = await _llm_decision_tool_use(incidente.alerta_id, prompt, contexto)
        analisis_texto = (
            f"tipo_incidente={decision.tipo_incidente}\n"
            f"severidad={decision.severidad}\n"
            f"tecnica_mitre={decision.tecnica_mitre}\n"
            f"confianza={decision.confianza}\n"
            f"accion_recomendada={decision.accion_recomendada}\n"
            f"justificacion={decision.justificacion}\n"
            f"requiere_aprobacion_humana={decision.requiere_aprobacion_humana}"
        )
        registrar_decision_log(
            decision=decision,
            alert_id=incidente.alerta_id,
            modelo_llm=LLM_MODEL_NAME,
            latencia_llm_ms=latencia_llm_ms,
            despacho_tracecat_ok=False,  # la ruta /analizar (flujo ML) no despacha a Tracecat
        )
        tiempo = (time.time() - inicio) * 1000
        return AnalisisResponse(
            alerta_id=incidente.alerta_id,
            analisis=analisis_texto,
            playbook_sugerido=decision.accion_recomendada,
            tiempo_analisis_ms=round(tiempo, 2),
            timestamp_respuesta=datetime.now().isoformat(),
            llm_disponible=True,
            tecnica_mitre=decision.tecnica_mitre,
            confianza=decision.confianza,
            justificacion=decision.justificacion,
            requiere_aprobacion_humana=decision.requiere_aprobacion_humana,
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
        contexto = (
            f"ALERTA ID: {alerta.alerta_id}\n"
            f"REGLA WAZUH: {alerta.rule_id} (nivel {alerta.rule_level})\n"
            f"DESCRIPCIÓN: {alerta.rule_description}\n"
            f"CATEGORÍA: {', '.join(alerta.rule_groups) or 'N/A'}\n"
            f"IP ORIGEN: {alerta.src_ip}\n"
            f"URL/RECURSO AFECTADO: {alerta.url}\n"
            f"TIMESTAMP: {alerta.timestamp or datetime.now().isoformat()}\n"
        )
        prompt = (
            "Analiza el siguiente incidente de seguridad detectado por firma en un sistema web. "
            "Debe responder usando el tool registrar_decision_incidente. "
            "Clasifica el incidente, determina la severidad, contextualiza con MITRE ATT&CK solo si hay evidencia suficiente, "
            "elige una acción del catálogo permitido y justifica brevemente la decisión."
        )
        decision, latencia_llm_ms = await _llm_decision_tool_use(alerta.alerta_id, prompt, contexto)
        if decision.confianza == "baja":
            decision.requiere_aprobacion_humana = True
        if decision.accion_recomendada == "aislamiento_host":
            decision.requiere_aprobacion_humana = True

        analisis_texto = (
            f"tipo_incidente={decision.tipo_incidente}\n"
            f"severidad={decision.severidad}\n"
            f"tecnica_mitre={decision.tecnica_mitre}\n"
            f"confianza={decision.confianza}\n"
            f"accion_recomendada={decision.accion_recomendada}\n"
            f"justificacion={decision.justificacion}\n"
            f"requiere_aprobacion_humana={decision.requiere_aprobacion_humana}"
        )

        tracecat_result = None
        if decision.accion_recomendada != "ninguno":
            # Verificado contra el workflow publicado (wf_5lXQ3BDpIww8HVo6tQuJ4y,
            # v5): todo run_if rutea por TRIGGER.playbook, nunca por
            # TRIGGER.severity — el campo solo se usa como valor informativo
            # en los logs de Tracecat y en bloqueo-ip-tesis.log. Es seguro
            # enviar la severidad categórica real del LLM.
            tracecat_result = await despachar_tracecat(
                alerta_id=alerta.alerta_id,
                playbook=decision.accion_recomendada,
                severidad=decision.severidad,
                src_ip=alerta.src_ip,
                rule_description=alerta.rule_description,
                analisis=analisis_texto,
                decision=decision,
            )
            registrar_decision_log(
                decision=decision,
                alert_id=alerta.alerta_id,
                modelo_llm=LLM_MODEL_NAME,
                latencia_llm_ms=latencia_llm_ms,
                despacho_tracecat_ok=tracecat_result.get("status") == "dispatched" if tracecat_result else False,
            )
        else:
            registrar_decision_log(
                decision=decision,
                alert_id=alerta.alerta_id,
                modelo_llm=LLM_MODEL_NAME,
                latencia_llm_ms=latencia_llm_ms,
                despacho_tracecat_ok=False,
            )

    except Exception as e:
        logging.exception("Error LLM durante alerta_web: %s", e)
        raise HTTPException(status_code=500, detail=f"Error LLM: {str(e)}")

    mttr_ms = round((time.time() - inicio) * 1000 + alerta.detection_latency_ms, 2)

    return {
        "alerta_id":          alerta.alerta_id,
        "rule_id":            alerta.rule_id,
        "analisis":           analisis_texto,
        "playbook_sugerido":  decision.accion_recomendada,
        "mttd_ms":            alerta.detection_latency_ms,
        "mttr_ms":            mttr_ms,
        "tracecat_dispatch":  tracecat_result,
        "tecnica_mitre":      decision.tecnica_mitre,
        "confianza":          decision.confianza,
        "justificacion":      decision.justificacion,
        "requiere_aprobacion_humana": decision.requiere_aprobacion_humana,
        "timestamp_respuesta": datetime.now().isoformat(),
    }