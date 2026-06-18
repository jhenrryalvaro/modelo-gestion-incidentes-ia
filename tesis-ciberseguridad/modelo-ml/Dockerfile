# ============================================================
# Dockerfile — Modelo ML (FastAPI + Scikit-learn)
# ============================================================
FROM python:3.11-slim

WORKDIR /app

# Dependencias del sistema
RUN apt-get update && apt-get install -y \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Dependencias Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Código fuente (también montado como volumen en desarrollo)
COPY app/ .

EXPOSE 8000

# Uvicorn con reload para desarrollo
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
