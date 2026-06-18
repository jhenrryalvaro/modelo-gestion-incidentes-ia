pip install pandas numpy scikit-learn matplotlib seaborn joblib fastapi uvicorn
python 01_preprocesamiento_cicids2017.py   # limpia y prepara datos
python 02_entrenamiento_modelo.py          # entrena y evalúa
uvicorn 03_api_modelo:app --port 8000      # levanta la API
