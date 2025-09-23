# security-onion-siem-ml-detection

Code split from a single project file into clean modules:

- `src/train_model.py` — data prep, training (RandomForest & XGBoost), evaluation, save artifacts
- `src/serve_flask.py` — Flask API to load saved model + predict
- `src/pcap_realtime_processor.py` — monitors rolling PCAPs, extracts features, posts to API
- `src/auto_response.py` — demo automated response (SSH hardening toggle)

> Add your datasets next to the scripts or adjust paths in `train_model.py`.

## Quick start
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# Train
python src/train_model.py

# Serve model
python src/serve_flask.py

# (Optional) Process PCAPs
python src/pcap_realtime_processor.py
```
