# Enhancing Cybersecurity with SIEM & Machine Learning in Security Onion

This repository contains my MSc thesis project, completed as part of my masters in Computer Networks and systems Security. The project explores how **machine learning can be combined with SIEM tools** to improve the accuracy and efficiency of threat detection in a SOC (Security Operations Center) environment.

## Project Overview
Security Onion was used as the SIEM platform to collect and manage network telemetry. On top of this, I developed and trained **RandomForest and XGBoost models** to analyze the CIC-IDS dataset, which simulates real-world attack traffic. The goal was to show how machine learning can help a SOC team detect threats more effectively while reducing false positives.

The project was designed around four main steps:
1. **Data preparation and model training** – preprocessing CIC-IDS features and training RandomForest and XGBoost models.  
2. **Integration with Security Onion data** – aligning SIEM logs and ML predictions to create a combined detection workflow.  
3. **Real-time pipeline** – building a feature extractor for PCAP traffic, with results sent to a **Flask API** that serves the trained ML models.  
4. **Automated response demo** – showing how detections could trigger security changes automatically, such as disabling weak SSH authentication.  

## Key Outcomes
- Demonstrated that **ML-enhanced Security Onion** can improve detection accuracy compared to baseline alerts.  
- Showed how **false positives can be reduced** with model-driven decisions.  
- Built a working prototype that connects **SIEM logs, ML models, and automated response** in a single workflow.  

## Repository Contents
- `docs/Final_Thesis.pdf` – full MSc thesis (methodology, experiments, results).  
- `src/train_model.py` – training and evaluation of RandomForest & XGBoost models.  
- `src/serve_flask.py` – Flask API to load trained models and provide predictions.  
- `src/pcap_realtime_processor.py` – feature extraction from PCAP traffic for real-time analysis.  
- `src/auto_response.py` – demo script showing automated SSH hardening as a response action.  
- `requirements.txt` – list of Python dependencies.  

---

This project shows how traditional SIEM workflows can be extended with **machine learning and automation** to build a more proactive and effective SOC. Full details of the research and implementation can be found in the thesis.
