# AEGIS — AI Self-Healing Adaptive Firewall

> An intelligent Network Intrusion Detection System (NIDS) powered by ensemble machine learning, with autonomous firewall response and natural language threat analysis.

---

## Overview

AEGIS is a full-stack cybersecurity platform that detects network intrusions in real time, generates adaptive firewall rules automatically, and explains threats in plain English using the Gemini API. Trained on the CICIDS 2018 dataset, the system achieves **~98.7% accuracy** using a Gradient Boosting classifier selected from a field of 9+ models.

The project combines a Python/Flask backend for ML inference and firewall orchestration with a React/Recharts frontend dashboard for live monitoring and analysis.

---

## Features

- **ML-Based Intrusion Detection** — Gradient Boosting model trained on CICIDS 2018, selected after benchmarking 9+ classifiers
- **Self-Healing Firewall** — Automatically generates and applies `iptables` rules upon attack detection
- **Natural Language Threat Analysis** — Gemini API integration explains detected threats in human-readable summaries
- **Real-Time Dashboard** — React frontend with live traffic charts, model metrics, and alert feed
- **Model Benchmarking Suite** — Full comparison of classifiers with F1, ROC-AUC, precision-recall, and calibration curves

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    React Frontend                        │
│         (AEGIS_Dashboard.jsx / main.jsx)                │
│   Live charts · Alert feed · Model comparison UI        │
└────────────────────┬────────────────────────────────────┘
                     │ HTTP / REST
┌────────────────────▼────────────────────────────────────┐
│                  Flask Backend (ids.py)                  │
│   ML inference · Threat classification · Gemini API     │
└──────────┬──────────────────────────────┬───────────────┘
           │                              │
┌──────────▼──────────┐     ┌────────────▼────────────────┐
│  best_nids_model    │     │     firewall_core.py         │
│     .joblib         │     │  iptables rule generation   │
│  (Gradient Boost)   │     │  & self-healing response    │
└─────────────────────┘     └─────────────────────────────┘
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| ML / Training | Python, scikit-learn, CICIDS 2018 dataset |
| Backend | Python, Flask |
| Firewall Engine | `iptables`, `firewall_core.py` |
| AI Analysis | Google Gemini API |
| Frontend | React, Recharts, Vite |
| Model Storage | joblib |

---

## File Structure

```
├── ids.py                          # Flask backend — inference, API routes
├── firewall_core.py                # Firewall rule engine
├── AEGIS_Dashboard.jsx             # Main React dashboard component
├── main.jsx                        # React entry point
├── index.html                      # HTML shell
├── dashboard.html                  # Standalone HTML dashboard
├── vite.config.js                  # Vite build config
├── package.json
├── best_nids_model.joblib          # Trained Gradient Boosting model
├── model_comparison_results.csv    # Benchmarking results across classifiers
├── GradientBoosting_tuning_results.csv
├── research_results.txt            # Experiment logs
├── aegis.log / firewall.log        # Runtime logs
└── [evaluation plots]
    ├── confusion_matrix.png
    ├── confusion_matrix_normalized.png
    ├── roc_curves.png
    ├── precision_recall_curves.png
    ├── calibration_curves.png
    ├── feature_importance.png
    ├── cumulative_importance.png
    └── model_comparison_f1.png
```

---

## Getting Started

### Prerequisites

- Python 3.9+
- Node.js 18+
- `iptables` (Linux, requires root for firewall actions)
- Google Gemini API key

### Backend Setup

```bash
# Install Python dependencies
pip install flask scikit-learn pandas numpy joblib google-generativeai

# Set your Gemini API key
export GEMINI_API_KEY="your_api_key_here"

# Start the Flask server
python ids.py
```

### Frontend Setup

```bash
# Install dependencies
npm install

# Start the dev server
npm run dev
```

The dashboard will be available at `http://localhost:5173`.

---

## Model Performance

The final model was selected after comparing 9+ classifiers on the CICIDS 2018 dataset.

| Metric | Score |
|---|---|
| Accuracy | ~98.7% |
| Model | Gradient Boosting |
| Dataset | CICIDS 2018 |

Full comparison results are available in `model_comparison_results.csv` and visualized in `model_comparison_f1.png`.

---

## Self-Healing Mechanism

When a threat is detected above the confidence threshold, AEGIS:

1. Classifies the attack type (DDoS, PortScan, Brute Force, etc.)
2. Passes threat context to the Gemini API for natural language explanation
3. Calls `firewall_core.py` to generate a targeted `iptables` rule
4. Applies the rule automatically and logs the action to `firewall.log`

---

## Dataset

Trained on the **CICIDS 2018** (Canadian Institute for Cybersecurity Intrusion Detection Evaluation Dataset), which includes labeled network flows for common attack categories:

- DoS / DDoS
- Brute Force (FTP, SSH)
- Web Attacks
- Infiltration
- Botnet

---

## Logs

- `aegis.log` — IDS inference and classification events
- `firewall.log` — Firewall rule applications and self-healing events

---

## Author

**Ashutosh** — [github.com/ashu751](https://github.com/ashu751)

B.Tech Computer Science, Bennett University  
PR & Outreach Head, Alan Turing Club

---

## License

This project is for academic and research purposes.
