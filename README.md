# Phishing Detection Chrome Extension (Manifest V3 + ML Backend)

**Team:** Ashwith A • Sudeep Kumar • CH S Prasad • Bhiram Uday Kiran Reddy

Real-time malicious URL analysis, multi-signal feature extraction (`38` Lexical, Domain/SSL, and DOM Page Inspection features), and automated credential theft prevention for Google Chrome.

## Architecture
1. **URL Interception (`extension/background.js`)**: Manifest V3 service worker captures active tab navigations via `chrome.webNavigation` and coordinates page telemetry.
2. **DOM Page Inspection (`extension/content.js`)**: Inspects cross-domain form actions, password fields, hidden iframes, mismatched favicon origins, and external resource counts.
3. **ML Inference Server (`backend/server.py`)**: FastAPI server scoring `38` combined URL + DOM features using a trained `scikit-learn` ensemble (`backend/models/best_model.joblib`), with an offline JS heuristic fallback in the extension when the local server is stopped.
4. **Warning Overlay & Popup (`extension/overlay.css`, `extension/popup.html`)**: Injects an in-page warning banner that guards password form submissions and displays a live probability breakdown in the popup.

## Setup & Usage

### 1. Start the Python ML Backend
```powershell
# Train / benchmark Random Forest, Gradient Boosting, and Logistic Regression
.\.venv\Scripts\python.exe -m backend.train

# Start the FastAPI inference server on http://127.0.0.1:8085
.\.venv\Scripts\python.exe -m backend.server
```

### 2. Load the Chrome Extension (Manifest V3)
1. Open Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder inside this repository.

### 3. Run Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
