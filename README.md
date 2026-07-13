# IA-XIDS: Imbalance-Aware Explainable Intrusion Detection System with Real-Time Monitoring and Splunk Integration

An enterprise-grade, full-stack, flow-level Network Intrusion Detection System (NIDS) designed to solve the class imbalance problem in cybersecurity datasets, provide transparent explanations for automated machine learning decisions using SHAP (SHapley Additive exPlanations), and integrate directly with Security Operations Center (SOC) workflows via Splunk, Slack Webhooks, and automatic local firewall mitigation.

---

## 📖 Project Overview

Modern network environments are constantly threatened by increasingly sophisticated cyberattacks. Traditional Intrusion Detection Systems (IDS) often fail to detect rare but critical attacks (such as Remote-to-Local (R2L) and User-to-Root (U2R)) due to extreme class imbalance in training data. Furthermore, state-of-the-art machine learning models typically operate as "black boxes," leaving security analysts unable to verify why an alert was flagged.

**IA-XIDS** is a research-backed, deployable solution that addresses these vulnerabilities:
*   **Imbalance Handling**: Combines Synthetic Minority Oversampling Technique (SMOTE) with Random Undersampling (RUS) to balance datasets (CICIDS2017, NSL-KDD, UNSW-NB15, BoT-IoT) before training high-performance XGBoost ensemble classifiers.
*   **Explainable AI (XAI)**: Enriches detections with local SHAP values to expose the top contributing packet parameters (e.g., source/destination bytes, packet volume, protocol) for every generated alert.
*   **Real-Time & Hybrid Ingestion**: Listens to live local network interfaces (via Scapy), processes offline PCAPs, or accepts flow streams through high-throughput REST APIs.
*   **Active Auto-Mitigation**: Implements a tiered, explained mitigation engine that dynamically writes and unblocks local firewall rules (via Windows `netsh`) for high-confidence threats.
*   **SOC & SIEM Ready**: Feeds real-time alerts into a Next.js 14 dark-mode dashboard via WebSockets, forwards security events to Splunk using the HTTP Event Collector (HEC), and triggers automated Slack notifications for critical incidents.

---

## 🛠️ Technology Stack

The IA-XIDS platform is built using a modern, robust, and highly integrated technology stack designed for low-latency network telemetry processing, scalable machine learning, and interactive security operations:

*   **FastAPI**: The high-performance, asynchronous Python web framework powering the backend API endpoints, background tasks, and OpenAPI docs.
*   **React / Next.js**: The frontend library and framework (Next.js 14 App Router) providing a SOC-style dark-theme dashboard.
*   **XGBoost**: The gradient-boosting machine learning framework utilized to build the core ensemble classifier.
*   **SHAP (SHapley Additive exPlanations)**: The explainability engine used to generate mathematical, local feature attribution weights for every triggered alert.
*   **WebSockets**: Used for real-time, bidirectional communication to stream incoming network alerts immediately to the frontend dashboard.
*   **Splunk HEC (HTTP Event Collector)**: Directly indexes NIDS alerts into Splunk for centralized search and visual monitoring.
*   **SQLite (`alerts.db`)**: Local relational database storing analyst feedback logs, drift snapshots, training runs, and alert metrics.
*   **Scikit-learn**: Used for dataset preprocessing pipelines, data scaling, metrics computation, and evaluation splits.

---

## 🖥️ Core Dashboard Modules & System Features

Beyond raw classification, IA-XIDS is a comprehensive incident response suite featuring:

*   **SOC Dashboard**: A command center with real-time statistics (using Recharts) for alert volumes, severity breakdowns, and top attacker source IPs, alongside interactive ML performance metrics.
*   **Real-Time Alerts**: A WebSocket-driven stream displaying incoming alerts, severity levels, confidence scores, and automated mitigation actions.
*   **Explainability**: Interactive SHAP attribution panels explaining exactly *why* a flow was flagged by highlighting the top contributing packet parameters (e.g. byte size, packet volumes).
*   **Feedback Module**: A SOC-analyst labeling loop allowing analysts to submit corrected labels and audit logs for model retraining.
*   **IP Blocker (Auto-Mitigation)**: A dynamic firewall control center. The backend dynamically invokes Windows `netsh` (or Linux `iptables`) to quarantine offending IPs in real-time.
*   **Splunk Visualization**: Direct SIEM forwarding of security events under the `nids:alert` sourcetype to populate enterprise-level Splunk dashboards.

---

## 🏛️ System Architecture
![Architecture](<docs/Architecture Diagram.png>)


### Data Flow Execution Model

![Data Flow](docs/Workflow.png)

---

## 📁 Repository Structure

```
nids-app/
├── backend/
│   ├── app/
│   │   ├── config.py             # Global environmental configurations
│   │   ├── database.py           # SQLite/PostgreSQL connection pool & base setup
│   │   ├── main.py               # FastAPI entry point, background loops, & websocket manager
│   │   ├── models.py             # Pydantic (data schemas) & SQLAlchemy (DB tables)
│   │   ├── security_config.py    # Local firewall whitelists & quarantine timers
│   │   ├── ws_manager.py         # Thread-safe WebSocket connection broadcaster
│   │   ├── core/
│   │   │   ├── auth.py           # JWT generation, token verification, and bcrypt hashing
│   │   │   ├── logging.py        # Structured application logger
│   │   │   └── validation.py     # Schema validators for inbound flow inputs
│   │   ├── data/
│   │   │   ├── dataset_mapper.py # Maps dataset categories dynamically
│   │   │   ├── datasets.py       # Raw dataset parsers (CICIDS, NSL-KDD, UNSW-NB15)
│   │   │   ├── features.py       # Helper functions to convert flow attributes to ML matrices
│   │   │   └── load_all_datasets.py # Global dataset loader
│   │   ├── ml/
│   │   │   ├── attack_categories.py # MITRE ATT&CK techniques & severity configurations
│   │   │   ├── explainability.py # Local/global SHAP explainer & attribute calculation
│   │   │   ├── inference.py      # Classification engine, uncertainty calculator, & rule fallback
│   │   │   ├── svm_pipeline.py   # Baseline Support Vector Machine training pipeline
│   │   │   └── train_pipeline.py # Imbalance-aware XGBoost training pipeline (SMOTE + RUS)
│   │   ├── routers/
│   │   │   ├── auth_router.py    # Login / Register endpoints
│   │   │   ├── explain_router.py # SHAP XAI & Drift monitoring endpoints
│   │   │   ├── feedback_router.py# Analyst feedback loop ingestion
│   │   │   ├── ingest_router.py  # Ingestion router (Batch, PCAP, Scapy Live sniffing)
│   │   │   └── training_router.py# Async training triggers & historical run logs
│   │   └── services/
│   │       ├── alerts.py         # Correlation, aggregation, & deduplication logic
│   │       ├── drift.py          # Adaptive p-value t-test drift monitoring
│   │       ├── firewall.py       # netsh Command wrapper to inject system blocking rules
│   │       ├── mitigation.py     # Tiered decision logic & quarantine loop
│   │       ├── notifications.py  # Slack incoming webhook dispatcher
│   │       └── splunk_hec.py     # Splunk HTTP Event Collector payload forwarder
│   ├── scripts/
│   │   ├── create_user.py        # Generates default 'admin' account credentials
│   │   ├── evaluate_model.py     # Model evaluation and confusion matrix generator
│   │   └── train_model.py        # CLI interface to train classifiers on CSV files
│   └── requirements.txt          # Python packages
├── frontend/
│   ├── app/                      # Next.js 14 App Router
│   │   ├── globals.css           # Styling directives, color variables, & dark theme
│   │   ├── layout.tsx            # Main HTML wrapper & navigation provider
│   │   ├── page.tsx              # Splash portal page
│   │   ├── login/                # Authentication page (stores token in localStorage)
│   │   └── dashboard/            # Core SOC View
│   │       ├── page.tsx          # Real-time WebSockets alert table & Recharts visualizations
│   │       ├── explain/          # Local & Global SHAP visualization component
│   │       ├── feedback/         # Analyst labeling interface to refine models
│   │       ├── ipblocker/        # Active quarantine monitoring & manual firewall override
│   │       └── training/         # Dataset configuration interface & pipeline runner
│   ├── lib/
│   │   └── api.ts                # Fetch client wrapper mapping auth headers
│   ├── package.json              # Frontend package definitions
│   └── tailwind.config.js        # UI style tokens
├── .gitignore                    # Version control exclusions (ignores .venv, data, models, DBs)
└── README.md                     # Operator's handbook
```

---

## ⚡ Quick Start & Installation

### Prerequisites
*   **Python 3.10+** (Ensure Python is added to the system PATH)
*   **Node.js 18.0+** & **npm**
*   **Npcap/WinPcap** (Only required if using the live Scapy sniffing engine on Windows)
*   **Administrative/Root Privileges** (Required to apply local firewall rules via `netsh`)

---

### Step 1: Backend Setup

1.  Navigate to the `backend` directory:
    ```bash
    cd backend
    ```
2.  Create and activate a virtual environment:
    ```bash
    python -m venv .venv
    # Windows:
    .venv\Scripts\activate
    # Linux/macOS:
    source .venv/bin/activate
    ```
3.  Install core dependencies:
    ```bash
    pip install -r requirements.txt
    ```
4.  Ensure additional system dependencies are installed:
    ```bash
    # Resolve potential binary library conflicts:
    pip uninstall bcrypt -y
    pip install bcrypt==3.2.2
    pip install passlib --upgrade

    # Install machine learning, sampling, and visualization modules:
    pip install imbalanced-learn xgboost matplotlib seaborn shap
    ```
5.  Seed the database with a default administrator account (`admin` / `admin`):
    ```bash
    python scripts/create_user.py
    ```
6.  Start the FastAPI backend server:
    ```bash
    uvicorn app.main:app --host 0.0.0.0 --port 9000 --reload
    ```
    *The API will be available at `http://127.0.0.1:9000` and the interactive OpenAPI documentation at `http://127.0.0.1:9000/docs`.*

---

### Step 2: Frontend Setup

1.  Navigate to the `frontend` directory:
    ```bash
    cd frontend
    ```
2.  Install npm packages:
    ```bash
    npm install
    ```
3.  Configure environmental variables. Copy the example file and modify as needed:
    ```bash
    cp .env.local.example .env.local
    ```
    *Ensure `NEXT_PUBLIC_API_URL` points to `http://localhost:9000` and `NEXT_PUBLIC_WS_URL` points to `ws://localhost:9000`.*
4.  Run the Next.js development server:
    ```bash
    npm run dev
    ```
    *Open `http://localhost:3000` in your web browser. Click **Login** and log in using the credentials (`admin` / `admin`) to view the SOC dashboard.*

---

### Step 3: Simulating Traffic

To test the system without active attacks, use the built-in simulator tool to generate background traffic and simulated attack packets:
```bash
cd backend
# Activate virtual environment if not done:
.venv\Scripts\activate
python -m app.simulator
```
*This script will stream synthetic traffic flows to the ingestion endpoint. Check the Next.js dashboard to see alerts populated in real time.*

### Step 4: Generating & Sniffing Live Network Traffic

If you want to test the system's real-time interception capabilities on a physical network interface (rather than using the HTTP simulator), you can utilize the Scapy-based live sniffer.

#### 1. Live Sniffing Prerequisites
*   **Administrative / Root Privileges**: The backend process must be run with Administrator (Windows) or root (`sudo` on Linux) privileges to allow Scapy to bind to the network adapter.
*   **Packet Capture Library**: 
    *   **Windows**: Install [Npcap](https://npcap.com/) (ensure "Install Npcap in WinPcap API-compatible Mode" is checked).
    *   **Linux**: Install `libpcap` (usually pre-installed, or via `sudo apt-get install libpcap-dev`).

#### 2. Triggering Live Sniffing
Send a `POST` request to the backend live ingestion endpoint `/ingest/live`. You can do this via the interactive Swagger docs at `http://127.0.0.1:9000/docs` or using `curl`:

**Windows (PowerShell):**
```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9000/ingest/live" -ContentType "application/json" -Body '{"interface": "Ethernet", "packet_count": 250, "timeout": 15}'
```

**Linux/macOS (Bash):**
```bash
curl -X POST "http://127.0.0.1:9000/ingest/live" \
     -H "Content-Type: application/json" \
     -d '{"interface": "eth0", "packet_count": 250, "timeout": 15}'
```
*Note: Replace `"Ethernet"` or `"eth0"` with the active interface name of your machine. You can list available interfaces using `Get-NetAdapter` in PowerShell or `ifconfig` / `ip link` on Linux.*

#### 3. Generating Traffic on the Interface
While the sniffer is active (listening during the `timeout` window), generate network packets on that interface to feed the capture engine:

##### A. Normal Network Traffic (Benign)
Generate regular traffic by browsing websites or running a simple curl loop in another terminal window:
*   **Windows (PowerShell):**
    ```powershell
    for ($i=1; $i -le 20; $i++) { Invoke-WebRequest -Uri "https://www.google.com" -UseBasicParsing; Start-Sleep -Seconds 1 }
    ```
*   **Linux/macOS (Bash):**
    ```bash
    for i in {1..20}; do curl -s https://www.google.com > /dev/null; sleep 1; done
    ```

##### B. Attack / Anomalous Traffic (Simulating Port Scan / DoS)
To trigger the machine learning detection and see mitigation/alert actions on the dashboard, simulate network anomalies:
*   **Method 1: Local Port Scan (using Nmap)**
    Scan the host machine to generate a burst of TCP connection attempts:
    ```bash
    nmap -F 127.0.0.1
    ```
*   **Method 2: Synthetic Packet Injection (Python & Scapy)**
    Run a quick python command in your active virtual environment to send anomalous TCP packets:
    ```bash
    # Open Python REPL or run as a one-liner:
    python -c "from scapy.all import IP, TCP, send; [send(IP(dst='127.0.0.1')/TCP(dport=port, flags='S'), verbose=False) for port in range(20, 150)]"
    ```
    *This generates a rapid TCP SYN port scan across ports 20-150, which the XGBoost model and rule-based detectors will classify as an intrusion alert (e.g., Probe/PortScan).*

---

## Model Training & Dataset Configurations

The IA-XIDS system supports multi-dataset training, allowing you to train a unified model on **CICIDS2017**, **UNSW-NB15**, and **NSL-KDD** simultaneously.

### 1. Dataset Directory Setup
Before training, download the raw datasets and place the CSV files inside the `backend/app/data/raw/` directory:

*   **CICIDS2017**: Place all raw CSV files in `backend/app/data/raw/cicids/` (e.g., `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`).
*   **UNSW-NB15**: Place `UNSW_train.csv` and `UNSW_test.csv` in `backend/app/data/raw/`.
*   **NSL-KDD**: Place `nslkdd_train.csv` and `nslkdd_test.csv` in `backend/app/data/raw/`.
*   **BoT-IoT**: Place `BoT-IoT` CSVs directly in `backend/app/data/raw/` (names containing "Bot" or "IoT").

*Alternatively, you can customize these paths using environment variables like `CICIDS_CSV`, `UNSW_CSV`, `NSLKDD_CSV`, and `BOTIOT_CSV` in your `.env` file.*

---

### 2. Training via CLI (Command Line Interface)
To trigger the complete training pipeline from your terminal:
1. Ensure your virtual environment is active:
   ```bash
   cd backend
   .venv\Scripts\activate
   ```
2. Run the training script:
   ```bash
   python scripts/train_model.py --mode multiclass --test-size 0.2 --val-size 0.1
   ```

#### What the CLI Training Pipeline Executes:
1. **Multi-Dataset Ingestion**: Scans `backend/app/data/raw/` and loads records dynamically through specialized loaders.
2. **Category Preprocessing & Label Alignment**: Cleans columns, maps protocols, groups extremely rare classes into an `other` class (to prevent SMOTE k-neighbor errors), and encodes targets sequentially.
3. **Hybrid Class Imbalance Balancing**:
   * **Random Undersampling (RUS)**: Crops massive majority classes (e.g., normal/benign traffic) to a maximum of 150,000 samples to keep training memory-efficient.
   * **SMOTE (Synthetic Minority Oversampling)**: Synthetically increases minority classes (like R2L and U2R) up to a balanced target size (max 50,000 samples, limiting max oversampling to a 100x multiplier to prevent noise).
4. **Model Comparison & Fitting**: Fits an **XGBoost Classifier** (with histogram tree-building speedups and multi-core utilization) and compares it against a Random Forest model.
5. **Global SHAP Explanation**: Samples 1,000 objects from the training set, runs the SHAP Explainer, collapses multiclass values, and saves the global feature coefficients to `models/global_feature_importance.json` for dashboard visualization.
6. **Artifact Generation**: Saves:
   * The trained classifier bundle: `models/detector_{timestamp}.joblib`
   * Feature mapping schema: `models/feature_columns.json`
   * Dashboard statistics: `models/latest_metrics.json`
   * Historic logs: `models/training_history.json`

---

### 3. Training via the Next.js Dashboard
Instead of using terminal scripts, security analysts can trigger training directly from the UI:
1. Navigate to the **Training** tab on the SOC Dashboard (`http://localhost:3000/dashboard/training`).
2. Select which datasets to train on (NSL-KDD, UNSW-NB15, CICIDS, BoT-IoT).
3. Specify hyperparameters (Test Size, Validation Size, Class Weight).
4. Click **Start Training Run** to launch an asynchronous background task on the backend server (`POST /api/training/run`).
5. Track progress in the **Training Runs** table. Once completed, the model's test Accuracy, Precision, Recall, Macro/Weighted F1, and class-wise recalls will update dynamically.

---

### 4. Deploying the New Model
Once a training run completes and generates a new model artifact (e.g., `models/detector_20260712_143000.joblib`):
1. Copy the filename of the newly generated model.
2. Update the `MODEL_PATH` variable in your `backend/.env` file:
   ```env
   MODEL_PATH="models/detector_20260712_143000.joblib"
   ```
3. Restart the backend FastAPI server so it loads the updated model at startup.

---

## ⚙️ Configuration (Environment Variables)

Create a `.env` file in the `backend` directory to override default values:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./alerts.db` | Target database connection URI. Set to `postgresql://user:pass@host:5432/db` for production. |
| `API_HOST` | `0.0.0.0` | Host IP address to bind FastAPI. |
| `API_PORT` | `9000` | Port to run the backend API. |
| `API_SECRET_KEY` | `nids-dev-secret-change-in-production` | Secret salt to sign JWT session cookies. |
| `REQUIRE_AUTH` | `false` | Set to `true` to require JWT authorization headers across all API endpoints. |
| `MODEL_PATH` | `models/detector.joblib` | Target ML model file path. |
| `MODEL_FEATURE_ORDER_PATH` | `models/feature_columns.json`| Feature mapping schema for alignment before inference. |
| `USE_RULE_FALLBACK` | `true` | Enables simple rule checking if model confidence is low or if no model is loaded. |
| `SPLUNK_HEC_URL` | *None* | Splunk HEC Endpoint (e.g. `https://splunk-host:8088/services/collector/event`). |
| `SPLUNK_HEC_TOKEN` | *None* | Authentication token for the Splunk collector. |
| `SPLUNK_INDEX` | `nids` | Destination index in Splunk. |
| `SLACK_WEBHOOK_URL` | *None* | Slack channel webhook incoming endpoint. |
| `DRIFT_WINDOW_SIZE` | `1000` | Sliding window of recent inputs to evaluate against baseline features. |
| `DRIFT_PVALUE_THRESHOLD`| `0.05` | Alpha threshold to trigger statistical drift flags. |

---

## 🔌 API Reference & Endpoints

### 🔑 Authentication (`/api/auth`)
*   `POST /api/auth/register`: Register a new analyst account.
*   `POST /api/auth/login`: Authenticate and receive a JWT token.

### 📥 Ingestion (`/ingest`)
*   `POST /ingest/flow`: Ingest a single flow record.
*   `POST /ingest/flows/batch`: Batch ingest up to 500 flows at once.
*   `POST /ingest/pcap`: Upload a `.pcap` file for extraction, ML inference, and SIEM logging.
*   `POST /ingest/live`: Sniff live packets from local interfaces using Scapy.
    *   **Body Schema**:
        ```json
        {
          "interface": "eth0",  // Change to 'Wi-Fi' or 'Ethernet' on Windows
          "packet_count": 250,
          "timeout": 15
        }
        ```

### 🧠 Explainability & Drift (`/api/explain`, `/api/drift`)
*   `GET /api/explain/global`: Returns the overall feature importance coefficients computed across the training dataset.
*   `POST /api/explain/alert/{alert_id}`: Computes local SHAP explanation values showing feature contribution to a specific alert.
*   `POST /api/explain/flow`: Explains a raw flow before database storage.
*   `GET /api/drift`: Computes current feature drift (t-test) by comparing recent traffic against the baseline.
*   `GET /api/drift/history`: Returns historical drift snapshots.

### 🛡️ Mitigation & Blockers (`/blocked-ips`)
*   `GET /blocked-ips`: Returns a list of currently blocked IPs and remaining lease times.

### 📈 Statistics & Alerts (`/api/alerts`, `/api/stats`)
*   `GET /api/alerts`: List alerts with filtering (`attack_type`, `severity`, time ranges) and sorting.
*   `GET /api/stats`: Get summary metrics (total counts, severity distribution, top source IPs, training performance stats) to populate UI graphs.

---

## 📊 Evaluation & Research Results

The research paper evaluates the performance of the proposed system (XGBoost + SMOTE/RUS) against traditional baseline classifiers:

### 1. Overall Performance Comparison
| Classifier Model | Accuracy (%) | Precision (%) | Recall (%) | F1-Score (%) |
| :--- | :---: | :---: | :---: | :---: |
| SVM (Baseline) | 87.3% | 92.1% | 87.4% | 89.7% |
| Random Forest | 92.7% | 92.5% | 92.8% | 90.1% |
| XGBoost (Unbalanced) | 93.4% | 94.8% | 95.2% | 92.5% |
| **XGBoost + SMOTE (IA-XIDS)** | **98.2%** | **95.3%** | **96.9%** | **94.1%** |

### 2. Class-wise Detection Metrics
| Target Attack Class | Precision | Recall | F1-Score | Prevalence / Support |
| :--- | :---: | :---: | :---: | :---: |
| **Normal** | 0.991 | 0.994 | 0.992 | 50,000 (Majority) |
| **DoS/DDoS** | 0.987 | 0.979 | 0.983 | 42,115 (High) |
| **Probe** | 0.982 | 0.975 | 0.978 | 5,828 (Medium) |
| **R2L** (Remote-to-Local) | 0.963 | 0.948 | **0.955** | 563 (Rare) |
| **U2R** (User-to-Root) | 0.941 | 0.923 | **0.932** | 26 (Critically Rare) |

### 3. Pipeline Processing Latency Budget
The end-to-end processing pipeline maintains low latency, rendering it viable for high-throughput enterprise routing.
```
+--------------------------+---------------------+
| Processing Component     | Avg Latency (ms)    |
+--------------------------+---------------------+
| Packet Capture & Parsing | 2.1 ms              |
| Feature Extraction       | 3.4 ms              |
| XGBoost Inference        | 1.8 ms              |
| SHAP Local Explanation   | 12.4 ms             |
| Splunk HEC Forwarding    | 8.6 ms              |
|                          |                     |
| Total E2E Latency Budget | 28.3 ms             |
+--------------------------+---------------------+
```
*   **Average End-to-End Latency**: 28.3 ms
*   **Average Inference Throughput**: ~15,000 flows/second (Inference only)
*   **Full pipeline throughput (including SHAP & Splunk HEC)**: ~700 events/second.

---

## 👥 Academic Credits & Contributors

This project was submitted as a Major Project Report in partial fulfillment of the requirements for the award of the degree of **Bachelor of Engineering in Computer Science and Engineering** at **Lords Institute of Engineering and Technology (UGC Autonomous)**, Hyderabad (Affiliated to Osmania University) during the academic year 2025 - 2026.

### Project Team Members
*   **Aqsa Ahmed** (Roll No: 160922733008)
*   **Syeda Farrah Naheed** (Roll No: 160922733014)
*   **Mariyam Fatima** (Roll No: 160922733035)
*   **Juveria Mohammed Etemad** (Roll No: 160922733050)

### Guidance
*   **Project Guide**: Dr. Syed Raziuddin (Professor and Head of Department, CSE)
*   **Principal**: Dr. Ravi Kishore Singh

---

## 📄 References & Datasets
1.  **CICIDS2017**: [Canadian Institute for Cybersecurity Dataset](https://www.unb.ca/cic/datasets/ids-2017.html)
2.  **UNSW-NB15**: [UNSW Network Intrusion Dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
3.  **NSL-KDD**: [NSL-KDD Dataset](https://www.unb.ca/cic/datasets/nsl.html)
4.  **MITRE ATT&CK**: [MITRE ATT&CK Matrix for Enterprise](https://attack.mitre.org/)
5.  **XGBoost**: *Chen, T., & Guestrin, C. (2016). XGBoost: A Scalable Tree Boosting System.*
6.  **SHAP**: *Lundberg, S. M., & Lee, S.-I. (2017). A unified approach to interpreting model predictions.*