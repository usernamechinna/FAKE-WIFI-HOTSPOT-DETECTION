# WiFi Guardian

## Desktop quick start

Run the seven-page Tkinter application with the existing environment.

~~~powershell
.\.venv311\Scripts\python.exe desktop.py
~~~

Choose **Live Scan > Synthetic demo** for a walkthrough, or **Read Windows AP listing** for a manual snapshot. Open **ML Analytics** for the model workflow. The desktop uses in-memory models and NetworkX. The preserved web app has separate persistence and Neo4j controls. See [the handoff](HANDOFF.md) for the tested workflow.

## Existing web application


WiFi Guardian reviews Wi-Fi observations from the Windows adapter, approved CSV datasets, and supervised laboratory exports. The local Streamlit app includes Dashboard, Live Scan, Threat Detection, Trusted Networks, Knowledge Graph, ML Analytics, and Hardware Settings.

[Requirements, verification and next steps](PRD.md)

## What we built

| Area | Implemented |
| --- | --- |
| Input modes | On-demand Windows Wi-Fi discovery, approved dataset CSV import, approved lab CSV import, and a synthetic demo |
| Detection | Trusted access-point matching, security metadata checks, and explainable Trusted, Unverified, and High risk results |
| Trust and history | SQLite for trusted records and timestamped detection history, with HMAC-SHA256 integrity tags for trusted records |
| Graph | NetworkX relationship checks and a Plotly graph, with sync to Neo4j Community Edition |
| Machine learning | Train, save, and evaluate Isolation Forest and One-Class SVM through ML Analytics |
| Interface | Seven Streamlit pages, with the earlier React prototype under `frontend/` |

Current verification is recorded in [the PRD](PRD.md). Earlier development-machine results are historical.

**Continuing on another laptop?** [Open the project handoff](HANDOFF.md) for the transfer checklist, setup commands, verification steps, and remaining work.

## Run the existing web application

From the repository root in PowerShell:

```powershell
py -3.11 -m venv .venv311
.\.venv311\Scripts\python.exe -m pip install -r requirements.txt
.\.venv311\Scripts\python.exe -m streamlit run app.py
```

Open http://127.0.0.1:8501. Start with **Live Scan > Synthetic demo** to try the workflow without hardware or approved data. **Windows adapter** reads the adapter listing on demand. The scanner recognizes English Windows output and reports when the adapter, Windows location permissions, or output format prevent scanning. Windows signal percentage is kept separate from measured RSSI.

## Data and models

Use UTF-8 CSV with `ssid` and `bssid` headers. Optional columns are `security`, `rssi` (dBm), `signal_percent`, `channel`, `band`, `frequency_mhz`, `timestamp` (ISO 8601 with time zone), `vendor`, and `label`. See `datasets/demo.csv` for the format. Convert approved Pineapple exports into those columns before import. Leave unavailable fields blank.

In **ML Analytics**, train with 10 to 5,000 observations labeled `legitimate`. Evaluate on a separately collected file with both `legitimate` and `suspicious` labels. Keep train and test observations separate when preparing data. Both models use channel and security features that Windows and CSV inputs share. The metrics table reports per-model precision, recall, F1, false-positive rate, inference time, serialized size, and Python-traced peak allocation during inference. The traced allocation excludes some native-library memory.

The dashboard treats a conflicting trusted relationship or two anomaly votes on weak security as high risk. Unmatched observations and other warnings appear as unverified. A trusted match describes the stored relationship. Authentication of the broadcasting access point requires additional evidence.

## Local storage and Neo4j

SQLite stores recent scan history and trusted records under `data/`. An HMAC-SHA256 tag authenticates each trusted record. Keep `data/`, its signing key, the local `.env`, and saved models under your user account's filesystem permissions. Keep the signing key with any database backup. The dashboard binds to loopback and assumes a single local operator.

NetworkX builds and checks the graph from verified SQLite records. To mirror those relationships into the dedicated local Neo4j instance, put these values in the repository's ignored `.env` file:

```dotenv
NEO4J_URI=bolt://127.0.0.1:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=choose-a-private-password
```

Start Docker Desktop, run `docker compose up -d`, then select **Knowledge Graph > Sync verified relationships to Neo4j**. Each sync replaces the app-owned graph snapshot. Use the dedicated instance defined in `compose.yaml`.

## Project layout

```text
app.py                Streamlit pages and workflow
src/
  scanner/            Windows discovery and approved CSV import
  cybersecurity/      HMAC and explainable detection rules
  graph/              NetworkX verification and Neo4j sync
  ml/                 Feature extraction, models, and evaluation
  preprocessing.py    Shared observation schema
  storage.py          SQLite history and trusted records
datasets/demo.csv     Synthetic demonstration observations
tests/                Pipeline regression tests
compose.yaml          Local Neo4j Community service
frontend/             Earlier React prototype
```

Run tests with `.\.venv311\Scripts\python.exe -m unittest discover -s tests -v`. Python, Pylance, and Rainbow CSV are listed in `.vscode/extensions.json`.

See the [remaining work in the project handoff](HANDOFF.md#remaining-work) for Pineapple compatibility, supervised capture, and model validation on representative approved observations.
