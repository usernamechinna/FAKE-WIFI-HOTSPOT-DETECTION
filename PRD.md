# WiFi Guardian | Product requirements and verification

[Run instructions](README.md) · [Transfer checklist](HANDOFF.md)

## Purpose and acceptance boundary

A local academic tool for a single operator to review advertised Wi-Fi access points, explain differences from manually verified records and study anomaly models. Success for the software milestone means an operator can inspect a dated batch, understand a flag and reproduce the model demonstration without hardware. A separate research milestone requires independent ground truth. No automatic connection, packet capture, client enumeration, deauthentication detection or proof of AP identity is in scope.

## Desktop acceptance path

~~~powershell
.\.venv311\Scripts\python.exe desktop.py
~~~

Open **Live Scan** and choose **Synthetic demo** for the four-row walkthrough. In the Dashboard, inspect the source, UTC time, review reasons and snapshot graph. The demo stays in memory and leaves trusted records, saved history and trained models alone. Choose **Read Windows AP listing** for a single real listing. Its timestamp refers to analysis time. Windows can return cached records. **Threat Detection** reopens saved batches. Select a batch and clear **Review only** for all observations.

The **Knowledge Graph** uses saved local relationships. The **Snapshot graph** uses the selected observations. Neither shows a physical network topology. Links represent advertised or recorded associations. A trusted match cannot authenticate a radio. A high-risk classification warrants review and cannot establish an attack.

## Component flow

1. Live Scan reads the Windows adapter listing once on request, or accepts approved CSV observations. Synthetic demo loads only the four bundled examples with simulated trust and no production model votes.
2. Normalize observations, preserving missing fields. Verify local trusted rows with HMAC-SHA256. Build NetworkX SSID to BSSID edges from valid records. Compare names, identifiers and advertised security. Include votes from the current desktop training session when available. The existing web interface can load its own saved pair.
3. Show reasons, risk and metadata. Keep the session batch in memory. Log Windows and approved imports in local SQLite. Read up to 50 recent batches for history. Synthetic mode bypasses history. The separate reviewer reads fixtures or explicit files in memory and never saves a model.
4. The desktop Knowledge Graph page renders NetworkX locally. The preserved web app can mirror verified records into a dedicated Neo4j database. Sync replaces app-owned nodes and relationships. Local classification uses NetworkX and does not query Neo4j for each decision.

## Requirements and acceptance evidence

| Area | Required behavior | Status on this laptop |
|---|---|---|
| Dashboard | Dark monitor with distinct BSSID count, per-row risks, separate signal units, relationships, security/channel counts, review reasons and history. Show session source and analysis time or last saved snapshot. | Tkinter renders distinct AP counts, risk totals, the strongest two readings per unit, security counts and a scrollable observation table. Snapshot graph opens the advertised name-to-BSSID map. The web version retains its Plotly map and channel chart. Select a row to inspect reasons. |
| Live Scan | On-demand Windows listing, approved dataset, approved lab CSV or synthetic demo. Describe permission, platform and format failures. | Read Windows AP listing returned usable rows on this laptop. Both approved CSV buttons ran with temporary fixtures. The empty listing and permission-style error paths were simulated. An error leaves the previous timestamped snapshot intact. No continuous scan. |
| Threat Detection | Show review queue, reasons and saved history. | Desktop shows up to 50 saved batches and their original reasons. Review only hides clean local matches. The filter and restart behavior were exercised in a temporary database. |
| Trusted Networks | Require operator confirmation. Sign SSID, BSSID and security with local HMAC-SHA256. Exclude invalid rows. | Verified entry, confirmation and signing in temporary storage. Tamper checks passed. A failed integrity check blocks new non-demo desktop analyses until the records are reviewed. An HMAC covers local data only. |
| Knowledge Graph | Show verified SSID and BSSID relationships with NetworkX and optionally mirror into Neo4j. | Verified populated and empty NetworkX views. The desktop checks for process environment values only. The Neo4j driver imported successfully. No connection or sync took place. |
| ML Analytics | Train Isolation Forest and standardized One-Class SVM on 10–5,000 legitimate rows. Evaluate on separate two-class data. | Both estimators ran in memory. Temporary labeled files exercised held-out charts, metrics and new-batch inference. The demo uses an isolated baseline. No conclusions about real detection rates are supported. |
| Hardware Settings | Explain adapter and supervised lab import availability. | Desktop links to the manual Windows listing. The supervised lab CSV route is available. Device control and physical testing are deferred. |

### Data contract and evidence

CSV uses UTF-8, unique headers, maximum 5 MiB, mandatory ssid and bssid columns. BSSID must contain six hex octets. Optional fields include security, rssi (-127 to 0 dBm), signal_percent (0–100), channel (integer 1–233), band, frequency_mhz, timestamp (timezone required when supplied), vendor and label. Use legitimate and suspicious for the two label values. Missing timestamps default to import time and new observations record whether a timestamp was supplied. Existing rows may lack the new fields. The adapter reports listing time. Actual beacon times are unavailable. Explicit MHz/GHz frequency fields normalize to MHz. No band-based frequency or RSSI estimates. Vendor is supplied metadata.

At audit, two previous Windows batches plus one newly saved read-only batch yielded three observations, one distinct BSSID, one channel/security combination and three Unverified results. Windows provided signal percentage, channel, band and WPA2 on all three. Measured dBm, explicit frequency and vendor were absent. Listings can repeat cached observations. No approved labels were available. Only the synthetic CSV was present under datasets. No local identifiers are reproduced here.

Review logic assigns High risk for a trusted relationship conflict or weak security (OPEN, WEP or WPA) with both models flagging it. Trusted requires an exact verified match without warnings. All other observations are Unverified. A known BSSID under a different name, a new BSSID under a known nonempty name or a changed security mode can trigger review. Legitimate mesh expansion and equipment replacements can also trigger these rules. Neither weak security nor model votes constitute ground truth.

### Reviewer workflow

Run from the project root using the existing Python environment.

~~~powershell
.\.venv311\Scripts\python.exe reviewer.py
~~~

The Tkinter Canvas displays eight signed decision scores across two panels using a constructed 12-row reference and four bundled demo rows. Negative indicates an outlier under that model. The scales are independent. No synthetic accuracy or training artifact is produced. The bundled synthetic labels are ignored in this view.

Only after approval and independent collection, use the following form with real file paths.

~~~powershell
.\.venv311\Scripts\python.exe reviewer.py --train approved-training.csv --test approved-heldout.csv
~~~

This mode renders precision, recall, F1 and false-positive rate for each model. Suspicious is the positive class. Review the collection protocol before interpreting ratios. The existing web metrics table also reports inference milliseconds per row, Python-traced peak allocation and serialized size. Traced memory excludes some native allocations. Evaluation size uses an in-memory Python pickle estimate. Existing web persistence uses joblib. Treat local artifacts as trusted-only inputs.

Features are channel with a missingness flag and one-hot security. Isolation Forest uses seed 42 and contamination 0.1. One-Class SVM uses StandardScaler and nu 0.1. Anomaly decisions on two identical input patterns cannot distinguish two transmitters. Training and test row fingerprints catch normalized repeats across files even after reordering or relabeling. The bundled demo addresses are excluded from approved uploads. These checks cannot establish provenance, prevent edited copies or guarantee independent locations and times. Older web models require retraining for overlap checks. Neither view measures the combined rules-plus-model classifier.

## Tool constraint

The opening list authorizes Python, NetworkX, Neo4j and scikit-learn. Python standard modules include tkinter with its bundled Tcl/Tk runtime, CSV, sqlite3, hmac, hashlib, unittest and subprocess. The requested Windows path invokes the operating system's existing netsh utility. Local history uses SQLite via Python, a separate storage engine from Neo4j. Clarify whether the professor requires Neo4j as the primary store. The existing Neo4j Python driver is the interface to the named service.

The desktop uses Python with Tkinter, NetworkX and scikit-learn. Both Tk launchers exclude optional dataframe and plotting integrations in their own processes. This matters because scikit-learn can discover pandas automatically in a shared environment. The existing web app retains its own packages. Desktop models are session-only and never load web joblib files. The installed scikit-learn distribution requires NumPy, SciPy, joblib, narwhals and threadpoolctl. A rule forbidding even required transitive packages conflicts with running this scikit-learn build. The shared environment also contains optional packages. The reviewer passed tests with pandas, Streamlit, Plotly, Matplotlib and dotenv imports blocked.

Existing direct requirements outside the list are pandas, NumPy, Streamlit, Plotly, joblib and python-dotenv. NumPy and joblib overlap with scikit-learn dependencies. The web app uses joblib directly for persistence. The separate frontend uses React, React DOM, Papa Parse, Vite and the React Vite plugin with Node/npm tooling. Docker Compose is an existing optional Neo4j deployment route. None of these additional UI or deployment tools is needed to draw the standalone charts. Use desktop.py for the seven-page workflow under the original tool constraint. No dependency was added or installed for this work.

### State and recovery

The desktop shares SQLite trusted records and saved assessments with the web interface. On launch, the Dashboard loads the most recent saved batch. A successful manual listing or approved import replaces the current view and stores its results. An empty Windows listing displays an empty state. A failed read keeps the previous snapshot and displays an error. A saved result retains its original review reasons. The source and time persist, while the full identity of the earlier model and its training split do not. Keep a separate approved experiment log when validating.

The desktop restricts training to labeled files, requires both test classes and clears previous evaluation results before each new evaluation. Replacing the model pair clears the old report. A rejected training upload leaves the previous pair active. Demo graphs fit a separate temporary pair and cannot activate it for Windows observations. The standalone reviewer and the desktop share file parsing, provenance checks and model evaluation.

## Verification and priorities

### Software check on the Windows laptop

Python 3.11.9, Tk 8.6, NetworkX 3.6.1, scikit-learn 1.9.1 and the Neo4j 6.4.1 driver were present. No installation or service provisioning was needed. The installed scikit-learn build uses NumPy, SciPy, joblib, narwhals and threadpoolctl. This joblib distribution also requires cloudpickle. The Tk path uses the standard library for widgets, charts, file dialogs, SQLite and integrity checks. Windows discovery uses the existing operating system listing utility.

| Check | Outcome |
|---|---|
| Python compilation | All 21 project, application and test Python files compiled in memory. |
| Automated suite | 13 passed, zero skipped. Four desktop tests, four pipeline tests, three reviewer tests and two preserved web AppTests. Streamlit printed its bare-mode context warning during the compatibility checks. |
| Dependency isolation | 11 desktop, pipeline and reviewer tests passed in three consecutive runs with the optional imports disabled. No pandas, PyArrow, Streamlit, Plotly, Matplotlib or dotenv modules were loaded. An earlier Tcl cleanup crash led to explicit worker shutdown and main-thread cleanup between tests. |
| Desktop entry point | Launched the real Tk entry with temporary storage and invoked the Windows button. The final listing returned three AP observations. All seven pages opened. A prior listing contained one observation. These transient listings were excluded from the three previously saved rows and from training. |
| Tk workflows | Demo, review filter, history, graph, confirmed trust writes, two import routes, model fit, predictions, evaluation and two graph windows passed on temporary fixtures. All seven pages mapped at the minimum 980 by 680 window size. Human visual approval is open. |
| Reviewer entry point | Demo and paired CSV arguments both reached the Tk loop and drew eight bars each. The temporary file run checks mechanics only. Decision scores and fixture metrics have no research standing. |
| Preserved web interface | AppTest exercised all seven pages, demo counts and a mocked scan. No new browser session or deployment was needed. React and Vite remain outside the approved workflow. |
| Neo4j | Driver and graph module imported. Required environment settings were absent. No database or service request was made. The existing web sync replaces project-owned graph data and needs a dedicated authorized database. |

### Priorities

1. **Software now.** Review desktop layout at the professor's display scale. Decide whether desktop model persistence is required. Keep the training reference private. Agree on retention, key recovery and the role of Neo4j. Review locale-specific Windows output and missing fields.
2. **Approved data.** Obtain 10 to 5,000 verified legitimate training rows and an independent held-out file with both classes. Record site and time separation, label provenance, class counts, versions and grouping. Check near-duplicates manually. Report precision, recall, F1, false-positive rate, latency and memory for each model. Evaluate combined rules separately. A repeated Windows listing cannot supply ground truth.
3. **Integration.** Validate Neo4j on an authorized isolated instance. Actual lab comparison still requires professor approval, a confirmed model, compatible adapters and mapped exports. The desktop uses session-only models and local NetworkX. It has no Neo4j write control, web artifact import, radio configuration or client telemetry.

### Assumptions requiring a decision

Confirm whether the rubric requires additional cryptography beyond trusted-record integrity, the expected Neo4j role, permitted dependency boundaries, minimum dataset diversity and evaluation targets. The supplied design is inspiration. Its attack, traffic and client widgets require evidence absent from ordinary Windows listings.

An administrator could supply a permitted read-only router association list or export to a future separate view. Association entries may be limited to one radio or mesh node. DHCP leases can persist after disconnect and may include wired devices. Randomized addresses and missing names prevent reliable identification. A shared SSID cannot establish client membership. No router access, client probing or tracking is implemented.

## Repository inventory

The list below records project files in this checkout, excluding Git internals, virtual environments, caches, secrets, runtime records and build output. The frontend is a separate prototype. The preserved web entry is app.py. The desktop entry is desktop.py. Its session logic is in src/desktop_session.py. The chart-only entry is reviewer.py.

~~~text
.gitignore
.streamlit/config.toml
.vscode/extensions.json
HANDOFF.md
PRD.md
README.md
app.py
compose.yaml
datasets/demo.csv
desktop.py
frontend/index.html
frontend/package-lock.json
frontend/package.json
frontend/src/demo.js
frontend/src/main.jsx
frontend/src/styles.css
requirements.txt
reviewer.py
src/cybersecurity/detection.py
src/cybersecurity/integrity.py
src/desktop_runtime.py
src/desktop_session.py
src/graph/graph_analysis.py
src/graph/neo4j_database.py
src/ml/models.py
src/ml/review.py
src/monitor.py
src/preprocessing.py
src/quality.py
src/scanner/lab_data_import.py
src/scanner/network_observations.py
src/storage.py
tests/test_dashboard.py
tests/test_desktop.py
tests/test_pipeline.py
tests/test_reviewer.py
~~~
