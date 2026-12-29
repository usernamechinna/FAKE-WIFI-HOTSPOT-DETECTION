# WiFi Guardian project handoff

Use this file to resume the project on another Windows laptop. [README.md](README.md) describes the architecture, CSV format, and detection rules.

## 1. Get the source onto the new laptop

- Clone [FAKE-WIFI-HOTSPOT-DETECTION on GitHub](https://github.com/usernamechinna/FAKE-WIFI-HOTSPOT-DETECTION) on the new laptop. Use the branch that contains the work you want to continue. Commit and push any later local changes before switching devices.
- For a direct transfer, copy the project source, including `app.py`, `src/`, `datasets/demo.csv`, `tests/`, `requirements.txt`, `compose.yaml`, `.streamlit/`, `.vscode/`, `.gitignore`, `README.md`, `HANDOFF.md`, and the earlier prototype's source in `frontend/`. Skip virtual environments, Python caches, `frontend/node_modules/`, and `frontend/dist/`. The app dependencies are installed again on the new machine.

## 2. Install and run

Install Python 3.11. VS Code is optional for running the app. Its recommended extensions are Python (`ms-python.python`), Pylance (`ms-python.vscode-pylance`), and Rainbow CSV (`mechatroner.rainbow-csv`). Docker Desktop is needed for the provided Neo4j Compose setup. Node.js is only needed if you work on the earlier React prototype.

Open PowerShell at the project root and run:

```powershell
py -3.11 -m venv .venv311
.\.venv311\Scripts\python.exe -m pip install -r requirements.txt
.\.venv311\Scripts\python.exe -m pip check
.\.venv311\Scripts\python.exe -m unittest discover -s tests -v
.\.venv311\Scripts\python.exe -m streamlit run app.py
```

Open [http://127.0.0.1:8501](http://127.0.0.1:8501). Under **Live Scan**, select **Synthetic demo**, then **Analyze observations**. Expect four rows, with two Trusted, one High risk, and one Unverified. Then try **Windows adapter** to check live discovery on the new machine. An enabled adapter, Windows location permission where required, and English Windows scan output are needed for this implementation.

For Neo4j, start Docker Desktop, create a new local `.env` using the values shown in the [README](README.md#local-storage-and-neo4j), and choose a new private password. Run `docker compose up -d` and restart Streamlit so it reads the new configuration. After adding a verified trusted record, use **Knowledge Graph → Sync verified relationships to Neo4j**. The NetworkX graph works with the local SQLite records before Neo4j is configured.

## 3. Bring local data only if you need it

Close the app before copying the SQLite files. Keep credentials, scan history, model artifacts, and approved datasets in private local storage.

| Files | What to do |
| --- | --- |
| `data/guardian.sqlite3` and `data/trusted.key`, if present | Copy them together to preserve scan history and trusted records. The key is needed to verify existing trusted records. For a fresh start, let the app create its local database. |
| `models/guardian.joblib`, if trained | Copy only a model artifact produced by your own training environment. Recreate the environment with compatible package versions, or retrain from your approved training dataset. |
| Approved training, evaluation, or lab CSVs | Transfer only the datasets you are authorized to carry over. Keep the training and evaluation sets separate. |
| `.env` and Neo4j data volume | Create fresh credentials on the new laptop. Rebuild the Neo4j snapshot by syncing the verified SQLite records. |

## Remaining work

- [ ] Obtain approved legitimate training observations and a separate held-out dataset with legitimate and suspicious labels. The bundled CSV is a synthetic UI demo.
- [ ] Train both models in **ML Analytics**, evaluate on the held-out data, and record precision, recall, F1, false-positive rate, inference latency, and Python-traced memory. Record the dataset split and package versions so the results can be reproduced.
- [ ] When the Wi-Fi Pineapple arrives, confirm its model and adapter compatibility with the professor, collect supervised observations, map the export to the shared CSV format, then import it with **Approved lab export**.
- [ ] Compare Windows observations and approved lab results, review false positives and missed detections, and document which metadata the lab hardware adds.
