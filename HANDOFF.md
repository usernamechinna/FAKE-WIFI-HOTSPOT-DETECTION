# WiFi Guardian project handoff

Use this file to resume the project on another Windows laptop. [README.md](README.md) describes the architecture, CSV format, and detection rules.

## 1. Start the seven-page desktop app

Use PowerShell at the checkout root with the existing Python 3.11 environment.

~~~powershell
.\.venv311\Scripts\python.exe desktop.py
~~~

1. In **Live Scan**, select **Synthetic demo** for an offline walkthrough. Verify the synthetic banner, four rows, flags and **Snapshot graph**. Demo mode skips history and real trusted records.
2. Select **Read Windows AP listing** for one read-only snapshot. Check the source and UTC time before interpreting the dashboard. Windows location permission and English adapter output may be required. The listing shows access points. No client discovery runs.
3. In **Threat Detection**, select a saved batch and toggle **Review only** to see all rows. In **Trusted Networks**, enter only independently verified details. Confirming a BSSID already on file replaces that local record. Reopen **Knowledge Graph** to see the verified NetworkX edges. Earlier batches preserve their original assessments.
4. In **ML Analytics**, open the synthetic graphs for the demonstration. When approved data exists, train both models on 10 to 5,000 rows labeled legitimate. Evaluate a separate file labeled legitimate and suspicious. Close the app to discard desktop models. Both models apply to subsequent Windows and CSV batches in that session. The web app uses separate persisted models.
5. **Hardware Settings** explains the deferred lab workflow. The approved lab export option reads CSV only.

For the chart-only window, run the following commands separately. The second example requires your own approved files.

~~~powershell
.\.venv311\Scripts\python.exe reviewer.py
.\.venv311\Scripts\python.exe reviewer.py --train training.csv --test heldout.csv
~~~

## 2. Reproduce the checks

The desktop uses Tkinter, NetworkX and scikit-learn with its runtime dependencies. Use the existing interpreter. The original requirements file includes the older web stack. Avoid installing that stack for desktop use.

~~~powershell
.\.venv311\Scripts\python.exe -m unittest discover -s tests -p test_desktop.py -v
~~~

For the complete regression suite in the existing mixed environment, including compatibility tests of the preserved Streamlit app, run the following.

~~~powershell
.\.venv311\Scripts\python.exe -m unittest discover -s tests -v
~~~

All 13 tests passed without skips. Eleven desktop, reviewer and core checks also passed three times with web and dataframe imports blocked. Both reviewer launch modes rendered. A real read-only Windows listing reached the dashboard using a temporary database. The last check returned three observations. The saved Windows history still contained three rows with one distinct BSSID and one feature pattern. Test fixtures demonstrate software behavior. They cannot establish accuracy.

The local NetworkX view is ready. The Neo4j driver imported, but the connection settings were absent. The existing web sync replaces the app graph, so leave it untouched until a dedicated database and an authorized sync are available. The separate React prototype and Docker tooling are outside the desktop path.

For a source transfer include desktop.py, reviewer.py, src, tests, datasets/demo.csv, PRD.md, README.md and HANDOFF.md. Preserve the existing web sources separately. Confirm Python includes Tk and the required libraries on the destination. See [PRD.md](PRD.md) for the data contract, component inventory, verification evidence and limitations.

## 3. Bring local data only if you need it

Close the app before copying the SQLite files. Keep credentials, scan history, model artifacts, and approved datasets in private local storage.

| Files | What to do |
| --- | --- |
| `data/guardian.sqlite3` and `data/trusted.key`, if present | Copy them together to preserve scan history and trusted records. The key is needed to verify existing trusted records. For a fresh start, let the app create its local database. |
| `models/guardian.joblib`, if trained | Web only. Copy only a model artifact produced by your own training environment. Recreate the environment with compatible package versions, or retrain from your approved training dataset. |
| Approved training, evaluation, or lab CSVs | Transfer only the datasets you are authorized to carry over. Keep the training and evaluation sets separate. |
| `.env` and Neo4j data volume | Keep credentials private. Confirm the dedicated graph and obtain approval before any replacement. |

## Software milestone

- [x] Desktop entry with seven navigable pages, on-demand Windows listing, temporary demo, local history and trusted record checks.
- [x] NetworkX snapshot and trusted-record views plus both session models and Tk charts.
- [x] Windows smoke check with isolated storage, graph and model fixture tests, and existing web regression checks.
- [ ] Verify actual Neo4j connectivity and replacement semantics in an authorized test database. Desktop sync remains disabled.
- [ ] Review label provenance and collection independence. Define retention and recovery for local data before transferring records.

## Remaining work

- [ ] Obtain approved legitimate training observations and a separate held-out dataset with legitimate and suspicious labels. The bundled CSV is a synthetic UI demo.
- [ ] Train both models in **ML Analytics**, evaluate on the held-out data, and record precision, recall, F1, false-positive rate, inference latency, and Python-traced memory. Record the dataset split and package versions so the results can be reproduced.
- [ ] When the Wi-Fi Pineapple arrives, confirm its model and adapter compatibility with the professor, collect supervised observations, map the export to the shared CSV format, then import it with **Approved lab export**.
- [ ] Compare Windows observations and approved lab results, review false positives and missed detections, and document which metadata the lab hardware adds.
