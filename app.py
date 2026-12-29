"""Local Streamlit entry point for WiFi Guardian."""

import csv
import hashlib
import os
import sqlite3
import subprocess
from tempfile import NamedTemporaryFile

import joblib
import networkx as nx
import pandas as pd
import plotly.graph_objects as go
from src.monitor import monitor
from src.ml.review import evaluation_view, reviewer_demo
from src.quality import profile, reject_demo
import streamlit as st
from dotenv import load_dotenv
from neo4j.exceptions import Neo4jError, ServiceUnavailable

from src.cybersecurity.detection import classify
from src.graph.graph_analysis import trusted_graph
from src.graph.neo4j_database import configured, sync
from src.ml.models import check_holdout, evaluate, sample_ids, train
from src.preprocessing import normalize, utc_now
from src.scanner.lab_data_import import read_observations
from src.scanner.network_observations import scan_windows
from src.storage import MODELS, ROOT, Storage

load_dotenv(ROOT / ".env")
MODEL_PATH = MODELS / "guardian.joblib"
DATA_ERRORS = (ValueError, OSError, csv.Error, sqlite3.Error)


def show_results(results):
    if results:
        st.dataframe(pd.DataFrame(results), width="stretch", hide_index=True)
    else:
        st.info("No access points were found.")


def model_bundle():
    if not MODEL_PATH.exists():
        return {}
    # Load only the artifact written by local training. Pickle uploads are unavailable.
    return joblib.load(MODEL_PATH)


def save_models(bundle):
    MODELS.mkdir(exist_ok=True)
    with NamedTemporaryFile(dir=MODELS, delete=False) as handle:
        temporary_path = handle.name
    try:
        joblib.dump(bundle, temporary_path)
        os.replace(temporary_path, MODEL_PATH)
    finally:
        if os.path.exists(temporary_path):
            os.unlink(temporary_path)


def process(storage, observations, source, records, models):
    results = classify(observations, records, models)
    evaluated_at = utc_now()
    if source != "Synthetic demo":
        storage.log(evaluated_at, source, results)
    st.session_state["analysis_time"] = evaluated_at[:19]
    st.session_state["batch"] = (source, results)


def graph_view(records):
    graph = trusted_graph(records)
    if not graph:
        st.info("Add a trusted network to build the graph.")
        return
    positions = nx.spring_layout(graph, seed=42)
    edge_x, edge_y = [], []
    for left, right in graph.edges:
        edge_x.extend([positions[left][0], positions[right][0], None])
        edge_y.extend([positions[left][1], positions[right][1], None])
    figure = go.Figure(go.Scatter(x=edge_x, y=edge_y, mode="lines",
                                  line={"color": "#94a3b8"}, hoverinfo="skip", showlegend=False))
    for kind, color in (("SSID", "#2455cd"), ("BSSID", "#157d65")):
        nodes = [node for node in graph if node[0] == kind]
        figure.add_scatter(x=[positions[node][0] for node in nodes],
                           y=[positions[node][1] for node in nodes],
                           mode="markers", name=kind, text=[node[1] or "(hidden)" for node in nodes],
                           hoverinfo="text", marker={"size": 14, "color": color})
    figure.update_layout(xaxis={"visible": False}, yaxis={"visible": False})
    st.plotly_chart(figure, width="stretch")
    st.dataframe(records, width="stretch", hide_index=True)


st.set_page_config(page_title="WiFi Guardian", layout="wide")
st.sidebar.title("WiFi Guardian")
page = st.sidebar.radio("Navigation", [
    "Dashboard", "Live Scan", "Threat Detection", "Trusted Networks",
    "Knowledge Graph", "ML Analytics", "Hardware Settings",
])
st.title(":material/wifi: WiFi monitor" if page == "Dashboard" else page)
storage = Storage()
trust_available = True
try:
    records, invalid = storage.trusted()
    if invalid:
        trust_available = False
        st.error(f"{len(invalid)} trusted record(s) failed integrity verification and were excluded.")
except DATA_ERRORS as error:
    st.error(f"Trusted records unavailable. {error}")
    records = []
    trust_available = False

try:
    bundle = model_bundle()
except Exception as error:
    st.error(f"Saved models could not be loaded. Train a new model pair. {error}")
    bundle = {}

source, results = st.session_state.get("batch", ("No scan selected", []))

if page == "Dashboard":
    monitor(storage, source, results)

elif page == "Live Scan":
    source_mode = st.radio("Input mode", ["Windows adapter", "Approved dataset", "Approved lab export", "Synthetic demo"],
                           horizontal=True)
    upload = None
    if source_mode in {"Approved dataset", "Approved lab export"}:
        upload = st.file_uploader("Observation CSV", type="csv")
    if source_mode == "Windows adapter":
        st.caption("Reads the local adapter's network listing and does not join a network.")
    if st.button("Analyze observations", type="primary", disabled=source_mode.startswith("Approved") and upload is None):
        try:
            if source_mode == "Windows adapter":
                observations = scan_windows()
            else:
                content = upload.getvalue() if upload else (ROOT / "datasets" / "demo.csv").read_bytes()
                observations, _ = read_observations(content)
                if upload is not None:
                    reject_demo(observations)
            active_models = bundle.get("models", {}) if source_mode != "Synthetic demo" else {}
            active_records = records
            if source_mode == "Synthetic demo":
                active_records = [
                    {"ssid": row.ssid, "bssid": row.bssid, "security": row.security}
                    for row in observations if row.security in {"WPA2", "WPA3"}
                ]
            process(storage, observations, source_mode, active_records, active_models)
            st.rerun()
        except (*DATA_ERRORS, subprocess.SubprocessError) as error:
            st.error(str(error))
    if "batch" in st.session_state:
        st.caption(f"Session snapshot | {source} | analyzed {st.session_state['analysis_time']} UTC")
        show_results(results)

elif page == "Threat Detection":
    if "batch" in st.session_state:
        st.caption(f"Session snapshot | {source} | analyzed {st.session_state['analysis_time']} UTC")
    else:
        st.caption("No session batch selected. Saved batches appear below.")
    alerts = [row for row in results if row["risk"] != "Trusted"]
    if alerts:
        show_results(alerts)
    else:
        st.info("No review items in the current batch.")
    st.subheader("Recent detection history")
    history = storage.history()
    for timestamp, origin, batch in history:
        with st.expander(f"{timestamp} | {origin} | {len(batch)} observations"):
            show_results(batch)
    if not history:
        st.caption("Analyzed Windows scans and approved imports appear here.")

elif page == "Trusted Networks":
    st.caption("Add only access points whose identity and security settings you have verified.")
    if records:
        st.dataframe(records, width="stretch", hide_index=True)
    with st.form("trust"):
        ssid = st.text_input("SSID")
        bssid = st.text_input("BSSID")
        security = st.selectbox("Security", ["WPA2", "WPA3", "OPEN", "WPA", "WEP"])
        confirmed = st.checkbox("I verified this access point and approve saving its details.")
        if st.form_submit_button("Save trusted record"):
            if not confirmed or not ssid.strip():
                st.error("Enter an SSID and confirm that you verified the access point.")
            else:
                try:
                    storage.trust(normalize({"ssid": ssid, "bssid": bssid, "security": security}))
                    st.rerun()
                except DATA_ERRORS as error:
                    st.error(str(error))

elif page == "Knowledge Graph":
    graph_view(records)
    st.caption("Neo4j configured" if configured() else "Neo4j connection is optional for local graph analysis.")
    if st.button("Sync verified relationships to Neo4j", disabled=not configured() or not trust_available):
        try:
            sync(records)
            st.success("Verified relationships synced.")
        except (Neo4jError, ServiceUnavailable, OSError, ValueError) as error:
            st.error(f"Neo4j sync failed. {error}")

elif page == "ML Analytics":
    st.caption("Train on legitimate observations and evaluate with a separate labeled dataset.")
    reviewer_demo()
    st.subheader("Saved Windows data quality")
    windows_rows = [row for _, origin, batch in storage.history() if origin == "Windows adapter" for row in batch]
    if windows_rows:
        st.json(profile(windows_rows))
        st.caption("Latest 50 saved batches, Windows only. Repeated listings may be cached. Risk flags are not labels.")
    else:
        st.caption("No Windows observations in recent history.")
    st.write("Saved model pair available" if bundle else "No trained models saved")
    training = st.file_uploader("Legitimate training CSV", type="csv", key="training")
    if st.button("Train and save models", disabled=training is None):
        try:
            training_content = training.getvalue()
            observations, labels = read_observations(training_content)
            reject_demo(observations)
            if not labels or any(labels):
                raise ValueError("Training CSV must label every observation legitimate")
            save_models({
                "models": train(observations),
                "training_digest": hashlib.sha256(training_content).hexdigest(),
                "training_ids": sample_ids(observations),
            })
            st.session_state.pop("metrics", None)
            st.rerun()
        except DATA_ERRORS as error:
            st.error(str(error))
    testing = st.file_uploader("Held-out labeled test CSV", type="csv", key="testing")
    if st.button("Evaluate models", disabled=not bundle or testing is None):
        st.session_state.pop("metrics", None)
        try:
            testing_content = testing.getvalue()
            if hashlib.sha256(testing_content).hexdigest() == bundle["training_digest"]:
                raise ValueError("Use a separate held-out file for evaluation")
            observations, labels = read_observations(testing_content)
            reject_demo(observations)
            check_holdout(bundle, observations)
            st.session_state["evaluated_file"] = hashlib.sha256(testing_content).hexdigest()
            st.session_state["metrics"] = evaluate(bundle["models"], observations, labels)
        except DATA_ERRORS as error:
            st.error(str(error))
    if testing is None or st.session_state.get("evaluated_file") != hashlib.sha256(testing.getvalue()).hexdigest():
        st.session_state.pop("metrics", None)
    if "metrics" in st.session_state:
        evaluation_view(st.session_state["metrics"])

elif page == "Hardware Settings":
    st.subheader("Windows adapter")
    st.write("Available for read-only discovery on supported Windows systems; try a scan in Live Scan.")
    st.subheader("Wi-Fi Pineapple")
    st.write("Hardware validation pending. Import professor-approved CSV observations using Approved lab export.")

