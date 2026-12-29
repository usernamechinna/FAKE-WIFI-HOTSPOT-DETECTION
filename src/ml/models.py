"""Train and evaluate the two anomaly models on normalized observations."""

from collections import Counter
from io import BytesIO
from time import perf_counter
import tracemalloc

import joblib
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

MODES = ("OPEN", "WEP", "WPA", "WPA2", "WPA3", "UNKNOWN")


def features(observations):
    # Shared metadata works across CSV and Windows without equating RSSI to signal percent.
    return [
        [record.channel or 0, int(record.channel is None),
         *[int(record.security == mode) for mode in MODES]]
        for record in observations
    ]


def train(observations):
    if not 10 <= len(observations) <= 5000:
        raise ValueError("Training requires 10 to 5,000 legitimate observations")
    matrix = features(observations)
    return {
        "Isolation Forest": IsolationForest(random_state=42, contamination=0.1).fit(matrix),
        "One-Class SVM": make_pipeline(StandardScaler(), OneClassSVM(nu=0.1)).fit(matrix),
    }


def evaluate(models, observations, labels):
    if len(labels) != len(observations) or set(labels) != {False, True}:
        raise ValueError("Evaluation requires both legitimate and suspicious labels")
    matrix = features(observations)
    metrics = []
    for name, model in models.items():
        start = perf_counter()
        predicted = model.predict(matrix) == -1
        latency = (perf_counter() - start) * 1000 / len(matrix)
        precision, recall, f1, _ = precision_recall_fscore_support(
            labels, predicted, average="binary", zero_division=0
        )
        tn, fp, _, _ = confusion_matrix(labels, predicted, labels=[False, True]).ravel()
        tracemalloc.start()
        try:
            model.predict(matrix)
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        buffer = BytesIO()
        joblib.dump(model, buffer)
        metrics.append({
            "Model": name, "Precision": precision, "Recall": recall, "F1": f1,
            "False-positive rate": fp / (fp + tn), "Inference ms / row": latency,
            "Serialized size KiB": buffer.tell() / 1024, "Python-traced peak KiB": peak_bytes / 1024,
        })
    return metrics


def anomaly_votes(models, observations):
    votes = [Counter() for _ in observations]
    if not observations:
        return votes
    for name, model in models.items():
        for vote, prediction in zip(votes, model.predict(features(observations))):
            if prediction == -1:
                vote[name] += 1
    return votes
