"""Combine verified relationships, basic security checks, and anomaly votes."""

from dataclasses import asdict

from src.graph.graph_analysis import assess, trusted_graph
from src.ml.models import anomaly_votes


def classify(observations, records, models):
    graph = trusted_graph(records)
    results = []
    for observation, votes in zip(observations, anomaly_votes(models, observations)):
        matched, relationship_warnings = assess(graph, observation)
        reasons = list(relationship_warnings)
        weak = observation.security in {"OPEN", "WEP", "WPA"}
        if weak:
            reasons.append(f"Security mode needs review ({observation.security})")
        elif observation.security == "UNKNOWN":
            reasons.append("Security mode is unavailable")
        if votes:
            reasons.append(f"Anomaly flagged by {', '.join(votes)}")
        if relationship_warnings or (weak and len(votes) >= 2):
            risk = "High risk"
        elif matched and not reasons:
            risk = "Trusted"
        else:
            risk = "Unverified"
        if not reasons:
            reasons.append("Matches an authenticated trusted record" if matched else "No trusted record matched")
        results.append({**asdict(observation), "risk": risk, "reasons": "; ".join(reasons)})
    return results
