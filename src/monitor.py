"""Batch monitor. All counts refer to observations unless explicitly distinct."""
from collections import Counter
from html import escape
from math import cos, sin, tau

import plotly.graph_objects as go
import streamlit as st

COLORS = {"Trusted": "#53E3BC", "Unverified": "#FFCF70", "High risk": "#FF7286"}
CYAN = "#66D9FF"
LILAC = "#B497FF"


def chart(figure, height, description):
    figure.update_layout(
        height=height, margin=dict(l=8, r=8, t=14, b=12),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#DCE7F7", size=12), showlegend=False,
    )
    st.plotly_chart(figure, theme=None, config={"displayModeBar": False}, alt=description)


def relationship_map(rows):
    # Use one spoke per observation so repeated CSV readings retain their own verdict.
    figure = go.Figure()
    groups = {}
    for index, row in enumerate(rows):
        key = row["ssid"] or f"Hidden · {index + 1}"
        groups.setdefault(key, []).append(row)
    angle = 0
    step = tau / len(rows)
    for name, members in groups.items():
        middle = angle + step * (len(members) - 1) / 2
        x, y = 0.48 * cos(middle), 0.48 * sin(middle)
        figure.add_scatter(x=[0, x], y=[0, y], mode="lines",
                           line=dict(color="#527AA2"), hoverinfo="skip")
        for row in members:
            end_x, end_y = cos(angle), sin(angle)
            color = COLORS[row["risk"]]
            figure.add_scatter(x=[x, end_x], y=[y, end_y], mode="lines",
                               line=dict(color=color, width=1.5), hoverinfo="skip")
            figure.add_scatter(
                x=[end_x], y=[end_y], mode="markers+text",
                marker=dict(size=17, color=color, line=dict(width=3, color="#263951")),
                text=[row["bssid"][-5:]], textposition="bottom center",
                hovertext=[escape(f"{row['bssid']} · {row['security']} · {row['risk']}")],
                hoverinfo="text",
            )
            angle += step
        figure.add_scatter(x=[x], y=[y], mode="markers+text",
                           marker=dict(size=14, color=LILAC, symbol="diamond"),
                           text=[escape(name[:16])], hovertext=[escape(name)],
                           hoverinfo="text", textposition="top center")
    figure.add_scatter(x=[0], y=[0], mode="markers+text", marker=dict(size=26, color=CYAN),
                       text=["Batch"], textposition="bottom center", hoverinfo="skip")
    figure.update_xaxes(visible=False, range=[-1.28, 1.28])
    figure.update_yaxes(visible=False, range=[-1.32, 1.32])
    chart(figure, 280, "Batch grouped by advertised network name, with each BSSID suffix colored by risk.")


def distribution(rows, field, color):
    counts = Counter(str(row[field] or "Unknown") for row in rows)
    entries = counts.most_common(10)
    if len(counts) > 10:
        st.caption("Ten most frequent values")
    labels, values = zip(*entries)
    figure = go.Figure(go.Bar(x=labels, y=values, marker_color=color, text=values,
                              textposition="outside", cliponaxis=False))
    figure.update_xaxes(type="category")
    figure.update_yaxes(visible=False, range=[0, max(values) * 1.35])
    chart(figure, 158, f"Observation counts by {field}")


def monitor(storage, source, results):
    history = storage.history()
    if "batch" in st.session_state:
        st.caption(f"Session snapshot · {source} · analyzed {st.session_state['analysis_time']} UTC")
    elif history:
        timestamp, source, results = history[0]
        st.caption(f"Last saved snapshot · {source} · analyzed {timestamp[:19]} UTC")
    else:
        st.info("Open Live Scan and analyze the Windows adapter, an approved CSV or the synthetic demo.")
        return
    if source == "Windows adapter":
        st.caption("Read-only Windows listing. Signal is adapter quality. No client or traffic data.")
    if source == "Synthetic demo":
        st.warning("Synthetic demo · simulated trust records · models off · excluded from history")
    if not results:
        st.info("No access points in this batch.")
    else:
        st.caption("Risk counts are per observation. A flag calls for review and cannot confirm an attack.")
        counts = Counter(row["risk"] for row in results)
        metrics = st.columns(4)
        metrics[0].metric("Distinct BSSIDs", len({row["bssid"] for row in results}), border=True)
        for column, risk in zip(metrics[1:], COLORS):
            column.metric(risk, counts[risk], border=True)
        signal, graph, risk_panel = st.columns([3, 6, 3], gap="small")
        with signal.container(border=True):
            st.markdown("**:material/signal_cellular_alt: Signal**")
            for field, unit in [("signal_percent", "%"), ("rssi", " dBm")]:
                readings = sorted((row[field], row["bssid"]) for row in results if row[field] is not None)
                if readings:
                    st.caption(f"Strongest readings · {unit.strip()}")
                    for value, address in reversed(readings[-5:]):
                        st.code(f"{address[-8:]}  {value:g}{unit}", language=None)
                        fraction = value / 100 if field == "signal_percent" else (value + 127) / 127
                        st.progress(fraction)
            if all(row["signal_percent"] is None and row["rssi"] is None for row in results):
                st.caption("Signal unavailable in this batch.")
        with graph.container(border=True):
            st.markdown("**:material/hub: Network relationships**")
            st.caption("Batch → SSID → BSSID suffix · observation order")
            relationship_map(results[:20])
            if len(results) > 20:
                st.caption("Map limited to the first 20 observations.")
        with risk_panel.container(border=True):
            st.markdown("**:material/shield: Risk breakdown**")
            figure = go.Figure(go.Pie(labels=list(COLORS), values=[counts[k] for k in COLORS],
                                      marker_colors=list(COLORS.values()), hole=.76, sort=False,
                                      textinfo="none"))
            figure.add_annotation(text=f"{len(results)}<br>rows", showarrow=False, font_size=17)
            chart(figure, 155, "Risk counts for all observations in this batch")
            for label, color in zip(COLORS, ("green", "orange", "red")):
                st.markdown(f":{color}[\u25cf] {label}  **{counts[label]}**")
        for column, field, title, color in zip(st.columns(2), ("channel", "security"),
                                                ("Channel observations", "Security modes"), (CYAN, LILAC)):
            with column.container(border=True):
                st.markdown(f"**{title}**")
                distribution(results, field, color)
        review = [row for row in results if row["risk"] != "Trusted"]
        st.subheader("Review queue")
        if review:
            st.dataframe(review, column_order=["risk", "ssid", "bssid", "reasons", "security", "timestamp"],
                         hide_index=True)
        else:
            st.caption("No review items in this batch.")
        with st.expander("All observations"):
            st.dataframe(results, hide_index=True)
    st.subheader("Saved history")
    if history:
        st.dataframe([{"Analyzed (UTC)": time, "Source": origin, "Rows": len(batch),
                       "High risk": sum(row["risk"] == "High risk" for row in batch),
                       "Unverified": sum(row["risk"] == "Unverified" for row in batch)}
                      for time, origin, batch in history], hide_index=True, height=195)
    else:
        st.caption("No saved batches.")
