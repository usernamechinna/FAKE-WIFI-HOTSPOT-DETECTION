"""Reviewer views for the existing scikit-learn models."""

import plotly.graph_objects as go
import streamlit as st

from src.ml.models import synthetic_scores


def reviewer_demo():
    st.subheader("Algorithm walkthrough")
    st.caption("Isolation Forest isolates unusual feature combinations using random splits. "
               "One-Class SVM learns a boundary around standardized reference examples.")
    if st.toggle("Show synthetic model demonstration"):
        st.warning("Synthetic only | 12 constructed reference rows and four demo inputs. No accuracy estimate.")
        for column, (name, scores) in zip(st.columns(2), synthetic_scores().items()):
            with column.container(border=True):
                st.markdown(f"**{name} | synthetic**")
                figure = go.Figure(go.Bar(
                    x=[f"Demo {i + 1}" for i in range(len(scores))], y=scores,
                    marker_color=["#FF7286" if score < 0 else "#53E3BC" for score in scores],
                ))
                figure.add_hline(y=0)
                figure.update_layout(height=240, yaxis_title="Decision score", margin=dict(t=10, b=10))
                st.plotly_chart(figure)
        st.caption("Negative scores flag anomalies. Score scales differ between models. "
                   "This demonstration does not save models or observations.")


def evaluation_view(metrics):
    st.subheader("Uploaded held-out file | per-model results")
    st.caption("Labels supplied by uploader. Independence and label quality require review.")
    figure = go.Figure()
    for metric in ("Precision", "Recall", "F1", "False-positive rate"):
        figure.add_bar(name=metric, x=[row["Model"] for row in metrics],
                       y=[row[metric] for row in metrics], texttemplate="%{y:.1%}", textposition="outside")
    figure.update_layout(barmode="group", yaxis=dict(range=[0, 1.2], tickformat=".0%"))
    st.plotly_chart(figure)
    st.dataframe(metrics, width="stretch", hide_index=True)
