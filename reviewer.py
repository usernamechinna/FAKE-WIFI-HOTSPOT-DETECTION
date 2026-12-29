"""Standalone reviewer charts using the Python standard library and scikit-learn."""

if __name__ == "__main__":
    from src.desktop_runtime import use_desktop_imports

    use_desktop_imports()

import argparse
import tkinter as tk
from pathlib import Path

from src.desktop_session import ModelSession
from src.ml.models import synthetic_scores


def held_out(training, testing):
    session = ModelSession()
    session.fit(training)
    session.validate(testing)
    title = f"User-supplied labels | {session.training_count} training, {session.test_summary}"
    return metric_series(session.metrics, title)


def metric_series(metrics, title):
    fields = ["Precision", "Recall", "F1", "False-positive rate"]
    return title, {row["Model"]: [row[key] for key in fields] for row in metrics}, fields


def draw(root, training=None, testing=None):
    if training is None:
        title = "SYNTHETIC DEMO   /   12 constructed reference rows, 4 demo rows"
        series = synthetic_scores()
        labels = ["Demo 1", "Demo 2", "Demo 3", "Demo 4"]
        note = "Decision scores only. Negative values flag anomalies. Scales differ. No accuracy estimate."
    else:
        title, series, labels = held_out(training, testing)
        note = "File-specific ratios (0 to 1). Verify independent collections and labels before drawing conclusions."
    return render(root, title, series, labels, note, training is None)


def draw_metrics(root, metrics, summary):
    title, series, labels = metric_series(metrics, "User-supplied labels | " + summary)
    return render(root, title, series, labels, "File-specific results. Confirm independent collections and labels.", False)


def render(root, title, series, labels, note, synthetic):
    root.title("WiFi Guardian | Model review")
    canvas = tk.Canvas(root, width=800, height=490, bg="#09111E", highlightthickness=0)
    canvas.pack()

    def label(x, y, value, size=11, color="#DBE9FB"):
        canvas.create_text(x, y, text=value, anchor="w", fill=color, font=("Segoe UI", size))

    label(24, 30, title, 14, "#FFCF70")
    label(24, 62, note)
    for index, (name, values) in enumerate(series.items()):
        top = 92 + index * 195
        canvas.create_rectangle(20, top, 780, top + 182, fill="#121D30", outline="#344A66")
        label(36, top + 24, name, 14, "#66D9FF")
        zero = 415 if synthetic else 200
        scale = 195 / max(max(map(abs, values)), 1e-12) if synthetic else 415
        canvas.create_line(zero, top + 42, zero, top + 169, fill="#A4B7CF")
        for i, value in enumerate(values):
            y = top + 56 + 32 * i
            label(36, y, labels[i])
            end = zero + scale * value
            color = "#FF7286" if value < 0 else "#53E3BC"
            canvas.create_rectangle(min(zero, end), y - 7, max(zero, end), y + 7,
                                    fill=color, outline="", tags="bar")
            label(640, y, f"{value:+.5f}" if synthetic else f"{value:.2%}")
    return canvas


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path)
    parser.add_argument("--test", type=Path)
    args = parser.parse_args()
    if bool(args.train) != bool(args.test):
        parser.error("Supply both --train and --test or neither.")
    window = tk.Tk()
    try:
        draw(window, args.train, args.test)
    except (ValueError, OSError) as error:
        window.destroy()
        parser.error(str(error))
    window.mainloop()
