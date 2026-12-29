"""WiFi Guardian desktop application. Run with python desktop.py."""

if __name__ == "__main__":
    from src.desktop_runtime import use_desktop_imports

    use_desktop_imports()

import os
import tkinter as tk
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, ttk

from reviewer import draw, draw_metrics
from src.desktop_session import DEMO, IMPORTS, WINDOWS, Session
from src.graph.graph_analysis import trusted_graph
from src.preprocessing import normalize
from src.quality import profile
from src.storage import Storage

BG = "#09111e"
PANEL = "#132037"
INK = "#e1edff"
MUTED = "#abc1dc"
BLUE = "#69dafc"
GREEN = "#53e3bc"
AMBER = "#ffcf70"
RED = "#ff7286"
RISKS = {"Trusted": GREEN, "Unverified": AMBER, "High risk": RED}


def caption(parent, text, color=MUTED, size=10):
    label = tk.Label(parent, text=text, bg=parent["background"], fg=color,
                     font=("Segoe UI", size), justify="left", anchor="w", wraplength=780)
    label.pack(fill="x", pady=4)
    return label


def actions(parent):
    frame = tk.Frame(parent, bg=BG)
    frame.pack(fill="x", pady=6)
    return frame


def button(parent, label, command):
    widget = ttk.Button(parent, text=label, command=command)
    widget.pack(side="left", padx=(0, 8), pady=3)
    return widget


def table(parent, columns, rows, height=9):
    frame = tk.Frame(parent, bg=BG)
    frame.pack(fill="both", expand=True, pady=6)
    tree = ttk.Treeview(frame, columns=list(columns), show="headings", height=height)
    vertical = ttk.Scrollbar(frame, command=tree.yview)
    horizontal = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
    for key, width in columns.items():
        tree.heading(key, text=key.replace("_", " ").title())
        tree.column(key, width=width, minwidth=width)
    for row in rows:
        tree.insert("", "end", values=["-" if row.get(key) is None else row[key] for key in columns])
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(0, weight=1)
    tree.grid(row=0, column=0, sticky="nsew")
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal.grid(row=1, column=0, sticky="ew")
    return tree


def observations(parent, rows):
    columns = {"risk": 100, "ssid": 140, "bssid": 152, "security": 82, "channel": 75,
               "signal_percent": 125, "rssi": 60, "reasons": 480, "band": 85, "frequency_mhz": 140,
               "vendor": 120, "timestamp": 270, "timestamp_supplied": 170}
    grid = table(parent, columns, rows, 7)
    detail = caption(parent, "Select an observation to read its review reasons.", INK)

    def explain(event):
        if grid.selection():
            detail.configure(text=grid.set(grid.selection()[0], "reasons"))

    grid.bind("<<TreeviewSelect>>", explain)


def relationships(parent, graph):
    if not graph:
        caption(parent, "No relationships to display.")
        return
    canvas = tk.Canvas(parent, height=207, bg=PANEL, highlightthickness=0)
    scroll = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
    scroll.pack(side="right", fill="y")
    canvas.configure(yscrollcommand=scroll.set)
    canvas.pack(fill="both", expand=True)
    y = 28
    for node in sorted(graph):
        if node[0] != "SSID":
            continue
        neighbors = sorted(graph.neighbors(node))
        center = y + 18 * (len(neighbors) - 1)
        canvas.create_text(18, center, anchor="w", text=node[1] or "(hidden)", fill=INK,
                           font=("Segoe UI", 11), width=270)
        canvas.create_oval(300, center - 6, 312, center + 6, fill=BLUE)
        for ap in neighbors:
            canvas.create_line(312, center, 418, y, fill="#708bad", width=2)
            canvas.create_oval(416, y - 5, 426, y + 5, fill=GREEN)
            canvas.create_text(440, y, anchor="w", text=ap[1], fill=INK, font=("Consolas", 11))
            canvas.create_text(635, y, anchor="w", text=graph.edges[node, ap]["security"], fill=BLUE)
            y += 36
        y += 12
    canvas.configure(scrollregion=(0, 0, 740, y))


class Guardian:
    def __init__(self, root, storage):
        self.root = root
        self.poll = None
        self.session = Session(storage)
        self.workers = ThreadPoolExecutor(max_workers=1)
        self.busy = False
        self.pages = {
            "Dashboard": self.dashboard,
            "Live Scan": self.live_scan,
            "Threat Detection": self.history,
            "Trusted Networks": self.trusted,
            "Knowledge Graph": self.graph,
            "ML Analytics": self.analytics,
            "Hardware Settings": self.hardware,
        }
        root.title("WiFi Guardian")
        root.geometry("1150x780")
        root.minsize(980, 680)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TButton", font=("Segoe UI", 10), padding=8, background=PANEL, foreground=INK)
        style.map("TButton", background=[("active", "#244466")])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=INK, rowheight=26)
        style.configure("Treeview.Heading", background="#213450", foreground=INK)
        style.map("Treeview", background=[("selected", "#285777")])
        sidebar = tk.Frame(root, bg=PANEL, padx=14, pady=18)
        sidebar.pack(side="left", fill="y")
        caption(sidebar, "WiFi Guardian", BLUE, 17)
        caption(sidebar, "LOCAL  /  DESKTOP")
        self.nav = {}
        for name in self.pages:
            item = tk.Button(sidebar, text=name, anchor="w", relief="flat", padx=10, pady=10,
                             font=("Segoe UI", 11), activebackground=BLUE,
                             command=lambda page=name: self.show(page))
            item.pack(fill="x", pady=2)
            self.nav[name] = item
        caption(sidebar, "Access points only\nManual snapshots", MUTED)
        self.status = caption(root, "Ready", BLUE)
        self.body = tk.Frame(root, bg=BG, padx=20, pady=6)
        self.body.pack(fill="both", expand=True)
        self.show("Dashboard")

    def close(self):
        if self.poll is not None:
            self.root.after_cancel(self.poll)
        self.root.withdraw()
        self.workers.shutdown(wait=True, cancel_futures=True)
        self.root.destroy()

    def show(self, page):
        if self.busy:
            return
        for child in self.body.winfo_children():
            child.destroy()
        for name, item in self.nav.items():
            item.configure(bg="#20415c" if page == name else PANEL, fg=BLUE if page == name else INK)
        self.current_page = page
        self.status.configure(text="Ready", fg=BLUE)
        caption(self.body, page, INK, 21)
        try:
            self.pages[page]()
        except Exception as error:
            self.status.configure(text=str(error), fg=RED)

    def run_task(self, destination, task, *args):
        if self.busy:
            return
        self.busy = True
        self.status.configure(text="Working locally...", fg=AMBER)
        future = self.workers.submit(task, *args)

        def finish():
            if not future.done():
                self.poll = self.root.after(60, finish)
                return
            self.poll = None
            self.busy = False
            try:
                future.result()
            except Exception as error:
                if destination == "ML Analytics":
                    self.show(destination)
                self.status.configure(text=f"Action failed. {error}", fg=RED)
                return
            self.show(destination)

        self.poll = self.root.after(60, finish)

    def dashboard(self):
        if self.session.snapshot is None:
            caption(self.body, "No batch yet. Choose a source in Live Scan or preview the synthetic example.")
            row = actions(self.body)
            button(row, "Open Live Scan", lambda: self.show("Live Scan"))
            button(row, DEMO, lambda: self.collect(DEMO))
            return
        mode, timestamp, source, rows = self.session.snapshot
        caption(self.body, f"{mode}   /   {source}   /   {timestamp[:19]} UTC", AMBER if source == DEMO else BLUE)
        if not rows:
            caption(self.body, "The listing contained no access points.")
            return
        counts = Counter(row["risk"] for row in rows)
        strip = actions(self.body)
        totals = [("Distinct BSSIDs", len({r["bssid"] for r in rows}), BLUE)]
        totals.extend((risk, counts[risk], color) for risk, color in RISKS.items())
        for title, count, color in totals:
            tile = tk.Frame(strip, bg=PANEL, padx=10)
            tile.pack(side="left", expand=True, fill="both", padx=3)
            caption(tile, f"{title}    {count}", color, 12)
        panels = actions(self.body)
        signal = tk.Frame(panels, bg=PANEL, padx=10)
        signal.pack(side="left", fill="both", expand=True, padx=(0, 8))
        caption(signal, "Signal   /   strongest per unit", BLUE, 12)
        for field, unit in (("signal_percent", "%"), ("rssi", " dBm")):
            readings = sorted((r[field], r["bssid"]) for r in rows if r[field] is not None)
            for value, address in reversed(readings[-2:]):
                caption(signal, f"{address}     {value:g}{unit}", INK)
                fraction = value / 100 if unit == "%" else (127 + value) / 127
                ttk.Progressbar(signal, value=100 * fraction).pack(fill="x")
        if len(signal.winfo_children()) == 1:
            caption(signal, "Signal unavailable")
        bars = tk.Canvas(panels, height=190, bg=PANEL, highlightthickness=0, width=410)
        bars.pack(side="left", fill="both", expand=True)
        bars.create_text(15, 20, anchor="w", text="Security modes   /   observations", fill=BLUE, font=("Segoe UI", 12))
        for index, (name, total) in enumerate(Counter(r["security"] for r in rows).most_common()):
            y = 48 + index * 24
            bars.create_text(15, y, text=name, fill=INK, anchor="w")
            bars.create_rectangle(95, y - 5, 95 + 240 * total / len(rows), y + 5, fill=BLUE)
            bars.create_text(360, y, text=total, fill=INK)
        links = actions(self.body)
        button(links, "Snapshot graph", lambda: self.snapshot_graph(rows, source, timestamp))
        caption(links, "Trusted means a local metadata match. Review flags require investigation.")

        observations(self.body, sorted(rows, key=lambda r: list(RISKS).index(r["risk"]), reverse=True))

    def snapshot_graph(self, rows, source, timestamp):
        window = tk.Toplevel(self.root)
        window.title("Network names and advertised access points")
        window.configure(bg=BG)
        window.geometry("830x520")
        window.minsize(780, 340)
        caption(window, f"{source}   /   {timestamp[:19]} UTC", BLUE, 13)
        caption(window, "Observed SSID to BSSID pairs. Repeated pairs show the last listed security mode.")
        relationships(window, trusted_graph(rows))

    def collect(self, source):
        if self.busy:
            return
        path = None
        if source in IMPORTS:
            path = filedialog.askopenfilename(filetypes=[("Observation CSV", "*.csv")])
            if not path:
                return
        self.run_task("Dashboard", self.session.analyze, source, path)

    def live_scan(self):
        caption(self.body, "Read the local Windows adapter once. No network is joined. Windows may return cached entries.")
        button(actions(self.body), "Read Windows AP listing", lambda: self.collect(WINDOWS))
        caption(self.body, "Choose an authorized UTF-8 file with ssid and bssid headers. Leave missing readings blank.")
        row = actions(self.body)
        for source in IMPORTS:
            button(row, source, lambda name=source: self.collect(name))
        caption(self.body, "Windows and approved files save observations and identifiers locally in SQLite.")
        caption(self.body, "Synthetic demo uses four examples and simulated records. It skips history and trained models.", AMBER)
        button(actions(self.body), DEMO, lambda: self.collect(DEMO))

    def history(self):
        history = self.session.storage.history()
        caption(self.body, "Last 50 saved batches. Select a row for its original assessment. Demo batches are excluded.")
        if not history:
            caption(self.body, "No saved observations yet.")
            return
        filters = actions(self.body)
        review_only = tk.BooleanVar(value=True)
        caption(filters, "Review includes every observation without a clean trusted match.")
        rows = [{"UTC": stamp[:19], "source": source, "rows": len(batch),
                 "review": sum(row["risk"] != "Trusted" for row in batch)}
                for stamp, source, batch in history]
        grid = table(self.body, {"UTC": 180, "source": 180, "rows": 80, "review": 90}, rows, 5)
        details = tk.Frame(self.body, bg=BG)
        details.pack(fill="both", expand=True)

        def select(event=None):
            if not grid.selection():
                return
            for child in details.winfo_children():
                child.destroy()
            stamp, source, batch = history[grid.index(grid.selection()[0])]
            caption(details, f"Saved   /   {source}   /   {stamp[:19]} UTC", BLUE)
            visible = [row for row in batch if not review_only.get() or row["risk"] != "Trusted"]
            if visible:
                observations(details, visible)
            elif batch:
                caption(details, "No items need review. Clear the filter to see every row.")
            else:
                caption(details, "Empty listing.")

        ttk.Checkbutton(filters, text="Review only", variable=review_only,
                        command=select).pack(anchor="w")
        grid.bind("<<TreeviewSelect>>", select)
        grid.selection_set(grid.get_children()[0])

    def trusted(self):
        records, invalid = self.session.storage.trusted()
        caption(self.body, "Confirm the AP details independently. HMAC checks local record integrity only.")
        if invalid:
            caption(self.body, f"{len(invalid)} failed checks. Excluded from the graph. Review your local backup.", RED)
        table(self.body, {"ssid": 230, "bssid": 200, "security": 120}, records, 6)
        fields = {}
        for key, title in (("ssid", "Network name"), ("bssid", "BSSID"), ("security", "Security mode")):
            line = actions(self.body)
            tk.Label(line, text=title, width=18, bg=BG, fg=INK, anchor="w").pack(side="left")
            fields[key] = tk.StringVar()
            if key == "security":
                ttk.Combobox(line, textvariable=fields[key], state="readonly",
                             values=("WPA2", "WPA3", "OPEN", "WEP", "WPA")).pack(side="left")
            else:
                ttk.Entry(line, textvariable=fields[key], width=38).pack(side="left")

        def save():
            if self.busy:
                return
            values = {key: field.get() for key, field in fields.items()}
            try:
                row = normalize(values)
            except ValueError as error:
                self.status.configure(text=str(error), fg=RED)
                return
            previous = next((r for r in records if r["bssid"] == row.bssid), None)
            prompt = "Replace the existing record" if previous else "Save this record"
            if messagebox.askyesno("Verify details", f"{prompt} for {row.ssid} / {row.bssid} / {row.security} after independent verification?"):
                self.run_task("Trusted Networks", self.session.save_record, values)

        button(actions(self.body), "Verify and save", save)
        caption(self.body, "Changes apply to future analyses. Earlier snapshots retain their original flags.")

    def graph(self):
        records, invalid = self.session.storage.trusted()
        graph = trusted_graph(records)
        caption(self.body, f"NetworkX   /   {graph.number_of_edges()} saved relationships   /   {len(invalid)} excluded")
        caption(self.body, "SSID                                      BSSID and expected security", BLUE)
        frame = tk.Frame(self.body, bg=PANEL)
        frame.pack(fill="both", expand=True)
        relationships(frame, graph)
        configured = all(os.environ.get(key) for key in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"))
        state = "Environment values present" if configured else "Environment values missing"
        caption(self.body, f"Neo4j: {state}. Desktop runs locally. Database sync is disabled.")

    def analytics(self):
        caption(self.body, "Isolation Forest and One-Class SVM use channel and security. Scores cannot establish AP identity.")
        button(actions(self.body), "View synthetic decision scores", self.demo_graph)
        rows = [r for _, source, batch in self.session.storage.history() if source == WINDOWS for r in batch]
        summary = profile(rows)
        caption(self.body, "Recent Windows history   /   " + "   /   ".join(
            f"{key}: {value}" for key, value in summary.items() if isinstance(value, int)
        ))
        caption(self.body, "Training requires 10 to 5,000 approved rows labeled legitimate. Models last until you close this app.")
        controls = actions(self.body)
        button(controls, "Train both from CSV", lambda: self.choose_file(self.session.fit))
        if not self.session.models:
            caption(self.body, "No desktop models trained in this session.", AMBER)
            return
        button(controls, "Evaluate held-out CSV", lambda: self.choose_file(self.session.validate))
        caption(self.body, f"Both models active for new Windows and CSV batches. Training rows: {self.session.training_count}", GREEN)
        caption(self.body, "Use a separate collection labeled legitimate and suspicious. Verify label quality and independence.")
        if self.session.metrics:
            caption(self.body, f"File-specific results   /   {self.session.test_summary}", BLUE)
            button(actions(self.body), "View held-out graphs", self.metric_graph)
            fields = {key: 168 for key in self.session.metrics[0]}
            display = [{key: value if isinstance(value, str) else f"{value:.5g}"
                        for key, value in row.items()} for row in self.session.metrics]
            table(self.body, fields, display, 3)

    def choose_file(self, operation):
        if self.busy:
            return
        path = filedialog.askopenfilename(filetypes=[("Labeled CSV", "*.csv")])
        if path:
            self.run_task("ML Analytics", operation, path)

    def demo_graph(self):
        if self.busy:
            return
        window = tk.Toplevel(self.root)
        draw(window)

    def metric_graph(self):
        if self.busy or not self.session.metrics:
            return
        window = tk.Toplevel(self.root)
        draw_metrics(window, self.session.metrics, self.session.test_summary)

    def hardware(self):
        caption(self.body, "Windows adapter", BLUE, 14)
        caption(self.body, "Use Live Scan for an on-demand AP listing. English Windows output and location permission may be required.")
        caption(self.body, "Lab hardware deferred", AMBER, 14)
        caption(self.body, "Confirm the model, adapter and lab protocol with your professor. Approved lab export accepts CSV only.")
        caption(self.body, "No router access, connected-client discovery or external device control.")
        button(actions(self.body), "Go to Live Scan", lambda: self.show("Live Scan"))


if __name__ == "__main__":
    root = tk.Tk()
    Guardian(root, Storage())
    root.mainloop()
