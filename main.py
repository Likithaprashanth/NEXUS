import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path
import subprocess, json, re, hashlib, datetime, threading, queue, csv, os, platform

try:
    import nexus_report          # court-style PDF builder (needs: pip install reportlab)
    PDF_OK = True
except Exception:
    PDF_OK = False

try:
    import serial                # ESP32-S3 serial link (needs: pip install pyserial)
    SERIAL_OK = True
except Exception:
    SERIAL_OK = False

ESP_PORT = "COM6"
ESP_BAUD = 115200
esp_data = {}
esp_queue = queue.Queue()

# ============================================================
# NEXUS - USB FORENSIC EXAMINATION SYSTEM
# ============================================================
PROJECT_DIR = Path(__file__).resolve().parent
REPORT_FILE = PROJECT_DIR / "NEXUS_Evidence_Report.txt"
HASH_FILE = PROJECT_DIR / "NEXUS_Evidence_Report.sha256"
EVIDENCE_DIR = PROJECT_DIR / "evidence"
CASE_FILE = PROJECT_DIR / "case_info.json"
TOOL_VERSION = "1.0"

BG, PANEL, PANEL2, LINE = "#15171A", "#1E2125", "#2A2E34", "#363B42"
AMBER, TEXT, MUTED = "#FFB000", "#E8E8E8", "#8C939C"
GREEN, RED = "#4CD964", "#FF5C5C"

devices = []
full_hash = ""

root = tk.Tk()
root.title("NEXUS | USB Forensic Examination System")
root.configure(bg=BG)
root.geometry("1280x800")
root.minsize(1100, 700)

style = ttk.Style()
style.theme_use("clam")
style.configure("N.Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT,
                rowheight=26, borderwidth=0, bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL,
                font=("Segoe UI", 10))
style.configure("N.Treeview.Heading", background=PANEL2, foreground=AMBER,
                font=("Segoe UI", 10, "bold"), relief="flat")
style.map("N.Treeview", background=[("selected", AMBER)], foreground=[("selected", BG)])
style.map("N.Treeview.Heading", background=[("active", PANEL2)])
style.layout("N.Vertical.TScrollbar",
             [("Vertical.Scrollbar.trough",
               {"sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
style.configure("N.Vertical.TScrollbar", background=LINE, troughcolor=PANEL, bordercolor=PANEL,
                lightcolor=LINE, darkcolor=LINE, gripcount=0, width=8)
style.map("N.Vertical.TScrollbar", background=[("active", AMBER), ("pressed", AMBER)],
          lightcolor=[("active", AMBER)], darkcolor=[("active", AMBER)])


# ---------------- helpers ----------------
def log(message, level="info"):
    stamp = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{stamp}]  {message}\n"
    for box in (log_box,):
        box.configure(state="normal")
        box.insert("end", line, level)
        box.see("end")
        box.configure(state="disabled")


def set_status(text, color=GREEN):
    status_label.configure(text=f"\u25cf  {text}", fg=color)


def extract_ids(instance_id):
    vid = re.search(r"VID_([0-9A-F]{4})", instance_id, re.I)
    pid = re.search(r"PID_([0-9A-F]{4})", instance_id, re.I)
    return (vid.group(1).upper() if vid else "--", pid.group(1).upper() if pid else "--")


def serial_from_instance(instance_id):
    last = instance_id.split("\\")[-1]
    return last if last and "&" not in last else None


def make_panel(parent, title):
    frame = tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
    tk.Label(frame, text=title, bg=PANEL, fg=AMBER, anchor="w",
             font=("Segoe UI", 10, "bold"), padx=14, pady=9).pack(fill="x")
    tk.Frame(frame, bg=LINE, height=1).pack(fill="x")
    return frame


values = {}


def add_rows(panel, rows):
    body = tk.Frame(panel, bg=PANEL)
    body.pack(fill="x", padx=14, pady=(6, 8))
    body.grid_columnconfigure(1, weight=1)
    for r, (key, label) in enumerate(rows):
        tk.Label(body, text=label, bg=PANEL, fg=MUTED, anchor="w", font=("Segoe UI", 9),
                 width=16).grid(row=r, column=0, sticky="w", pady=2)
        v = tk.Label(body, text="--", bg=PANEL, fg=TEXT, anchor="w", justify="left",
                     font=("Segoe UI", 9, "bold"), wraplength=190)
        v.grid(row=r, column=1, sticky="w", pady=2)
        values[key] = v


def set_value(key, text):
    values[key].configure(text=text if text else "--")


# ---------------- connection history ----------------
HISTORY_FILE = PROJECT_DIR / "usb_history.csv"
HISTORY_COLS = ["timestamp", "event", "device_name", "vendor_id", "product_id", "device_class", "instance_id"]
HCOLS = ("time", "event", "name", "vid", "pid", "class")


def add_history_row(row):
    hist_tree.insert("", 0, values=(row[0].replace("T", " ")[:19], row[1], row[2], row[3], row[4], row[5]),
                     tags=(row[1],))
    hist_count.configure(text=f"{len(hist_tree.get_children())} events shown  \u2022  saved to {HISTORY_FILE.name}")


def record_event(event, d):
    vid, pid = extract_ids(d["InstanceId"])
    row = [datetime.datetime.now().astimezone().isoformat(timespec="seconds"), event,
           d["FriendlyName"], vid, pid, d["Class"], d["InstanceId"]]
    try:
        new_file = not HISTORY_FILE.exists()
        with HISTORY_FILE.open("a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new_file:
                w.writerow(HISTORY_COLS)
            w.writerow(row)
    except Exception as error:
        log(f"History save failed: {error}", "err")
    add_history_row(row)


def load_history():
    if not HISTORY_FILE.exists():
        return
    try:
        with HISTORY_FILE.open(newline="", encoding="utf-8") as f:
            rows = list(csv.reader(f))[1:]
        for row in rows[-500:]:
            if len(row) >= 7:
                add_history_row(row)
        log(f"History loaded: {len(rows)} earlier events.", "muted")
    except Exception as error:
        log(f"History load failed: {error}", "err")


def open_history_file():
    if HISTORY_FILE.exists():
        os.startfile(HISTORY_FILE)
    else:
        messagebox.showinfo("NEXUS", "No history has been recorded yet.")


def show_tab(key):
    cur_view.pack_forget()
    hist_view.pack_forget()
    (cur_view if key == "now" else hist_view).pack(fill="both", expand=True)
    for k, b in tab_buttons.items():
        b.configure(bg=AMBER if k == key else PANEL2, fg=BG if k == key else MUTED)


# ---------------- live scanning and analysis ----------------
STEP_NAMES = ["Device detected", "Reading Windows PnP metadata",
              "Reading USB descriptors (ESP32-S3)", "Calculating SHA-256", "Evidence ready"]
SPIN = "\u25d0\u25d3\u25d1\u25d2"
DOT = "\u25cf"
DIM_DOT, DIM_AMBER = "#3A3F46", "#5A4A1A"
STATE_STYLE = {0: (DOT, DIM_DOT), 2: ("\u2714", GREEN), 3: ("\u2013", MUTED), 4: ("\u2716", RED)}
steps_state = [0] * len(STEP_NAMES)
step_icons, step_texts = [], []
jobs = []
prev_ids = None
last_error = None
spin_i = 0
pulse_on = False
ring_color = DIM_AMBER
manual_request = False
scan_queue = queue.Queue()
wake = threading.Event()


def scan_pnp():
    script = r"""
    Get-PnpDevice -PresentOnly |
    Where-Object { $_.InstanceId -like 'USB\*' -or $_.InstanceId -like 'USBSTOR\*' } |
    Select-Object Status, Class, FriendlyName, InstanceId |
    ConvertTo-Json -Compress
    """
    result = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, timeout=20)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "PowerShell scan failed.")
    out = result.stdout.strip()
    parsed = json.loads(out) if out else []
    found = parsed if isinstance(parsed, list) else [parsed]
    for d in found:
        d["FriendlyName"] = d.get("FriendlyName") or "Unknown device"
        d["Class"] = d.get("Class") or "--"
        d["Status"] = d.get("Status") or "--"
        d["InstanceId"] = d.get("InstanceId") or ""
    return found


def scan_worker():
    global manual_request
    while True:
        wake.wait(timeout=2.0)
        wake.clear()
        manual, manual_request = manual_request, False
        try:
            scan_queue.put(("scan", scan_pnp(), manual))
        except Exception as error:
            scan_queue.put(("error", str(error), manual))


def esp32_worker():
    if not SERIAL_OK:
        return
    while True:
        try:
            with serial.Serial(ESP_PORT, ESP_BAUD, timeout=1) as ser:
                esp_queue.put(("log", f"ESP32-S3 connected on {ESP_PORT}.", "ok"))
                while True:
                    raw = ser.readline().decode("utf-8", errors="ignore").strip()
                    if raw.startswith("{"):
                        esp_queue.put(("esp", json.loads(raw), None))
        except Exception:
            threading.Event().wait(3.0)


def request_scan():
    global manual_request
    manual_request = True
    log("Manual scan requested.")
    wake.set()


def refresh_steps():
    done = 0
    for i, st in enumerate(steps_state):
        icon, color = (SPIN[spin_i], AMBER) if st == 1 else STATE_STYLE[st]
        step_icons[i].configure(text=icon, fg=color)
        step_texts[i].configure(text=STEP_NAMES[i] + (" (not acquired)" if st == 3 else ""),
                                fg=TEXT if st in (1, 2) else (RED if st == 4 else MUTED))
        if st in (2, 3):
            done += 1
    bar.place_configure(relwidth=done / len(steps_state))


def set_steps(states):
    steps_state[:] = states
    refresh_steps()


def mark_step(i, state):
    steps_state[i] = state
    refresh_steps()


def draw_icon():
    c = icon_canvas
    c.delete("all")
    c.create_oval(4, 4, 116, 116, outline=ring_color, width=3, tags="ring")
    c.create_oval(14, 14, 106, 106, outline=LINE, width=2, fill=PANEL2)
    a = AMBER
    c.create_line(60, 40, 60, 82, fill=a, width=4)               # stem
    c.create_polygon(60, 26, 51, 40, 69, 40, fill=a, outline=a)  # arrow head
    c.create_oval(53, 80, 67, 94, fill=a, outline=a)             # base circle
    c.create_line(60, 70, 45, 60, 45, 54, fill=a, width=3)       # left branch
    c.create_oval(40, 47, 50, 57, fill=a, outline=a)
    c.create_line(60, 62, 75, 52, 75, 48, fill=a, width=3)       # right branch
    c.create_rectangle(70, 40, 80, 50, fill=a, outline=a)


def live_message(title, sub="", color=MUTED):
    global ring_color
    ring_color = DIM_AMBER if color == MUTED else color
    live_title.configure(text=title)
    live_sub.configure(text=sub, fg=color)
    icon_canvas.itemconfigure("ring", outline=ring_color)


def animate():
    global spin_i, pulse_on
    spin_i = (spin_i + 1) % len(SPIN)
    busy = False
    for i, st in enumerate(steps_state):
        if st == 1:
            busy = True
            step_icons[i].configure(text=SPIN[spin_i])
    if busy:
        pulse_on = not pulse_on if spin_i % 2 == 0 else pulse_on
        icon_canvas.itemconfigure("ring", outline=AMBER if pulse_on else DIM_AMBER)
    root.after(150, animate)


def cancel_jobs():
    for j in jobs:
        root.after_cancel(j)
    jobs.clear()


def run_sequence(d):
    """Live analysis: runs automatically whenever a new USB device appears."""
    cancel_jobs()
    vid, pid = extract_ids(d.get("InstanceId", ""))
    live_message("Analysing device", "Analysing", AMBER)
    set_steps([1, 0, 0, 0, 0])
    set_status("ANALYSING", AMBER)
    log(f"Analysing {d.get('FriendlyName', 'USB device')} (VID {vid}, PID {pid}).")

    def step_pnp():
        set_steps([2, 1, 0, 0, 0])

    def step_descriptors():
        set_steps([2, 2, 1, 0, 0])
        log("Windows PnP metadata read.", "ok")

    def step_hash():
        set_steps([2, 2, 3, 1, 0])
        log("Descriptors not acquired: ESP32-S3 host interface not connected.", "muted")

    def step_finish():
        generate_report(auto=True)

    jobs.append(root.after(500, step_pnp))
    jobs.append(root.after(1200, step_descriptors))
    jobs.append(root.after(1900, step_hash))
    jobs.append(root.after(2600, step_finish))


def pick_target(added):
    for d in reversed(added):
        if "ROOT_HUB" not in d.get("InstanceId", "").upper():
            return d
    return added[-1]


def handle_scan(new, manual):
    global devices, prev_ids, last_error
    last_error = None
    ids = {d["InstanceId"] for d in new}
    first = prev_ids is None
    added = [] if first else [d for d in new if d["InstanceId"] not in prev_ids]
    removed = [] if first else [d for d in devices if d["InstanceId"] not in ids]
    changed = first or ids != prev_ids
    prev_ids = ids
    if not (changed or manual):
        return
    devices = new

    tree.delete(*tree.get_children())
    for i, d in enumerate(devices):
        vid, pid = extract_ids(d["InstanceId"])
        tree.insert("", "end", iid=str(i), values=(i + 1, d["FriendlyName"], vid, pid, d["Class"], d["Status"]))
    count_label.configure(text=f"{len(devices)} entries detected")

    if first:
        log(f"Initial scan: {len(devices)} USB entries present.", "ok")
        for d in devices:
            record_event("Present", d)
    elif manual and not changed:
        log(f"Scan completed. {len(devices)} entries found.", "ok")
    for d in removed:
        vid, pid = extract_ids(d["InstanceId"])
        log(f"Removed: {d['FriendlyName']} (VID {vid}, PID {pid})", "err")
        record_event("Removed", d)
    for d in added:
        vid, pid = extract_ids(d["InstanceId"])
        log(f"Connected: {d['FriendlyName']} (VID {vid}, PID {pid})", "ok")
        record_event("Connected", d)

    if added:
        target = pick_target(added)
        tree.selection_set(str(devices.index(target)))
        run_sequence(target)
    else:
        if removed:
            cancel_jobs()
            set_steps([0] * len(STEP_NAMES))
            live_message("Device removed", "Idle", RED)
            set_status("READY")
        if devices:
            tree.selection_set("0")
        else:
            show_device(None)


def handle_error(message, manual):
    global last_error
    if message != last_error or manual:
        log(f"USB scan failed: {message}", "err")
        set_status("SCAN FAILED", RED)
    last_error = message
    if manual:
        messagebox.showerror("NEXUS USB Scan Error", message)


def poll_queue():
    try:
        while True:
            kind, data, manual = scan_queue.get_nowait()
            if kind == "scan":
                handle_scan(data, manual)
            else:
                handle_error(data, manual)
    except queue.Empty:
        pass

    try:
        while True:
            kind, data, _ = esp_queue.get_nowait()
            if kind == "log":
                log(data, "ok")
            elif kind == "esp":
                ev = data.get("event")
                if ev == "descriptors":
                    esp_data.clear()
                    esp_data.update(data)
                    for k in ("manufacturer", "product", "serial", "speed",
                              "dev_desc", "config", "interface", "endpoint"):
                        if k in data:
                            set_value(k, data[k])
                    mark_step(2, 2)
                    log(f"ESP32-S3 descriptors acquired (VID {data.get('vid', '--')}, PID {data.get('pid', '--')}).", "ok")
                elif ev == "disconnected":
                    log("Target USB device removed from ESP32-S3 OTG port.", "err")
    except queue.Empty:
        pass

    root.after(200, poll_queue)


def show_device(d):
    if d is None:
        for k in values:
            set_value(k, "--")
        return
    iid = d.get("InstanceId", "")
    vid, pid = extract_ids(iid)
    serial = serial_from_instance(iid)
    set_value("name", d.get("FriendlyName", "Unknown device"))
    set_value("vid", vid)
    set_value("pid", pid)
    set_value("manufacturer", esp_data.get("manufacturer") or "Not acquired")
    set_value("product", esp_data.get("product") or "Not acquired")
    set_value("serial", esp_data.get("serial") or (f"{serial} (Instance ID)" if serial else "Not provided"))
    set_value("class", d.get("Class", "--"))
    set_value("speed", esp_data.get("speed") or "Not acquired")
    for k in ("dev_desc", "config", "interface", "endpoint"):
        set_value(k, esp_data.get(k) or "Not acquired")


def on_select(event=None):
    sel = tree.selection()
    if sel:
        d = devices[int(sel[0])]
        show_device(d)
        log(f"Selected: {d.get('FriendlyName', 'Unknown')}")


def read_usb_information():
    if not devices:
        log("No USB device information available.", "err")
        return
    on_select()
    log("Showing Windows PnP metadata.", "ok")
    log("Raw descriptors need the ESP32-S3 host interface.", "muted")


# ---------------- case details + PDF report ----------------
last_pdf = None


def load_case():
    try:
        return json.loads(CASE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def open_case_dialog():
    win = tk.Toplevel(root)
    win.title("Case details")
    win.configure(bg=PANEL)
    win.resizable(False, False)
    win.transient(root)
    info = load_case()
    fields = (("case_id", "Case / project reference"), ("examiner", "Examiner name"),
              ("organisation", "Organisation"), ("remarks", "Remarks"))
    entries = {}
    for r, (key, label) in enumerate(fields):
        top = 14 if r == 0 else 5
        tk.Label(win, text=label, bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).grid(
            row=r, column=0, sticky="w", padx=(16, 10), pady=(top, 0))
        e = tk.Entry(win, width=46, bg=BG, fg=TEXT, insertbackground=AMBER, relief="flat", font=("Segoe UI", 10))
        e.insert(0, info.get(key, ""))
        e.grid(row=r, column=1, padx=(0, 16), pady=(top, 0), ipady=5)
        entries[key] = e

    def save():
        data = {k: e.get().strip() for k, e in entries.items()}
        try:
            CASE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
            log("Case details saved.", "ok")
        except Exception as error:
            log(f"Case details not saved: {error}", "err")
        win.destroy()

    tk.Button(win, text="Save", command=save, bg=AMBER, fg=BG, activebackground=AMBER, relief="flat", bd=0,
              padx=18, pady=6, font=("Segoe UI", 10, "bold"), cursor="hand2").grid(
        row=len(fields), column=1, sticky="e", padx=16, pady=14)
    win.grab_set()


def save_pdf_report():
    """Court-style PDF plus a sidecar .sha256 in the evidence folder. Returns (path, digest) or None."""
    global last_pdf
    if not PDF_OK:
        log("PDF report skipped: run 'pip install reportlab', then restart NEXUS.", "err")
        return None
    now = datetime.datetime.now().astimezone()
    rid = f"NEXUS-{now:%Y%m%d-%H%M%S}"
    EVIDENCE_DIR.mkdir(exist_ok=True)
    pdf = EVIDENCE_DIR / f"NEXUS_Report_{rid}.pdf"
    rows = []
    for d in devices:
        iid = d.get("InstanceId", "")
        vid, pid = extract_ids(iid)
        rows.append({"name": d.get("FriendlyName", "Unknown device"), "vid": vid, "pid": pid,
                     "cls": d.get("Class", "--"), "status": d.get("Status", "--"),
                     "instance_id": iid, "serial": serial_from_instance(iid)})
    data = {"report_id": rid, "generated": now.isoformat(timespec="seconds"), "tool_version": TOOL_VERSION,
            "host": platform.node(), "os": f"{platform.system()} {platform.release()}",
            "case": load_case(), "devices": rows, "esp32": dict(esp_data) if esp_data else {},
            "pdf_name": pdf.name,
            "method": "Windows PowerShell PnP enumeration (Get-PnpDevice)",
            "data_hash": hashlib.sha256(json.dumps(rows, sort_keys=True).encode("utf-8")).hexdigest()}
    nexus_report.build_pdf(pdf, data)
    digest = hashlib.sha256(pdf.read_bytes()).hexdigest()
    pdf.with_suffix(".sha256").write_text(f"{digest}  {pdf.name}\n", encoding="utf-8")
    last_pdf = pdf
    return pdf, digest


def check_pdf():
    """(ok, digest) for the latest PDF report, or (None, None) when there is none."""
    if not last_pdf or not last_pdf.exists() or not last_pdf.with_suffix(".sha256").exists():
        return None, None
    cur = hashlib.sha256(last_pdf.read_bytes()).hexdigest()
    m = re.search(r"\b([a-fA-F0-9]{64})\b", last_pdf.with_suffix(".sha256").read_text(encoding="utf-8"))
    return (bool(m) and cur == m.group(1).lower()), cur


def open_reports_folder():
    EVIDENCE_DIR.mkdir(exist_ok=True)
    os.startfile(EVIDENCE_DIR)


# ---------------- evidence report ----------------
def generate_report(auto=False):
    global full_hash
    if not devices:
        if not auto:
            messagebox.showwarning("NEXUS", "No USB devices were detected. Scan first.")
        return
    ts = datetime.datetime.now().astimezone().isoformat()
    L = ["=" * 65, "NEXUS - USB FORENSIC EXAMINATION SYSTEM",
         "USB DEVICE EXAMINATION AND EVIDENCE REPORT", "=" * 65, "",
         f"Examination date: {ts}",
         "Acquisition method: Windows PowerShell PnP enumeration",
         f"Number of detected entries: {len(devices)}", "",
         "-" * 65, "DEVICE INFORMATION", "-" * 65]
    for i, d in enumerate(devices, 1):
        iid = d.get("InstanceId", "")
        vid, pid = extract_ids(iid)
        L += ["", f"DEVICE {i}", f"Device name: {d.get('FriendlyName', 'Unknown')}",
              f"Vendor ID: {vid}", f"Product ID: {pid}",
              f"Device class: {d.get('Class', '--')}", f"PnP status: {d.get('Status', '--')}",
              f"Instance ID: {iid}"]
    if esp_data:
        L += ["", "-" * 65, "ESP32-S3 DESCRIPTOR DATA", "-" * 65]
        for k, v in esp_data.items():
            L.append(f"{k}: {v}")
    L += ["", "-" * 65, "ACQUISITION LIMITATIONS", "-" * 65,
          "This report contains Windows Plug-and-Play metadata.",
          "It does not represent a complete raw USB descriptor acquisition.",
          "Manufacturer, product string, serial number, speed, configuration,",
          "interface and endpoint descriptors have not been independently",
          "acquired through the ESP32-S3 USB host interface.", "",
          "-" * 65, "INTEGRITY INFORMATION", "-" * 65,
          "A SHA-256 hash is generated for this saved report.",
          "The hash verifies the report file against its saved hash value.",
          "It does not independently establish the authenticity of the",
          "original device or the acquisition process.", "",
          "=" * 65, "END OF NEXUS REPORT", "=" * 65]
    try:
        REPORT_FILE.write_text("\n".join(L), encoding="utf-8")
        full_hash = hashlib.sha256(REPORT_FILE.read_bytes()).hexdigest()
        HASH_FILE.write_text(f"SHA-256: {full_hash}\n", encoding="utf-8")
        hash_label.configure(text=f"{full_hash[:12]}\u2026{full_hash[-6:]}", fg=AMBER)
        log("Evidence report generated. SHA-256 calculated.", "ok")
        try:
            res = save_pdf_report()
        except Exception as error:
            res = None
            log(f"PDF report failed: {error}", "err")
        if res:
            full_hash = res[1]
            hash_label.configure(text=f"{full_hash[:12]}\u2026{full_hash[-6:]}", fg=AMBER)
            log(f"PDF report saved: evidence/{res[0].name}", "ok")
        verify_label.configure(text="")
        steps_state[2] = 3 if steps_state[2] != 2 else 2
        set_steps([2, 2, steps_state[2], 2, 2])
        live_message("Evidence ready", "Complete", GREEN)
        set_status("READY")
        log("Evidence ready. Use Verify Evidence to confirm integrity.", "ok")
        if not auto:
            messagebox.showinfo("NEXUS", f"Evidence report generated.\n\nText report:\n{REPORT_FILE}"
                                + (f"\n\nPDF report:\n{last_pdf}" if last_pdf else ""))
    except Exception as error:
        mark_step(3, 4)
        live_message("Report failed", "Error", RED)
        set_status("REPORT FAILED", RED)
        log(f"Report generation failed: {error}", "err")
        messagebox.showerror("Report Error", str(error))


def verify_evidence():
    global full_hash
    if not REPORT_FILE.exists() or not HASH_FILE.exists():
        messagebox.showwarning("NEXUS", "No evidence report or hash file found.\nGenerate a report first.")
        return
    try:
        current = hashlib.sha256(REPORT_FILE.read_bytes()).hexdigest()
        m = re.search(r"(?:SHA-256:\s*)?\b([a-fA-F0-9]{64})\b", HASH_FILE.read_text(encoding="utf-8"))
        if not m:
            raise ValueError("Saved SHA-256 value is invalid.")
        txt_ok = current == m.group(1).lower()
        pdf_ok, pdf_digest = check_pdf()
        shown = pdf_digest or current
        full_hash = shown
        hash_label.configure(text=f"{shown[:12]}\u2026{shown[-6:]}", fg=AMBER)
        if txt_ok and pdf_ok is not False:
            log("Integrity verification PASSED.", "ok")
            mark_step(3, 2)
            mark_step(4, 2)
            live_message("Evidence verified", "Verified", GREEN)
            verify_label.configure(text="\u2714 VERIFIED", fg=GREEN)
            messagebox.showinfo("NEXUS - Integrity Check",
                                "VERIFICATION SUCCESSFUL\n\n" + ("The text report and the PDF report match their saved SHA-256 hashes."
                                                  if pdf_ok else "The report matches its saved SHA-256 hash."))
        else:
            log("Integrity verification FAILED.", "err")
            mark_step(4, 4)
            live_message("Verification failed", "Mismatch", RED)
            verify_label.configure(text="\u2716 MISMATCH", fg=RED)
            messagebox.showerror("NEXUS - Integrity Check",
                                 "VERIFICATION FAILED\n\nA report file does not match its saved hash.")
    except Exception as error:
        log(f"Verification error: {error}", "err")
        messagebox.showerror("Verification Error", str(error))


def copy_hash():
    if not full_hash:
        messagebox.showwarning("NEXUS", "Generate or verify a report first.")
        return
    root.clipboard_clear()
    root.clipboard_append(full_hash)
    log("SHA-256 hash copied to clipboard.", "ok")


# ============================================================
# LAYOUT
# ============================================================
root.grid_columnconfigure(0, minsize=230)
root.grid_columnconfigure(1, weight=1)
root.grid_columnconfigure(2, minsize=340)
root.grid_rowconfigure(1, weight=1)
root.grid_rowconfigure(2, minsize=120)

# header
header = tk.Frame(root, bg=PANEL, height=64, highlightbackground=AMBER, highlightthickness=0)
header.grid(row=0, column=0, columnspan=3, sticky="ew")
header.pack_propagate(False)
tk.Frame(root, bg=AMBER, height=2).grid(row=0, column=0, columnspan=3, sticky="sew")
tk.Label(header, text="NEXUS", bg=PANEL, fg=AMBER, font=("Segoe UI", 24, "bold")).pack(side="left", padx=(20, 12), pady=8)
tk.Label(header, text="USB FORENSIC EXAMINATION SYSTEM", bg=PANEL, fg=TEXT,
         font=("Segoe UI", 12, "bold")).pack(side="left", pady=(14, 0))
status_label = tk.Label(header, text="\u25cf  READY", bg=PANEL, fg=GREEN, font=("Segoe UI", 10, "bold"))
status_label.pack(side="right", padx=20)

# left: controls
left_col = tk.Frame(root, bg=BG)
left_col.grid(row=1, column=0, sticky="new", padx=(12, 6), pady=(12, 6))
left = make_panel(left_col, "CONTROLS")
left.pack(fill="x")


def nav_button(title, command):
    tk.Button(left, text=title, command=command, justify="left", anchor="w",
              bg=PANEL2, fg=TEXT, activebackground=AMBER, activeforeground=BG,
              relief="flat", bd=0, padx=12, pady=8, font=("Segoe UI", 10, "bold"),
              cursor="hand2").pack(fill="x", padx=10, pady=4)


nav_button("Detect USB Devices", request_scan)
nav_button("Read Descriptors", read_usb_information)
nav_button("Case Details", open_case_dialog)
nav_button("Generate Report", generate_report)
nav_button("Verify Evidence", verify_evidence)
nav_button("Open Reports Folder", open_reports_folder)

# centre: live examination + device table
centre_col = tk.Frame(root, bg=BG)
centre_col.grid(row=1, column=1, sticky="nsew", padx=6, pady=(12, 6))

live = make_panel(centre_col, "Live examination")
live.pack(fill="x", pady=(0, 8))
live_sub = tk.Label(live, text="Idle", bg=PANEL, fg=MUTED, font=("Segoe UI", 10))
live_sub.place(relx=1.0, x=-14, y=9, anchor="ne")

live_body = tk.Frame(live, bg=PANEL)
live_body.pack(fill="x", padx=14, pady=(8, 2))
icon_col = tk.Frame(live_body, bg=PANEL)
icon_col.pack(side="left", padx=(6, 26))
icon_canvas = tk.Canvas(icon_col, width=120, height=120, bg=PANEL, highlightthickness=0)
icon_canvas.pack()
live_title = tk.Label(icon_col, text="Waiting for device", bg=PANEL, fg=MUTED, font=("Segoe UI", 10))
live_title.pack(pady=(4, 0))

steps_col = tk.Frame(live_body, bg=PANEL)
steps_col.pack(side="left", fill="x", expand=True)
for i, name in enumerate(STEP_NAMES):
    row_ = tk.Frame(steps_col, bg=PANEL)
    row_.pack(fill="x", pady=2)
    icon = tk.Label(row_, text=DOT, bg=PANEL, fg=DIM_DOT, font=("Segoe UI Symbol", 11), width=2)
    icon.pack(side="left")
    txt = tk.Label(row_, text=name, bg=PANEL, fg=MUTED, font=("Segoe UI", 11), anchor="w")
    txt.pack(side="left", padx=(8, 0))
    step_icons.append(icon)
    step_texts.append(txt)

bar_bg = tk.Frame(live, bg=PANEL2, height=4)
bar_bg.pack(fill="x", padx=14, pady=(6, 12))
bar = tk.Frame(bar_bg, bg=AMBER)
bar.place(x=0, y=0, relheight=1, relwidth=0)


centre = make_panel(centre_col, "USB DEVICES")
centre.pack(fill="both", expand=True)
tabs = tk.Frame(centre, bg=PANEL)
tabs.pack(fill="x", padx=12, pady=(8, 0))
tab_buttons = {}
for key, label in (("now", "Connected now"), ("history", "History")):
    btn = tk.Button(tabs, text=label, command=lambda k=key: show_tab(k), relief="flat", bd=0, padx=14, pady=5,
                    font=("Segoe UI", 9, "bold"), cursor="hand2", bg=PANEL2, fg=MUTED,
                    activebackground=AMBER, activeforeground=BG)
    btn.pack(side="left", padx=(0, 6))
    tab_buttons[key] = btn
cur_view = tk.Frame(centre, bg=PANEL)
hist_view = tk.Frame(centre, bg=PANEL)
table_frame = tk.Frame(cur_view, bg=PANEL)
table_frame.pack(fill="both", expand=True, padx=8, pady=8)
cols = ("no", "name", "vid", "pid", "class", "status")
table_frame.grid_columnconfigure(0, weight=1)
table_frame.grid_rowconfigure(0, weight=1)
tree = ttk.Treeview(table_frame, columns=cols, show="headings", style="N.Treeview", selectmode="browse", height=6)
for c, t, w in (("no", "#", 40), ("name", "Device name", 260), ("vid", "VID", 70),
                ("pid", "PID", 70), ("class", "Class", 100), ("status", "Status", 70)):
    tree.heading(c, text=t)
    tree.column(c, width=w, anchor="w", stretch=(c == "name"))
sb = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview, style="N.Vertical.TScrollbar")


def tree_scroll(lo, hi):
    sb.set(lo, hi)
    if float(lo) <= 0.0 and float(hi) >= 1.0:
        sb.grid_remove()
    else:
        sb.grid()


tree.configure(yscrollcommand=tree_scroll)
tree.grid(row=0, column=0, sticky="nsew")
sb.grid(row=0, column=1, sticky="ns", padx=(4, 0))
tree.bind("<<TreeviewSelect>>", on_select)
count_label = tk.Label(cur_view, text="0 entries detected", bg=PANEL, fg=MUTED, anchor="w",
                       font=("Segoe UI", 9), padx=14)
count_label.pack(fill="x", pady=(0, 8))

hist_frame = tk.Frame(hist_view, bg=PANEL)
hist_frame.pack(fill="both", expand=True, padx=8, pady=8)
hist_frame.grid_columnconfigure(0, weight=1)
hist_frame.grid_rowconfigure(0, weight=1)
hist_tree = ttk.Treeview(hist_frame, columns=HCOLS, show="headings", style="N.Treeview",
                         selectmode="browse", height=6)
for c, t, w in (("time", "Time", 140), ("event", "Event", 85), ("name", "Device name", 230),
                ("vid", "VID", 60), ("pid", "PID", 60), ("class", "Class", 90)):
    hist_tree.heading(c, text=t)
    hist_tree.column(c, width=w, anchor="w", stretch=(c == "name"))
hist_sb = ttk.Scrollbar(hist_frame, orient="vertical", command=hist_tree.yview, style="N.Vertical.TScrollbar")


def hist_scroll(lo, hi):
    hist_sb.set(lo, hi)
    if float(lo) <= 0.0 and float(hi) >= 1.0:
        hist_sb.grid_remove()
    else:
        hist_sb.grid()


hist_tree.configure(yscrollcommand=hist_scroll)
hist_tree.grid(row=0, column=0, sticky="nsew")
hist_sb.grid(row=0, column=1, sticky="ns", padx=(4, 0))
for tag, color in (("Connected", GREEN), ("Removed", RED), ("Present", MUTED)):
    hist_tree.tag_configure(tag, foreground=color)
hist_bottom = tk.Frame(hist_view, bg=PANEL)
hist_bottom.pack(fill="x", padx=14, pady=(0, 8))
hist_count = tk.Label(hist_bottom, text="No history yet", bg=PANEL, fg=MUTED, anchor="w", font=("Segoe UI", 9))
hist_count.pack(side="left")
tk.Button(hist_bottom, text="Open history file", command=open_history_file, bg=PANEL2, fg=AMBER,
          activebackground=AMBER, activeforeground=BG, relief="flat", bd=0, padx=10, pady=3,
          font=("Segoe UI", 9, "bold"), cursor="hand2").pack(side="right")
show_tab("now")

# right: details
right = tk.Frame(root, bg=BG)
right.grid(row=1, column=2, sticky="nsew", padx=(6, 12), pady=(12, 6))
details = make_panel(right, "USB DEVICE INFORMATION")
details.pack(fill="x")
add_rows(details, [("name", "Device"), ("vid", "VID"), ("pid", "PID"), ("manufacturer", "Manufacturer"),
                   ("product", "Product"), ("serial", "Serial number"), ("class", "Device class"),
                   ("speed", "Speed")])
desc = make_panel(right, "DESCRIPTOR SUMMARY")
desc.pack(fill="x", pady=(10, 0))
add_rows(desc, [("dev_desc", "Device descriptor"), ("config", "Configuration"),
                ("interface", "Interface"), ("endpoint", "Endpoint")])

# bottom: log
log_panel = make_panel(root, "EXAMINATION LOG")
log_panel.grid(row=2, column=0, columnspan=3, sticky="nsew", padx=12, pady=(6, 12))
log_wrap = tk.Frame(log_panel, bg=PANEL)
log_wrap.pack(fill="both", expand=True, padx=8, pady=8)
log_box = tk.Text(log_wrap, bg=BG, fg=TEXT, font=("Consolas", 10), relief="flat", wrap="word",
                  height=3, padx=10, pady=6, state="disabled")
log_sb = ttk.Scrollbar(log_wrap, orient="vertical", command=log_box.yview, style="N.Vertical.TScrollbar")
log_box.configure(yscrollcommand=log_sb.set)
log_sb.pack(side="right", fill="y")
log_box.pack(side="left", fill="both", expand=True)
for tag, color in (("info", TEXT), ("ok", GREEN), ("err", RED), ("muted", MUTED)):
    log_box.tag_config(tag, foreground=color)

# bottom: hash
hash_panel = make_panel(left_col, "EVIDENCE HASH")
hash_panel.pack(fill="x", pady=(10, 0))
tk.Label(hash_panel, text="SHA-256", bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=(10, 0))
hash_label = tk.Label(hash_panel, text="Not generated", bg=PANEL, fg=MUTED, font=("Consolas", 10))
hash_label.pack(anchor="w", padx=14, pady=4)
row = tk.Frame(hash_panel, bg=PANEL)
row.pack(fill="x", padx=14, pady=6)
tk.Button(row, text="Copy hash", command=copy_hash, bg=PANEL2, fg=AMBER, activebackground=AMBER,
          activeforeground=BG, relief="flat", bd=0, padx=12, pady=5, font=("Segoe UI", 9, "bold"),
          cursor="hand2").pack(side="left")
verify_label = tk.Label(row, text="", bg=PANEL, fg=GREEN, font=("Segoe UI", 9, "bold"))
verify_label.pack(side="left", padx=12)

log("NEXUS initialized successfully.", "ok")
log("Windows PnP acquisition available.")
log("ESP32-S3 USB host descriptor acquisition pending.", "muted")
log("NEXUS ready. Waiting for USB device\u2026")
draw_icon()
load_history()
try:
    _pdfs = sorted(EVIDENCE_DIR.glob("NEXUS_Report_*.pdf"))
    last_pdf = _pdfs[-1] if _pdfs else None
except Exception:
    last_pdf = None
live_message("Waiting for device", "Idle", MUTED)
refresh_steps()
threading.Thread(target=scan_worker, daemon=True).start()
threading.Thread(target=esp32_worker, daemon=True).start()
wake.set()
poll_queue()
animate()
root.mainloop()