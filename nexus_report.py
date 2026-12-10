"""NEXUS - court-style PDF report builder (ReportLab).  pip install reportlab"""
import os
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                                KeepTogether, Image)

INK = colors.HexColor("#1E2125")
AMBER = colors.HexColor("#FFB000")
AMBER_DK = colors.HexColor("#B87800")
GREY = colors.HexColor("#5C636B")
LINE = colors.HexColor("#C9CDD2")
ZEBRA = colors.HexColor("#F3F4F6")
PAGE_W, PAGE_H = A4


def draw_logo(c, cx, cy, r, color=AMBER, alpha=1.0, line=None):
    """NEXUS mark: broken rings around a USB symbol. r = outer ring radius (points)."""
    s = r / 58.0
    c.saveState()
    c.setStrokeColor(color)
    c.setFillColor(color)
    c.setStrokeAlpha(alpha)
    c.setFillAlpha(alpha)
    c.setLineCap(1)
    c.setLineJoin(1)
    for radius, dash, gap, rot, a in ((34, 70, 14, 20, 1.0), (46, 110, 16, 100, 0.8), (58, 160, 18, 200, 0.55)):
        c.saveState()
        c.setStrokeAlpha(alpha * a)
        c.translate(cx, cy)
        c.rotate(-rot)
        c.setLineWidth(3 * s)
        c.setDash(dash * s, gap * s)
        c.circle(0, 0, radius * s, stroke=1, fill=0)
        c.restoreState()
    c.setLineWidth(3 * s)
    c.setDash()
    P = lambda dx, dy: (cx + dx * s, cy - dy * s)
    x1, y1 = P(0, 14); x2, y2 = P(0, -18)
    c.line(x1, y1, x2, y2)
    bx, by = P(0, 18); c.circle(bx, by, 5 * s, stroke=0, fill=1)
    p = c.beginPath()
    p.moveTo(*P(0, -28)); p.lineTo(*P(-6, -18)); p.lineTo(*P(6, -18)); p.close()
    c.drawPath(p, stroke=0, fill=1)
    for pts, end in (([(0, 4), (-10, -4), (-10, -9)], ("c", (-10, -12))),
                     ([(0, -4), (10, -12), (10, -14)], ("r", (7, -20)))):
        p = c.beginPath()
        p.moveTo(*P(*pts[0]))
        for q in pts[1:]:
            p.lineTo(*P(*q))
        c.drawPath(p, stroke=1, fill=0)
        if end[0] == "c":
            ex, ey = P(*end[1]); c.circle(ex, ey, 3 * s, stroke=0, fill=1)
        else:
            ex, ey = P(end[1][0], end[1][1] + 6); c.rect(ex, ey, 6 * s, 6 * s, stroke=0, fill=1)
    c.restoreState()


class NumberedCanvas(rl_canvas.Canvas):
    """Adds 'Page X of Y' after the page count is known."""
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._saved = []

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self.setFont("Helvetica", 8)
            self.setFillColor(GREY)
            self.drawRightString(PAGE_W - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {total}")
            super().showPage()
        super().save()


def _page_furniture(report_id):
    def draw(c, doc):
        # header (no background watermark)
        c.saveState()
        draw_logo(c, 24 * mm, PAGE_H - 15 * mm, 6.5 * mm, AMBER_DK, 1.0)
        c.setFillColor(INK)
        c.setFont("Helvetica-Bold", 12)
        c.drawString(34 * mm, PAGE_H - 14 * mm, "NEXUS")
        c.setFont("Helvetica", 8)
        c.setFillColor(GREY)
        c.drawString(34 * mm, PAGE_H - 18.5 * mm, "USB Forensic Examination System")
        c.drawRightString(PAGE_W - 18 * mm, PAGE_H - 14 * mm, "USB DEVICE EXAMINATION REPORT")
        c.drawRightString(PAGE_W - 18 * mm, PAGE_H - 18.5 * mm, f"Report No. {report_id}")
        c.setStrokeColor(AMBER)
        c.setLineWidth(1.4)
        c.line(18 * mm, PAGE_H - 22 * mm, PAGE_W - 18 * mm, PAGE_H - 22 * mm)
        # footer
        c.setStrokeColor(LINE)
        c.setLineWidth(0.6)
        c.line(18 * mm, 14 * mm, PAGE_W - 18 * mm, 14 * mm)
        c.setFont("Helvetica", 8)
        c.setFillColor(GREY)
        c.drawString(18 * mm, 10 * mm, f"NEXUS  |  {report_id}  |  Confidential - examination record")
        c.restoreState()
    return draw


def _styles():
    base = ParagraphStyle("b", fontName="Helvetica", fontSize=9, leading=12, textColor=INK)
    return {
        "b": base,
        "small": ParagraphStyle("s", parent=base, fontSize=8, leading=10, textColor=GREY),
        "mono": ParagraphStyle("m", parent=base, fontName="Courier", fontSize=7.6, leading=9.5),
        "h1": ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=17, leading=20, spaceAfter=1),
        "h2": ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=10.5, leading=13,
                             spaceBefore=7, spaceAfter=3, textColor=INK),
        "th": ParagraphStyle("th", parent=base, fontName="Helvetica-Bold", fontSize=8, textColor=colors.white),
        "td": ParagraphStyle("td", parent=base, fontSize=8, leading=10),
        "key": ParagraphStyle("k", parent=base, fontName="Helvetica-Bold", fontSize=8.5),
    }


def _esc(v):
    return str(v if v not in (None, "") else "Not recorded").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _grid(rows, widths, st, header=True, zebra=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.4, LINE),
             ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
             ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), INK))
    if zebra:
        for i in range(1 if header else 0, len(rows)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    t.setStyle(TableStyle(style))
    return t


def _kv(pairs, st, w=(48 * mm, 126 * mm)):
    rows = [[Paragraph(_esc(k), st["key"]), Paragraph(_esc(v), st["td"])] for k, v in pairs]
    t = Table(rows, colWidths=w)
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                           ("BACKGROUND", (0, 0), (0, -1), ZEBRA), ("LEFTPADDING", (0, 0), (-1, -1), 5),
                           ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5)]))
    return t


def build_pdf(path, data):
    """data keys: report_id, generated, tool_version, host, os, case{case_id,examiner,organisation,remarks},
    devices[{name,vid,pid,cls,status,instance_id,serial}], esp32{}, method, data_hash, screenshot (optional path)"""
    st = _styles()
    case = data.get("case", {})
    devs = data.get("devices", [])
    story = [Paragraph("USB Device Examination Report", st["h1"]),
             Paragraph("Forensic examination of USB device metadata recorded by NEXUS", st["small"]),
             Spacer(1, 4)]

    story += [Paragraph("1. Report details", st["h2"]), _kv([
        ("Report number", data["report_id"]), ("Date and time of examination", data["generated"]),
        ("Examiner", case.get("examiner")), ("Case / project reference", case.get("case_id")),
        ("Organisation", case.get("organisation")),
        ("Examination tool", f"NEXUS USB Forensic Examination System, version {data.get('tool_version', '1.0')}"),
        ("Examination computer", f"{data.get('host', '')} ({data.get('os', '')})"),
        ("Evidence data SHA-256", data["data_hash"])], st)]

    story += [Paragraph("2. Purpose, scope and method", st["h2"]),
              Paragraph("Purpose: to record the USB devices present on the examination computer at the time stated above.", st["b"]),
              Spacer(1, 2),
              Paragraph(f"Method: {_esc(data.get('method'))}. The examination only lists device metadata reported by the "
                        "operating system for present devices whose instance identifier begins with USB\\ or USBSTOR\\. "
                        "No data was read from, or written to, the storage or contents of any examined device.", st["b"]),
              Spacer(1, 2),
              Paragraph("Raw USB descriptors (device, configuration, interface and endpoint descriptors) and manufacturer, "
                        "product and serial strings were not independently acquired in this report.", st["b"])]
    if case.get("remarks"):
        story += [Spacer(1, 2), Paragraph(f"Examiner remarks: {_esc(case['remarks'])}", st["b"])]

    unique = len({(d['vid'], d['pid']) for d in devs if d['vid'] != '--'})
    story += [Paragraph("3. Summary of findings", st["h2"]),
              Paragraph(f"{len(devs)} USB entries were present at the time of examination, covering {unique} distinct "
                        "vendor/product identifier pairs. Full details are in sections 4 and 5.", st["b"])]

    rows = [[Paragraph(h, st["th"]) for h in ("No.", "Device name", "VID", "PID", "Class", "Status")]]
    for i, d in enumerate(devs, 1):
        rows.append([Paragraph(str(i), st["td"]), Paragraph(_esc(d["name"]), st["td"]), Paragraph(_esc(d["vid"]), st["td"]),
                     Paragraph(_esc(d["pid"]), st["td"]), Paragraph(_esc(d["cls"]), st["td"]), Paragraph(_esc(d["status"]), st["td"])])
    story += [Paragraph("4. Items examined", st["h2"]),
              _grid(rows, [12 * mm, 72 * mm, 18 * mm, 18 * mm, 32 * mm, 22 * mm], st)]

    rows = [[Paragraph(h, st["th"]) for h in ("No.", "Instance ID and serial information")]]
    for i, d in enumerate(devs, 1):
        ser = d.get("serial") or "Not provided in instance ID (value generated by the operating system)"
        rows.append([Paragraph(str(i), st["td"]),
                     [Paragraph(_esc(d["instance_id"]), st["mono"]), Paragraph(f"Serial: {_esc(ser)}", st["small"])]])
    story += [Paragraph("5. Device identifiers", st["h2"]), _grid(rows, [12 * mm, 162 * mm], st)]

    esp32 = data.get("esp32") or {}
    if esp32:
        esp_rows = [[_esc(k), _esc(v)] for k, v in esp32.items()]
        story += [Paragraph("5b. ESP32-S3 descriptor interface data", st["h2"]),
                  _kv(esp_rows, st, w=(52 * mm, 122 * mm))]

    # Optional analysis screenshot
    shot = data.get("screenshot")
    if shot and os.path.exists(str(shot)):
        img = Image(str(shot), width=174 * mm, height=108 * mm, kind="proportional")
        story += [KeepTogether([Paragraph("Analysis Screenshot", st["h2"]), img])]

    story += [Paragraph("6. Limitations", st["h2"])]
    for t in ("This report contains Windows Plug-and-Play metadata only and is not a complete raw USB descriptor acquisition.",
              "Instance identifiers that contain '&' are generated by the operating system and are not device serial numbers.",
              "The date and time come from the examination computer's clock, which was not independently verified.",
              "A hash proves that a file is unchanged since it was hashed. It does not by itself prove the authenticity "
              "of the original device or of the acquisition process."):
        story.append(Paragraph("- " + t, st["b"]))

    pdf_name = _esc(data.get("pdf_name", "this report"))
    story += [KeepTogether([Paragraph("7. Integrity and verification", st["h2"]),
              _kv([("Evidence data SHA-256", data["data_hash"]),
                   ("Algorithm", "SHA-256 (FIPS 180-4)"),
                   ("Report file hash", f"The SHA-256 of {pdf_name} is stored in the accompanying .sha256 file "
                                        "(a document cannot contain its own hash).")], st, w=(48 * mm, 126 * mm)),
              Spacer(1, 2),
              Paragraph("To verify: use Verify Evidence in NEXUS, or on Windows run: certutil -hashfile &lt;report file&gt; SHA256 "
                        "and compare the result with the .sha256 file.", st["small"])])]

    rows = [[Paragraph(h, st["th"]) for h in ("Date and time", "Action", "Handled by", "Signature")],
            [Paragraph(_esc(data["generated"]), st["td"]), Paragraph("Report generated by NEXUS", st["td"]),
             Paragraph(_esc(case.get("examiner")), st["td"]), ""]]
    rows += [["", "", "", ""] for _ in range(3)]
    ct = _grid(rows, [40 * mm, 56 * mm, 42 * mm, 36 * mm], st, zebra=False)
    ct.setStyle(TableStyle([("ROWHEIGHT", (0, 2), (-1, -1), 16)]))
    story += [KeepTogether([Paragraph("8. Chain of custody", st["h2"]), ct])]

    sig = Table([[Paragraph("Examiner name:", st["key"]), Paragraph(_esc(case.get("examiner")), st["td"]),
                  Paragraph("Signature:", st["key"]), ""],
                 [Paragraph("Date:", st["key"]), "", Paragraph("Organisation:", st["key"]),
                  Paragraph(_esc(case.get("organisation")), st["td"])]],
                colWidths=[30 * mm, 57 * mm, 27 * mm, 60 * mm], rowHeights=[20, 20])
    sig.setStyle(TableStyle([("LINEBELOW", (1, 0), (1, 0), 0.5, INK), ("LINEBELOW", (3, 0), (3, 0), 0.5, INK),
                             ("LINEBELOW", (1, 1), (1, 1), 0.5, INK), ("LINEBELOW", (3, 1), (3, 1), 0.5, INK),
                             ("VALIGN", (0, 0), (-1, -1), "BOTTOM")]))
    story += [KeepTogether([Paragraph("9. Examiner declaration", st["h2"]),
              Paragraph("I confirm that this report accurately records the results of the examination described above, "
                        "carried out to the best of my knowledge and ability.", st["b"]), Spacer(1, 6), sig])]

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=26 * mm, bottomMargin=18 * mm, title=f"NEXUS Report {data['report_id']}",
                            author=case.get("examiner") or "NEXUS", subject="USB device examination report")
    fn = _page_furniture(data["report_id"])
    doc.build(story, onFirstPage=fn, onLaterPages=fn, canvasmaker=NumberedCanvas)