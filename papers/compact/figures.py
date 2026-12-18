"""Render the timing figure from integer-nanosecond logs using ReportLab."""
from pathlib import Path
from csv import DictReader
from statistics import median
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor

here = Path(__file__).resolve().parent
if (here/"data/A").is_dir():
    folders = [here/"data/A", here/"data/B"]
else:
    base = here.parents[1]/"results"
    folders = [base/"bgs-compact-20261217", base/"bgs-compact-paper-repeat-20261217"]
rows = []
for folder in folders:
    with (folder/"compact.csv").open() as f:
        rows.append(list(DictReader(f)))
c = canvas.Canvas(str(here/"latency.pdf"), pagesize=(470, 177), invariant=1)
c.setAuthor("Quai Research")
c.setTitle("Valid signature verification on Apple M1 Pro")
c.setSubject("Median, 95th and 99th percentiles from two serial runs")
c.setCreator("Quai Research")
ink, soft, grid = "#14273B", "#40536B", "#D4DFE6"
colors = ["#006568", "#334C90"]


def label(x, y, text, color=ink, size=8, bold=False, centered=False):
    c.setFont("Helvetica-Bold" if bold else "Helvetica", size)
    c.setFillColor(HexColor(color))
    (c.drawCentredString if centered else c.drawString)(x, y, text)


def line(x, y, u, v, color, width):
    c.setStrokeColor(HexColor(color))
    c.setLineWidth(width)
    c.line(x, y, u, v)


def scale(us):
    return 69 + (us-25)*9.6


def marks(left, pos, right, y, color):
    line(left, y, right, y, color, 1.1)
    line(right, y-2.6, right, y+2.6, color, 1.2)
    c.setFillColor(HexColor(color))
    c.circle(left, y, 2.3, fill=1, stroke=0)
    c.rect(pos-2.15, y-2.15, 4.3, 4.3, fill=1, stroke=0)


for tick in range(25, 66, 5):
    x = scale(tick)
    color = "#AC2F36" if tick == 50 else grid
    line(x, 21, x, 149, color, 1 if tick == 50 else .45)
    label(x, 9, str(tick), color if tick == 50 else soft, centered=True)
label(3, 161, "VERIFY   /   µs", size=8, bold=True)
marks(178, 235, 280, 164, ink)
label(168, 154, "Median", ink, 7)
label(229, 154, "p95", ink, 7)
label(274, 154, "p99", ink, 7)
label(scale(50)+5, 154, "50 µs", "#AC2F36", 8, True)
for i, (name, short) in enumerate([("tree18", "T18"), ("compact18", "C18"),
                                   ("compact18-v", "C18v"), ("compact19", "C19"),
                                   ("compact19-q24", "C19q")]):
    y = 136-i*25
    label(3, y-3, short, ink, 9, True)
    for j, data in enumerate(rows):
        a = sorted(int(x["ns"]) for x in data if x["profile"] == name and x["operation"] == "verify")
        assert len(a) == 1000
        ys = y+4-j*8
        label(47, ys-2.3, "AB"[j], colors[j], 6.7, True)
        marks(*(scale(v/1000) for v in (median(a), a[949], a[989])), ys, colors[j])
c.showPage()
c.save()

# One nonterminal link and the lowest local join, for a selected left child.
c = canvas.Canvas(str(here/"link.pdf"), pagesize=(470, 85), invariant=1)
c.setAuthor("Quai Research")
c.setTitle("One link of the guarded graph")
c.setCreator("Quai Research")
c.setSubject("Nonterminal owner and first local join")


def box(x, y, w, name, note, accent=False):
    c.setFillColor(HexColor("#E2F2F0" if accent else "#EDF3F6"))
    c.roundRect(x, y-14, w, 28, 2, stroke=0, fill=1)
    label(x+w/2, y+1, name, colors[0] if accent else ink, 8, True, True)
    label(x+w/2, y-9, note, soft, 7, False, True)


def arrow(a, b, y):
    line(a, y, b-2, y, soft, .8)
    path = c.beginPath()
    path.moveTo(b-4, y+2.4)
    path.lineTo(b, y)
    path.lineTo(b-4, y-2.4)
    path.close()
    c.setFillColor(HexColor(soft))
    c.drawPath(path, fill=1, stroke=0)


box(1, 66, 90, "Guard opening", "selected slot", True)
box(108, 66, 84, "Role 2", "finish guard")
box(1, 22, 132, "Next owner root", "shared across current owners")
box(218, 56, 72, "Role 3", "link to root")
box(309, 56, 76, "Role 4", "selected edge")
box(195, 17, 95, "Sibling opening", "other child", True)
box(309, 17, 76, "Role 4", "finish suffix")
box(408, 42, 61, "Role 5", "local join")
arrow(91, 108, 66)
line(192, 66, 204, 66, soft, .8)
line(204, 66, 204, 62, soft, .8)
arrow(204, 218, 62)
line(133, 22, 174, 22, soft, .8)
line(174, 22, 174, 50, soft, .8)
arrow(174, 218, 50)
arrow(290, 309, 56)
arrow(290, 309, 17)
for y, dest in ((56, 48), (17, 36)):
    line(385, y, 396, y, soft, .8)
    line(396, y, 396, dest, soft, .8)
    arrow(396, 408, dest)
c.showPage()
c.save()
