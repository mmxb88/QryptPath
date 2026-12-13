"""Render the approved FR/EN report model as a static, offline PDF in memory."""
from html import escape
from html.parser import HTMLParser
from importlib.metadata import PackageNotFoundError, version
from io import BytesIO
import unicodedata

from .guided_report_ux04 import render_report

REPORTLAB_VERSION = "4.4.9"
MAX_HTML = 131_072
MAX_PDF = 262_144
MAX_PAGES = 16


def pdf_available():
    """The optional backend is admitted only at its reviewed version."""
    try:
        return version("reportlab") == REPORTLAB_VERSION
    except PackageNotFoundError:
        return False


class _ApprovedBlocks(HTMLParser):
    """Consume only fixed, text-only blocks from QryptPath's generated main."""
    blocks = {"h1", "h2", "h3", "p", "li", "dt", "dd"}
    containers = {"ul", "ol", "dl"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.main = False
        self.done = False
        self.active = []
        self.output = []

    def handle_starttag(self, tag, attrs):
        if tag == "main":
            if self.main or self.done or attrs:
                raise ValueError("unexpected report main")
            self.main = True
        elif self.main:
            if attrs or tag not in self.blocks | self.containers:
                raise ValueError("unexpected report markup")
            if self.active and self.active[-1][0] == "li" and tag == "h3":
                if "".join(self.active[-1][1]).strip():
                    raise ValueError("unexpected nested report text")
                self.active[-1][1].clear()
            self.active.append((tag, []))

    def handle_endtag(self, tag):
        if tag == "main":
            if self.active or not self.main:
                raise ValueError("unbalanced report main")
            self.main = False
            self.done = True
        elif self.main:
            if not self.active or self.active[-1][0] != tag:
                raise ValueError("unbalanced report block")
            _, chunks = self.active.pop()
            text = " ".join("".join(chunks).split())
            if text:
                if tag not in self.blocks or len(text) > 4096 or len(self.output) >= 256:
                    raise ValueError("unsupported report block text")
                self.output.append((tag, text))

    def handle_data(self, data):
        if self.main:
            if self.active:
                self.active[-1][1].append(data)
            elif data.strip():
                raise ValueError("unexpected report text")

    def handle_startendtag(self, tag, attrs):
        if self.main:
            raise ValueError("unexpected self-closing report markup")

    def handle_comment(self, data):
        if self.main:
            raise ValueError("unexpected report comment")


def _approved_blocks(inventory, language, technical):
    html = render_report(inventory, language=language, technical=technical)
    if not 1 <= len(html) <= MAX_HTML:
        raise ValueError("report HTML exceeds preparation bound")
    parser = _ApprovedBlocks()
    parser.feed(html.decode("utf-8"))
    parser.close()
    if not parser.done or not parser.output or parser.output[0][0] != "h1":
        raise ValueError("missing approved report")
    return parser.output


def render_report_pdf(inventory, *, language, technical=False):
    """Return PDF bytes; do not publish, share, or add non-approved metadata."""
    blocks = _approved_blocks(inventory, language, technical)
    if not pdf_available():
        raise RuntimeError("approved offline PDF backend unavailable")
    from reportlab.lib.colors import HexColor
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import Paragraph, SimpleDocTemplate

    ink, muted, brand = HexColor("#14263A"), HexColor("#465971"), HexColor("#126262")
    style_specs = {
        "h1": ("Helvetica-Bold", 23, 28, 0, 12, 0, ink),
        "h2": ("Helvetica-Bold", 14, 19, 15, 6, 0, brand),
        "h3": ("Helvetica-Bold", 12, 16, 12, 4, 0, ink),
        "p": ("Helvetica", 10, 15, 0, 8, 0, muted),
        "li": ("Helvetica", 10, 14, 0, 3, 10, ink),
        "dt": ("Helvetica-Bold", 9, 12, 2, 1, 7, ink),
        "dd": ("Helvetica", 10, 14, 0, 6, 7, muted),
    }
    styles = {
        tag: ParagraphStyle(tag, fontName=font, fontSize=size, leading=leading,
                           spaceBefore=before, spaceAfter=after, leftIndent=indent,
                           textColor=color, keepWithNext=int(tag in ("h1", "h2", "h3", "dt")),
                           allowWidows=0, allowOrphans=0)
        for tag, (font, size, leading, before, after, indent, color) in style_specs.items()
    }
    story = []
    for tag, text in blocks:
        # The built-in fonts cover this reviewed FR/EN vocabulary. Fail instead
        # of substituting glyphs if future renderer output needs other scripts.
        text = unicodedata.normalize("NFC", text).replace("\u2011", "-").replace("\u202f", " ")
        text.encode("cp1252")
        story.append(Paragraph(escape(text, quote=False), styles[tag]))

    def page(canvas, doc):
        if doc.page > MAX_PAGES:
            raise ValueError("report page limit exceeded")
        width, height = A4
        canvas.setFillColor(brand)
        canvas.rect(46, height-42, width-92, 2, fill=1, stroke=0)
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 9)
        canvas.drawString(46, 33, "QryptPath")
        canvas.drawRightString(width-46, 33, f"Page {doc.page}")

    payload = BytesIO()
    doc = SimpleDocTemplate(payload, pagesize=A4, topMargin=56, bottomMargin=51,
                            leftMargin=46, rightMargin=46, title=blocks[0][1],
                            author="QryptPath", subject="", invariant=True,
                            pageCompression=True, allowSplitting=True)
    doc.build(story, onFirstPage=page, onLaterPages=page)
    pdf = payload.getvalue()
    if not 1 <= len(pdf) <= MAX_PDF or not pdf.startswith(b"%PDF-"):
        raise ValueError("generated PDF exceeds output bound")
    return pdf
