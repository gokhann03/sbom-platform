from datetime import datetime
from fpdf import FPDF


def _safe_text(text: str) -> str:
    """Standart PDF fontlarinda hata cikmamasi icin Turkce ve ozel karakterleri normalize eder."""
    tr_map = str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU")
    cleaned = " ".join(str(text).split()).translate(tr_map)
    return cleaned.encode("latin-1", "replace").decode("latin-1")


def generate_pdf_report(parsed_data: dict, vulnerabilities: list[dict], scan_time: str | None = None) -> bytes:
    """Tarama sonuclarindan indirilebilir PDF guvenlik raporu uretir."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    timestamp = scan_time or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_components = len(parsed_data["components"])
    total_vulns = len(vulnerabilities)

    # Risk sayimlari
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for v in vulnerabilities:
        sev = v.get("severity", "MEDIUM")
        if sev in counts:
            counts[sev] += 1

    # Baslik
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _safe_text("Yazilim Tedarik Zinciri Guvenlik Raporu (SBOM)"), new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _safe_text(f"Proje / Dosya: {parsed_data['project_name']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 6, _safe_text(f"Ekosistem: {parsed_data['ecosystem']} | Tarama Zamani: {timestamp}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # Ozet Kutusu
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _safe_text("1. Tarama Ozeti"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    summary_line = (
        f"Toplam Bilesen: {total_components} | Toplam Zafiyet: {total_vulns} | "
        f"Kritik: {counts['CRITICAL']} | Yuksek: {counts['HIGH']} | "
        f"Orta: {counts['MEDIUM']} | Dusuk: {counts['LOW']}"
    )
    pdf.multi_cell(pdf.epw, 6, _safe_text(summary_line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # Zafiyet Listesi
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _safe_text("2. Tespit Edilen Guvenlik Aciklari"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)

    if not vulnerabilities:
        pdf.cell(0, 6, _safe_text("Taranan bilesenlerde bilinen bir zafiyet tespit edilmedi."), new_x="LMARGIN", new_y="NEXT")
    else:
        for idx, v in enumerate(vulnerabilities, start=1):
            header = f"{idx}. {v['package']} ({v['version']}) - {v['cve']} [{v['severity']}]"
            pdf.set_font("Helvetica", "B", 9)
            pdf.multi_cell(pdf.epw, 5, _safe_text(header), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 9)
            detail = f"Ozet: {v['summary']} | Onerilen Surum: {v['fixed_version']}"
            pdf.multi_cell(pdf.epw, 5, _safe_text(detail), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)

    pdf.ln(4)

    # Bilesen Envanteri (SBOM)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _safe_text("3. Bilesen Envanteri (SBOM)"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)

    for comp in parsed_data["components"]:
        line = f"- {comp['name']} == {comp['version']} ({comp['purl']})"
        pdf.multi_cell(pdf.epw, 5, _safe_text(line), new_x="LMARGIN", new_y="NEXT")

    return bytes(pdf.output())