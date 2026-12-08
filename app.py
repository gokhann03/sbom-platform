import json
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from core.graph_builder import build_dependency_graph_html
from core.parser import generate_cyclonedx_sbom, parse_dependency_file
from core.reporter import generate_pdf_report
from core.scanner import scan_components
from core.storage import list_scans, save_scan

st.set_page_config(
    page_title="SBOMShield - Yazilim Tedarik Zinciri Guvenligi",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ SBOMShield — Yazılım Tedarik Zinciri Güvenliği Platformu")
st.caption("Bağımlılık analizi, CycloneDX SBOM üretimi, etkileşimli bileşen grafiği ve zafiyet raporlama")

# --- SIDEBAR: DOSYA YUKLEME VE GECMIS TARAMALAR ---
with st.sidebar:
    st.header("1. Yeni Analiz Başlat")
    uploaded_file = st.file_uploader(
        "Bağımlılık dosyasını yükleyin",
        type=["txt", "json"],
        help="Python için requirements.txt, Node.js için package-lock.json desteklenir.",
    )

    st.markdown("**veya hazır örnek dosya seçin:**")
    samples_dir = Path("samples")
    sample_files = sorted([p.name for p in samples_dir.glob("*")]) if samples_dir.exists() else []
    selected_sample = st.selectbox("Örnek Dosyalar", ["Seçiniz..."] + sample_files)

    analyze_btn = st.button("🔍 Analiz Et ve Tara", type="primary", use_container_width=True)

    st.divider()
    st.header("2. Geçmiş Taramalar")
    saved_scans = list_scans()
    if saved_scans:
        scan_labels = {
            f"{s['timestamp']} | {s['project_name']} ({s['vulnerability_count']} açık)": s
            for s in saved_scans
        }
        chosen_label = st.selectbox("Kayıtlı Tarama Seç", ["—"] + list(scan_labels.keys()))
        if chosen_label != "—":
            st.session_state["active_scan"] = scan_labels[chosen_label]
            st.session_state["scan_warning"] = None
    else:
        st.info("Henüz kaydedilmiş bir tarama yok.")

# --- ANALIZ AKISI ---
if analyze_btn:
    filename = None
    content = None

    if uploaded_file is not None:
        filename = uploaded_file.name
        try:
            content = uploaded_file.getvalue().decode("utf-8")
        except UnicodeDecodeError:
            st.error("Dosya UTF-8 metin formatında okunamadı. Lütfen geçerli bir metin/JSON dosyası yükleyin.")
    elif selected_sample != "Seçiniz...":
        sample_path = samples_dir / selected_sample
        filename = sample_path.name
        content = sample_path.read_text(encoding="utf-8")
    else:
        st.warning("Lütfen bir dosya yükleyin veya örnek dosyalardan birini seçin.")

    if filename and content is not None:
        try:
            with st.spinner("Bağımlılıklar ayrıştırılıyor ve OSV.dev üzerinden güvenlik açıkları taranıyor..."):
                parsed_data = parse_dependency_file(filename, content)
                sbom = generate_cyclonedx_sbom(parsed_data)
                scan_result = scan_components(parsed_data["components"])

                record = save_scan(parsed_data, sbom, scan_result["vulnerabilities"])
                st.session_state["active_scan"] = record
                st.session_state["scan_warning"] = scan_result["error"]

            st.success(f"Analiz tamamlandı ve kaydedildi: **{record['project_name']}**")
            st.rerun()
        except ValueError as err:
            st.error(f"Dosya Ayrıştırma Hatası: {err}")
        except Exception as err:
            st.error(f"Beklenmeyen bir hata oluştu: {err}")

# --- SONUC GOSTERIMI ---
active_scan = st.session_state.get("active_scan")

if st.session_state.get("scan_warning"):
    st.warning(f"⚠️ Uyarı: {st.session_state['scan_warning']}")

if not active_scan:
    st.info("👈 Başlamak için sol menüden bir `requirements.txt` veya `package-lock.json` dosyası yükleyin ya da hazır örneklerden birini seçip **Analiz Et ve Tara** butonuna basın.")
    st.stop()

parsed_data = active_scan["parsed_data"]
sbom = active_scan["sbom"]
vulns = active_scan["vulnerabilities"]

critical_high = sum(1 for v in vulns if v["severity"] in {"CRITICAL", "HIGH"})
vulnerable_pkgs = len({v["component_id"] for v in vulns})

# Ozet Kartlari
c1, c2, c3, c4 = st.columns(4)
c1.metric("Toplam Bileşen", len(parsed_data["components"]))
c2.metric("Toplam Zafiyet", len(vulns))
c3.metric("Kritik / Yüksek Risk", critical_high)
c4.metric("Riskli Paket Sayısı", f"{vulnerable_pkgs} / {len(parsed_data['components'])}")

st.divider()

# Sekmeler (MVP Modulleri)
tab_graph, tab_vulns, tab_sbom, tab_report = st.tabs([
    "🕸️ Bileşen Grafiği",
    "🚨 Zafiyet Analizi",
    "📋 SBOM (CycloneDX)",
    "📄 Raporlama",
])

with tab_graph:
    st.subheader("Etkileşimli Bağımlılık ve Risk Grafiği")
    st.markdown(
        "🔵 **Ana Proje** &nbsp;|&nbsp; "
        "🟢 **Güvenli Bileşen** &nbsp;|&nbsp; "
        "🟠 **Orta Risk** &nbsp;|&nbsp; "
        "🔴 **Yüksek / Kritik Risk** &nbsp; *(Detaylar için düğümlerin üzerine gelin veya sürükleyin)*"
    )
    graph_html = build_dependency_graph_html(parsed_data, vulns)
    components.html(graph_html, height=540, scrolling=True)

with tab_vulns:
    st.subheader("Tespit Edilen Güvenlik Açıkları (OSV.dev)")
    if not vulns:
        st.success("Taranan bileşenlerde bilinen bir güvenlik açığı bulunamadı.")
    else:
        df_vulns = pd.DataFrame(vulns)[
            ["package", "version", "cve", "severity", "fixed_version", "summary"]
        ]
        df_vulns.columns = ["Paket", "Mevcut Sürüm", "CVE / ID", "Risk Seviyesi", "Önerilen Sürüm", "Özet"]
        st.dataframe(df_vulns, use_container_width=True, hide_index=True)

with tab_sbom:
    st.subheader("Bileşen Envanteri ve CycloneDX 1.5 SBOM")
    df_comp = pd.DataFrame(parsed_data["components"])[["name", "version", "ecosystem", "direct", "purl"]]
    df_comp.columns = ["Paket Adı", "Sürüm", "Ekosistem", "Doğrudan Bağımlılık", "Package URL (PURL)"]
    st.dataframe(df_comp, use_container_width=True, hide_index=True)

    with st.expander("Ham CycloneDX JSON Çıktısını Görüntüle"):
        st.json(sbom)

with tab_report:
    st.subheader("Güvenlik Raporu ve SBOM Dışa Aktarma")
    st.write(f"**Proje:** {active_scan['project_name']} | **Tarama Zamanı:** {active_scan['timestamp']}")

    col_dl1, col_dl2, col_dl3 = st.columns(3)

    pdf_bytes = generate_pdf_report(parsed_data, vulns, scan_time=active_scan["timestamp"])
    col_dl1.download_button(
        label="📥 PDF Güvenlik Raporu İndir",
        data=pdf_bytes,
        file_name=f"{active_scan['scan_id']}_rapor.pdf",
        mime="application/pdf",
        use_container_width=True,
    )

    col_dl2.download_button(
        label="📥 CycloneDX SBOM (.json) İndir",
        data=json.dumps(sbom, ensure_ascii=False, indent=2),
        file_name=f"{active_scan['scan_id']}_sbom.json",
        mime="application/json",
        use_container_width=True,
    )

    col_dl3.download_button(
        label="📥 Tüm Tarama Verisi (.json) İndir",
        data=json.dumps(active_scan, ensure_ascii=False, indent=2),
        file_name=f"{active_scan['scan_id']}_full.json",
        mime="application/json",
        use_container_width=True,
    )