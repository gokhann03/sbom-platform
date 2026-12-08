from pyvis.network import Network


SEVERITY_PRIORITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_COLORS = {
    "CRITICAL": "#DC2626",  # Koyu kirmizi
    "HIGH": "#EF4444",      # Kirmizi
    "MEDIUM": "#F59E0B",    # Turuncu
    "LOW": "#FBBF24",       # Sari
    "SAFE": "#10B981",      # Yesil
}


def build_dependency_graph_html(parsed_data: dict, vulnerabilities: list[dict]) -> str:
    """Bilesenler ve zafiyet durumlarina gore etkilesimli PyVis HTML grafigi uretir."""
    net = Network(
        height="520px",
        width="100%",
        bgcolor="#0F172A",
        font_color="#F8FAFC",
        directed=True,
    )
    net.barnes_hut(gravity=-4000, central_gravity=0.3, spring_length=130)

    # Her bilesen icin en yuksek risk seviyesini ve zafiyet sayisini hesapla
    comp_vulns: dict[str, list[dict]] = {}
    for v in vulnerabilities:
        comp_vulns.setdefault(v["component_id"], []).append(v)

    # 1. Kok proje dugumu
    root_name = parsed_data["project_name"]
    net.add_node(
        root_name,
        label=root_name,
        color="#3B82F6",
        shape="box",
        size=28,
        title=f"Ana Proje: {root_name}\nEkosistem: {parsed_data['ecosystem']}",
    )

    # 2. Kutuphane dugumleri
    for comp in parsed_data["components"]:
        cid = comp["id"]
        v_list = comp_vulns.get(cid, [])

        if v_list:
            highest = max(v_list, key=lambda x: SEVERITY_PRIORITY.get(x["severity"], 0))["severity"]
            color = SEVERITY_COLORS.get(highest, "#EF4444")
            cve_lines = "\n".join(f"- {v['cve']} ({v['severity']})" for v in v_list)
            tooltip = (
                f"Paket: {comp['name']} {comp['version']}\n"
                f"Durum: {len(v_list)} Zafiyet ({highest})\n"
                f"{cve_lines}"
            )
            size = 22
        else:
            color = SEVERITY_COLORS["SAFE"]
            tooltip = (
                f"Paket: {comp['name']} {comp['version']}\n"
                f"Durum: Bilinen zafiyet bulunamadi"
            )
            size = 16

        net.add_node(
            cid,
            label=f"{comp['name']}\n{comp['version']}",
            color=color,
            size=size,
            title=tooltip,
        )

    # 3. Bagimlilik oklari
    for edge in parsed_data["edges"]:
        net.add_edge(edge["source"], edge["target"], color="#64748B")

    return net.generate_html()