import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"


def _extract_severity(vuln_detail: dict) -> str:
    """Zafiyet detayindan risk seviyesini (CRITICAL, HIGH, MEDIUM, LOW) cikarir."""
    db_specific = vuln_detail.get("database_specific", {})
    sev = db_specific.get("severity")
    if isinstance(sev, str) and sev.upper() in {"CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"}:
        return "MEDIUM" if sev.upper() == "MODERATE" else sev.upper()

    # CVSS vektoru varsa genel olarak HIGH kabul et
    if vuln_detail.get("severity"):
        return "HIGH"
    return "MEDIUM"


def _extract_fixed_version(vuln_detail: dict) -> str:
    """Zafiyetin duzeltildigi ilk surumu bulur."""
    for affected in vuln_detail.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return "Belirtilmemis"


def scan_components(components: list[dict], timeout: int = 15) -> dict:
    """
    Tum bilesenleri OSV.dev API uzerinden toplu olarak tarar.
    Ag hatasi durumunda uygulamayi cokertmeden kontrollu hata mesaji doner.
    """
    queries = []
    valid_indices = []

    for idx, comp in enumerate(components):
        if comp["version"] != "unknown":
            queries.append({
                "package": {"name": comp["name"], "ecosystem": comp["ecosystem"]},
                "version": comp["version"],
            })
            valid_indices.append(idx)

    if not queries:
        return {"vulnerabilities": [], "error": None}

    try:
        response = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=timeout)
        response.raise_for_status()
        batch_results = response.json().get("results", [])
    except requests.exceptions.RequestException as e:
        return {
            "vulnerabilities": [],
            "error": f"OSV.dev zafiyet servisine erisilemedi: {e}",
        }

    findings = []
    vuln_cache = {}

    for query_idx, result in enumerate(batch_results):
        vulns = result.get("vulns", [])
        if not vulns:
            continue

        comp = components[valid_indices[query_idx]]

        # Her paket icin en fazla ilk 5 zafiyetin detayini cek (hizli tarama icin)
        for v in vulns[:5]:
            vuln_id = v.get("id")
            if not vuln_id:
                continue

            if vuln_id not in vuln_cache:
                try:
                    detail_resp = requests.get(OSV_VULN_URL.format(vuln_id), timeout=10)
                    detail_resp.raise_for_status()
                    vuln_cache[vuln_id] = detail_resp.json()
                except requests.exceptions.RequestException:
                    vuln_cache[vuln_id] = {"id": vuln_id, "summary": "Detay alinamadi."}

            detail = vuln_cache[vuln_id]
            aliases = detail.get("aliases", [])
            cve_id = next((a for a in aliases if a.startswith("CVE-")), vuln_id)

            findings.append({
                "component_id": comp["id"],
                "package": comp["name"],
                "version": comp["version"],
                "ecosystem": comp["ecosystem"],
                "vuln_id": vuln_id,
                "cve": cve_id,
                "severity": _extract_severity(detail),
                "summary": detail.get("summary") or detail.get("details", "Aciklama yok.")[:140],
                "fixed_version": _extract_fixed_version(detail),
            })

    return {"vulnerabilities": findings, "error": None}