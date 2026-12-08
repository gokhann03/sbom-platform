import json
import re
import uuid
from datetime import datetime, timezone


def parse_requirements_txt(content: str, project_name: str = "python-project") -> dict:
    """requirements.txt dosyasini ayristirir ve bilesen/bagimlilik listesi doner."""
    components = []
    edges = []

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue

        # paket==1.2.3, paket>=1.2.3 veya sadece paket formatini yakala
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[.*?\])?\s*(?:([=<>!~]+)\s*([A-Za-z0-9_.*+-]+))?", line)
        if not match:
            raise ValueError(f"Gecersiz requirements.txt satiri (Satir {line_no}): {line}")

        name = match.group(1).lower()
        version = match.group(3) if match.group(3) else "unknown"
        comp_id = f"pypi:{name}@{version}"

        components.append({
            "id": comp_id,
            "name": name,
            "version": version,
            "ecosystem": "PyPI",
            "purl": f"pkg:pypi/{name}@{version}",
            "direct": True,
        })
        edges.append({"source": project_name, "target": comp_id})

    if not components:
        raise ValueError("Dosyada analiz edilecek hicbir Python paketi bulunamadi.")

    return {
        "project_name": project_name,
        "ecosystem": "PyPI",
        "components": components,
        "edges": edges,
    }


def parse_package_lock_json(content: str, project_name: str = "node-project") -> dict:
    """Node.js package-lock.json (v2/v3) dosyasini ayristirir ve dolayli bagimliliklari cikarir."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Bozuk JSON formati: {e.msg} (Satir {e.lineno})")

    if "packages" not in data and "dependencies" not in data:
        raise ValueError("Gecerli bir package-lock.json dosyasi degil ('packages' alani eksik).")

    root_name = data.get("name", project_name)
    components_map = {}
    edges = []

    packages = data.get("packages", {})
    root_deps = set(packages.get("", {}).get("dependencies", {}).keys())

    # 1. Tum paketleri topla
    for path, info in packages.items():
        if path == "":
            continue
        # node_modules/express -> express
        pkg_name = path.split("node_modules/")[-1]
        version = info.get("version", "unknown")
        comp_id = f"npm:{pkg_name}@{version}"

        if comp_id not in components_map:
            components_map[comp_id] = {
                "id": comp_id,
                "name": pkg_name,
                "version": version,
                "ecosystem": "npm",
                "purl": f"pkg:npm/{pkg_name}@{version}",
                "direct": pkg_name in root_deps,
            }

    # Isimden ID bulmak icin yardimci sozluk
    name_to_id = {c["name"]: c["id"] for c in components_map.values()}

    # 2. Bagimlilik iliskilerini (grafik kenarlarini) olustur
    for dep_name in root_deps:
        if dep_name in name_to_id:
            edges.append({"source": root_name, "target": name_to_id[dep_name]})

    for path, info in packages.items():
        if path == "":
            continue
        src_name = path.split("node_modules/")[-1]
        src_id = name_to_id.get(src_name)
        if not src_id:
            continue
        for sub_dep in info.get("dependencies", {}).keys():
            tgt_id = name_to_id.get(sub_dep)
            if tgt_id and src_id != tgt_id:
                edges.append({"source": src_id, "target": tgt_id})

    components = list(components_map.values())
    if not components:
        raise ValueError("package-lock.json icinde hicbir paket bulunamadi.")

    return {
        "project_name": root_name,
        "ecosystem": "npm",
        "components": components,
        "edges": edges,
    }


def parse_dependency_file(filename: str, content: str) -> dict:
    """Dosya adina gore uygun ayristiriciyi secer."""
    lower_name = filename.lower()
    if lower_name.endswith(".txt"):
        return parse_requirements_txt(content, project_name=filename)
    elif lower_name.endswith(".json"):
        return parse_package_lock_json(content, project_name=filename)
    else:
        raise ValueError(
            f"Desteklenmeyen dosya turu: '{filename}'. Lutfen requirements.txt veya package-lock.json yukleyin."
        )


def generate_cyclonedx_sbom(parsed_data: dict) -> dict:
    """Ayristirilan veriden CycloneDX 1.5 standardinda SBOM JSON uretir."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": parsed_data["project_name"],
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": c["id"],
                "name": c["name"],
                "version": c["version"],
                "purl": c["purl"],
            }
            for c in parsed_data["components"]
        ],
    }