import pytest

from core import storage
from core.parser import generate_cyclonedx_sbom, parse_dependency_file
from core.reporter import generate_pdf_report


def test_parse_requirements_txt_success():
    content = """
    # Yorum satiri
    flask==0.12.2
    requests>=2.19.1
    """
    result = parse_dependency_file("requirements.txt", content)

    assert result["ecosystem"] == "PyPI"
    assert len(result["components"]) == 2
    assert result["components"][0]["name"] == "flask"
    assert result["components"][0]["version"] == "0.12.2"


def test_parse_package_lock_json_with_transitive_deps():
    content = """
    {
      "name": "test-app",
      "packages": {
        "": {"dependencies": {"express": "4.17.1"}},
        "node_modules/express": {
          "version": "4.17.1",
          "dependencies": {"qs": "6.7.0"}
        },
        "node_modules/qs": {"version": "6.7.0"}
      }
    }
    """
    result = parse_dependency_file("package-lock.json", content)

    assert result["project_name"] == "test-app"
    assert result["ecosystem"] == "npm"
    assert len(result["components"]) == 2
    assert any(e["source"] == "npm:express@4.17.1" and e["target"] == "npm:qs@6.7.0" for e in result["edges"])


def test_invalid_file_extension_raises_error():
    with pytest.raises(ValueError, match="Desteklenmeyen dosya turu"):
        parse_dependency_file("data.csv", "a,b,c")


def test_corrupted_json_raises_error():
    with pytest.raises(ValueError, match="Bozuk JSON"):
        parse_dependency_file("package-lock.json", "{bozuk json")


def test_generate_cyclonedx_sbom_format():
    parsed = parse_dependency_file("requirements.txt", "flask==0.12.2\n")
    sbom = generate_cyclonedx_sbom(parsed)

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert len(sbom["components"]) == 1
    assert sbom["components"][0]["purl"] == "pkg:pypi/flask@0.12.2"


def test_generate_pdf_report_returns_valid_pdf():
    parsed = parse_dependency_file("requirements.txt", "flask==0.12.2\n")
    vulns = [
        {
            "component_id": "pypi:flask@0.12.2",
            "package": "flask",
            "version": "0.12.2",
            "cve": "CVE-2018-1000656",
            "severity": "HIGH",
            "summary": "Ornek zafiyet aciklamasi (Türkçe karakter testi: ğüşıöç)",
            "fixed_version": "0.12.3",
        }
    ]
    pdf_bytes = generate_pdf_report(parsed, vulns)

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF")


def test_storage_save_and_list(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "SCANS_DIR", tmp_path)
    parsed = parse_dependency_file("requirements.txt", "flask==0.12.2\n")
    sbom = generate_cyclonedx_sbom(parsed)

    saved = storage.save_scan(parsed, sbom, [])
    scans = storage.list_scans()

    assert len(scans) == 1
    assert scans[0]["scan_id"] == saved["scan_id"]