# 🛡️ SBOMShield — Yazılım Tedarik Zinciri Güvenliği Platformu

`requirements.txt` (Python) ve `package-lock.json` (Node.js) bağımlılık dosyalarını analiz ederek CycloneDX 1.5 standardında SBOM üreten, OSV.dev API üzerinden gerçek zamanlı zafiyet (CVE) taraması yapan, etkileşimli bileşen grafiği çizen ve PDF güvenlik raporu oluşturan web uygulaması.

## Özellikler
- **SBOM Üretimi:** Python ve Node.js bağımlılıklarından CycloneDX 1.5 JSON çıktısı.
- **Zafiyet Taraması:** OSV.dev üzerinden gerçek CVE tespiti, risk seviyesi ve önerilen sürüm bilgisi.
- **Etkileşimli Bileşen Grafiği:** Doğrudan ve dolaylı bağımlılıkların risk renkleriyle görselleştirilmesi.
- **Raporlama ve Kayıt:** İndirilebilir PDF güvenlik raporu, JSON dışa aktarma ve yerel tarama geçmişi.

## Kurulum ve Çalıştırma
```bash
python -m pip install -r requirements.txt
python -m streamlit run app.py