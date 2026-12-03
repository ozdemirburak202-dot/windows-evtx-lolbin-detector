# windows-evtx-lolbin-detector
CI
# windows-evtx-lolbin-detector

Süreç başlatma olaylarında yerleşik yardımcı araçların şüpheli komut satırı kalıplarını tarar. Odak: **Execution** kategorisi.

## Kurulum ve Çalıştırma
```bash
pip install -r requirements.txt
python detector.py --input samples/sample_data.json --config config/rules.json
pytest -v


### `config/rules.json`
```json
{
  "lolbins": [
    "mshta.exe",
    "rundll32.exe",
    "certutil.exe",
    "wmic.exe",
    "powershell.exe",
    "pwsh.exe"
  ],
  "suspicious_patterns": [
    "-noprofile",
    "invoke-expression",
    "urlcache",
    "http://",
    "https://"
  ]
}
