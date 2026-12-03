from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

DEFAULT_LOLBINS = frozenset({
    "mshta.exe",
    "rundll32.exe",
    "certutil.exe",
    "wmic.exe",
    "powershell.exe",
    "pwsh.exe",
})

DEFAULT_SUSPICIOUS_PATTERNS = (
    "-noprofile",
    "invoke-expression",
    "urlcache",
    "http://",
    "https://",
)


def load_rules(config_path: str | None) -> tuple[set[str], list[str]]:
    if not config_path:
        return set(DEFAULT_LOLBINS), list(DEFAULT_SUSPICIOUS_PATTERNS)
    loaded = json.loads(Path(config_path).read_text(encoding="utf-8"))
    lolbins = {str(x).strip().lower() for x in loaded.get("lolbins", DEFAULT_LOLBINS)}
    patterns = [str(x).strip().lower() for x in loaded.get("suspicious_patterns", DEFAULT_SUSPICIOUS_PATTERNS)]
    return lolbins, patterns


def scan_processes(
    events: list[dict[str, Any]],
    lolbins: set[str] | frozenset[str] | None = None,
    suspicious_patterns: list[str] | tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    active_lolbins = {x.lower() for x in (lolbins if lolbins is not None else DEFAULT_LOLBINS)}
    active_patterns = [p.lower() for p in (suspicious_patterns if suspicious_patterns is not None else DEFAULT_SUSPICIOUS_PATTERNS)]
    detections: list[dict[str, Any]] = []

    for ev in events:
        proc = str(ev.get("process", "")).strip().lower()
        cmd = str(ev.get("command_line", "")).strip()
        cmd_lower = cmd.lower()

        matched_patterns = [p for p in active_patterns if p in cmd_lower]
        if proc in active_lolbins and matched_patterns:
            detections.append({
                "host": ev.get("host", "unknown"),
                "process": proc,
                "category": "Execution",
                "matched_patterns": matched_patterns,
                "command_line": cmd,
            })

    return detections


def main() -> None:
    parser = argparse.ArgumentParser(description="LOLBin komut satırı tarayıcı")
    parser.add_argument("--input", required=True, help="Süreç olayları JSON dosyası")
    parser.add_argument("--config", default=None, help="Kural JSON dosyası")
    args = parser.parse_args()

    lolbins, patterns = load_rules(args.config)
    events = json.loads(Path(args.input).read_text(encoding="utf-8"))
    print(json.dumps(scan_processes(events, lolbins=lolbins, suspicious_patterns=patterns), indent=2))


if __name__ == "__main__":
    main()
