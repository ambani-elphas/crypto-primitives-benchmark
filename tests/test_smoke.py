"""End-to-end: the --quick benchmark runs and writes a complete CSV and system file."""
import csv
import json
import pathlib
import subprocess
import sys

import pytest

import benchmark_v2 as bm

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.mark.slow
def test_quick_run_end_to_end(tmp_path):
    out = tmp_path / "smoke.csv"
    subprocess.run([sys.executable, str(ROOT / "src" / "benchmark_v2.py"), "--quick", "--out", str(out)],
                   check=True, capture_output=True, text=True, timeout=600)
    with open(out, newline="") as f:
        rows = list(csv.DictReader(f))
    assert list(rows[0]) == bm.FIELDS
    # 2 backends x 2 sizes x (3 AEADs x 2 ops + 2 hashes) + signatures
    payload_rows = [r for r in rows if r["payload_bytes"]]
    assert len(payload_rows) == 2 * 2 * (3 * 2 + 2)
    primitives = {r["primitive"] for r in rows}
    assert {"AES-128-GCM", "ChaCha20-Poly1305", "SHA3-256", "RSA-2048-PSS", "ECDSA-P256", "ECDSA-P384"} <= primitives
    info = json.loads((tmp_path / "smoke_system.json").read_text())
    assert info["cryptography"] and info["pycryptodome"]
