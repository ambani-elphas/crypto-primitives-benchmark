"""Checks on the committed results: the CSVs are complete, and the report script regenerates
the headline numbers quoted in the README from them."""
import csv
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

import benchmark_v2 as bm

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"


@pytest.mark.parametrize("path", sorted(RESULTS.glob("results_*run[0-9].csv")), ids=lambda p: p.name)
def test_result_csv_schema(path):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows, "empty results file"
    assert list(rows[0]) == bm.FIELDS
    for r in rows:
        assert float(r["median_ms"]) > 0
        assert float(r["min_ms"]) <= float(r["median_ms"]) * 1.0001


def test_three_replicates_of_each_configuration():
    assert len(list(RESULTS.glob("results_run[0-9].csv"))) == 3
    assert len(list(RESULTS.glob("results_noaesni_run[0-9].csv"))) == 3
    for p in RESULTS.glob("results_*run[0-9].csv"):
        assert p.with_name(p.stem + "_system.json").exists()


@pytest.fixture(scope="module")
def numbers(tmp_path_factory):
    """Run make_report_assets.py on a copy of results/ and return the macros it writes."""
    work = tmp_path_factory.mktemp("report")
    for p in RESULTS.iterdir():
        if p.is_file():
            shutil.copy(p, work)
    subprocess.run([sys.executable, str(ROOT / "src" / "make_report_assets.py")], cwd=work, check=True,
                   capture_output=True, text=True)
    text = (work / "generated" / "numbers.tex").read_text()
    return dict(re.findall(r"\\newcommand\{\\(\w+)\}\{([^}]*)\}", text))


# README "Key findings" table -> macro written by make_report_assets.py
README_CLAIMS = {
    "AESvsChaCha": "1.3",        # AES-128-GCM 1.3x faster than ChaCha20 at 1 MiB
    "AESNIdrop": "3.8",          # AES-GCM drops 3.8x with AES-NI + PCLMULQDQ masked
    "ChaChaVsAESmasked": "3.0",  # ChaCha20 then 3.0x faster
    "AESkeyGap": "7",            # AES-128 vs AES-256: 7% gap
    "SignPvR": "92",             # P-256 signs 92x faster than RSA-3072
    "SignPvRLo": "86",
    "SignPvRHi": "94",
    "SizeRvP": "5.4",            # signature 5.4x smaller
    "VerifyRvPLo": "1.1",
    "VerifyRvPHi": "1.2",
    "LibMax": "7.1",             # OpenSSL-backed up to 7.1x faster
    "SpMedHash": "3",
    "SpMedSignG": "5",
    "SpMedVerG": "1",
    "SpMedAead": "15",
    "SpMaxAead": "49",
    "SpMedKeyG": "18",
}


@pytest.mark.parametrize("macro", sorted(README_CLAIMS))
def test_readme_numbers_regenerate(numbers, macro):
    assert numbers[macro] == README_CLAIMS[macro]


def test_readme_quotes_the_same_numbers():
    readme = (ROOT / "README.md").read_text()
    for snippet in ("**1.3x**", "**3.8x**", "**3.0x**", "**92x**", "(86-94x across runs)", "**5.4x**", "**7.1x**"):
        assert snippet in readme, snippet
