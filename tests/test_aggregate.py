"""Tests for merging replicate runs."""
import pandas as pd
import pytest

from aggregate import merge_runs, main


def run(median_aes, median_sign):
    return pd.DataFrame([
        dict(backend="cryptography", category="symmetric", primitive="AES-128-GCM", op="encrypt",
             payload_bytes=1 << 20, median_ms=median_aes, mean_ms=median_aes, min_ms=median_aes * 0.9, output_bytes=16),
        dict(backend="cryptography", category="signature", primitive="ECDSA-P256", op="sign",
             payload_bytes=None, median_ms=median_sign, mean_ms=median_sign, min_ms=median_sign * 0.9, output_bytes=71),
    ])


@pytest.fixture
def merged():
    return merge_runs([run(1.0, 0.05), run(2.0, 0.06), run(4.0, 0.04)]).set_index("primitive")


def test_median_of_medians(merged):
    assert merged.loc["AES-128-GCM", "median_ms"] == 2.0
    assert merged.loc["ECDSA-P256", "median_ms"] == pytest.approx(0.05)


def test_spread_uses_lowest_and_highest_run(merged):
    aes = merged.loc["AES-128-GCM"]
    assert (aes.q1_ms, aes.q3_ms) == (1.0, 4.0)
    assert aes.spread_pct == pytest.approx(150.0)    # (4 - 1) / 2
    assert aes.n_runs == 3


def test_throughput_only_for_payload_rows(merged):
    assert merged.loc["AES-128-GCM", "throughput_MiBps"] == pytest.approx(500.0)   # 1 MiB per 2 ms
    assert merged.loc["ECDSA-P256", "throughput_MiBps"] == ""
    assert merged.loc["ECDSA-P256", "payload_bytes"] == ""


def test_cli_writes_csv(tmp_path):
    files = []
    for i, (a, s) in enumerate([(1.0, 0.05), (2.0, 0.06), (3.0, 0.07)]):
        p = tmp_path / f"run{i}.csv"
        run(a, s).to_csv(p, index=False)
        files.append(str(p))
    out = tmp_path / "merged.csv"
    main(files + ["-o", str(out)])
    df = pd.read_csv(out)
    assert len(df) == 2 and (df.n_runs == 3).all()
