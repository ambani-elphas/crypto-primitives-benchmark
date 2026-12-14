"""Unit tests for the timing and recording helpers in benchmark_v2."""
import statistics

import pytest

import benchmark_v2 as bm


@pytest.fixture(autouse=True)
def clear_rows():
    bm.ROWS.clear()
    yield
    bm.ROWS.clear()


def test_summarize_known_values():
    st = bm.summarize([4.0, 1.0, 3.0, 2.0, 5.0])
    assert st["n"] == 5
    assert st["median"] == 3.0
    assert (st["q1"], st["q3"]) == (2.0, 4.0)
    assert st["mean"] == 3.0
    assert st["min"] == 1.0
    assert st["sd"] == pytest.approx(statistics.stdev([1, 2, 3, 4, 5]))


def test_summarize_single_sample():
    st = bm.summarize([0.5])
    assert st["median"] == st["q1"] == st["q3"] == st["min"] == 0.5
    assert st["sd"] == 0.0


def test_bench_returns_one_positive_time_per_sample():
    calls = []
    ts = bm.bench(lambda: calls.append(1), samples=7, warmup=2)
    assert len(ts) == 7
    assert all(t > 0 for t in ts)
    # warm-up + one calibration call + at least one call per sample
    assert len(calls) >= 2 + 1 + 7


def test_bench_batches_fast_calls():
    calls = []
    bm.bench(lambda: calls.append(1), samples=3, warmup=0, min_sample_s=0.001)
    # a no-op takes far less than 1 ms, so each sample must batch many calls
    assert len(calls) > 3 * 10


def test_bench_once_calls_exactly_once_per_sample():
    calls = []
    ts = bm.bench_once(lambda: calls.append(1), samples=4)
    assert len(ts) == 4 and len(calls) == 4


def test_record_computes_throughput_for_payload_ops():
    bm.record("cryptography", "symmetric", "AES-128-GCM", "encrypt", [0.001] * 5, payload=1 << 20, output=16)
    row = bm.ROWS[-1]
    assert set(row) == set(bm.FIELDS)
    assert row["median_ms"] == pytest.approx(1.0)
    assert row["throughput_MiBps"] == pytest.approx(1000.0)   # 1 MiB per 1 ms
    assert row["output_bytes"] == 16


def test_record_leaves_throughput_blank_for_signatures():
    bm.record("cryptography", "signature", "ECDSA-P256", "sign", [0.0002] * 5, output=71)
    assert bm.ROWS[-1]["throughput_MiBps"] == ""
    assert bm.ROWS[-1]["payload_bytes"] == ""


@pytest.mark.parametrize("name", bm.AEADS)
def test_aead_benchmarks_record_encrypt_and_decrypt(name):
    bm.aead_cryptography(name, 256, samples=2)
    bm.aead_pycryptodome(name, 256, samples=2)
    ops = [(r["backend"], r["op"]) for r in bm.ROWS]
    assert ops == [("cryptography", "encrypt"), ("cryptography", "decrypt"),
                   ("pycryptodome", "encrypt"), ("pycryptodome", "decrypt")]
    # both libraries report the 16-byte authentication tag as encryption overhead
    assert bm.ROWS[0]["output_bytes"] == bm.ROWS[2]["output_bytes"] == 16


@pytest.mark.parametrize("name", ["SHA-256", "SHA3-256"])
def test_hash_benchmarks_record_digest(name):
    bm.hash_cryptography(name, 256, samples=2)
    bm.hash_pycryptodome(name, 256, samples=2)
    assert [r["op"] for r in bm.ROWS] == ["digest", "digest"]
    assert all(r["output_bytes"] == 32 for r in bm.ROWS)


def test_signature_benchmarks_cover_every_scheme():
    ks = {2048: 1, "ec": 2}
    bm.sig_cryptography((2048,), ks, 2, 2)
    bm.sig_pycryptodome((2048,), ks, 2, 2)
    seen = {(r["backend"], r["primitive"], r["op"]) for r in bm.ROWS}
    for backend in ("cryptography", "pycryptodome"):
        for scheme in ("RSA-2048-PSS", "ECDSA-P256", "ECDSA-P384"):
            for op in ("keygen", "sign", "verify"):
                assert (backend, scheme, op) in seen
    sizes = {(r["backend"], r["primitive"]): r["output_bytes"] for r in bm.ROWS if r["op"] == "sign"}
    assert sizes[("cryptography", "RSA-2048-PSS")] == sizes[("pycryptodome", "RSA-2048-PSS")] == 256
    # OpenSSL returns DER-encoded ECDSA signatures (70-72 bytes for P-256); PyCryptodome returns raw r||s
    assert 68 <= sizes[("cryptography", "ECDSA-P256")] <= 72
    assert sizes[("pycryptodome", "ECDSA-P256")] == 64


def test_system_info_has_versions():
    info = bm.system_info()
    for k in ("platform", "python", "cryptography", "openssl", "logical_cpus"):
        assert info[k]
