"""Tests for the password-hashing study: the hashes are real and verifiable, the configurations match
what the study claims, the cost model's arithmetic is right, and the committed results reproduce the
numbers quoted in docs/password-hashing.md."""
import csv
import hashlib
import pathlib

import bcrypt
import pytest
from argon2 import PasswordHasher
from argon2.low_level import Type, hash_secret_raw

import password_cost as pc
import password_hash_bench as phb

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "password_hashing.csv"
DOC = ROOT / "docs" / "password-hashing.md"


# --- the configurations -------------------------------------------------------------------------

def test_labels_unique_and_every_config_has_a_gpu_rate():
    labels = [c.label for c in phb.CONFIGS]
    assert len(labels) == len(set(labels))
    assert set(labels) == set(pc.GPU_RATES)
    assert set(phb.QUICK) <= set(labels)


@pytest.mark.parametrize("label,mib", [
    ("scrypt N=2^17 r=8 p=1", 128), ("scrypt N=2^16 r=8 p=2", 64), ("scrypt N=2^13 r=8 p=10", 8),
    ("Argon2id m=46MiB t=1 p=1", 46), ("Argon2id m=19MiB t=2 p=1", 19), ("Argon2id m=7MiB t=5 p=1", 7),
])
def test_memory_matches_owasp_table(label, mib):
    cfg = next(c for c in phb.CONFIGS if c.label == label)
    assert cfg.memory_bytes == mib * phb.MiB


def test_owasp_argon2id_minimums_present():
    want = {(46, 1), (19, 2), (12, 3), (9, 4), (7, 5)}
    have = {(c.params["m_kib"] // 1024, c.params["t"]) for c in phb.CONFIGS
            if c.algo == "argon2id" and c.params["p"] == 1}
    assert want <= have


# --- the hashes are what they claim to be --------------------------------------------------------

def test_argon2id_matches_rfc9106_reference_vector():
    # RFC 9106 section 5.3 (Argon2id). argon2-cffi has no secret/ad arguments, so the vector is checked
    # with cryptography's Argon2id, and argon2-cffi is then checked against cryptography.
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    kdf = Argon2id(salt=bytes([2] * 16), length=32, iterations=3, lanes=4, memory_cost=32,
                   secret=bytes([3] * 8), ad=bytes([4] * 12))
    out = kdf.derive(bytes([1] * 32))
    assert out.hex() == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"


def test_argon2_cffi_agrees_with_cryptography():
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    pw, salt = b"correct horse", bytes(range(16))
    ref = Argon2id(salt=salt, length=32, iterations=2, lanes=1, memory_cost=19456).derive(pw)
    assert hash_secret_raw(pw, salt, time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, type=Type.ID) == ref


def test_scrypt_matches_rfc7914_vector():
    # RFC 7914 section 12, second vector
    out = hashlib.scrypt(b"password", salt=b"NaCl", n=1024, r=8, p=16, dklen=64)
    assert out.hex().startswith("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162")


def test_bcrypt_hash_verifies_and_encodes_cost():
    h = bcrypt.hashpw(b"correct horse", bcrypt.gensalt(rounds=10))
    assert h.startswith(b"$2b$10$")
    assert bcrypt.checkpw(b"correct horse", h)
    assert not bcrypt.checkpw(b"wrong horse", h)


def test_argon2id_phc_string_verifies():
    ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
    h = ph.hash("correct horse")
    assert h.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert ph.verify(h, "correct horse")


@pytest.mark.parametrize("label", phb.QUICK)
def test_hasher_runs_and_salts(label):
    cfg = next(c for c in phb.CONFIGS if c.label == label)
    fn = phb.hasher(cfg)
    a, b = fn(), fn()
    assert a != b  # a fresh salt every call, so two hashes of the same password differ


def test_bcrypt_cost_doubles_work():
    cfg10 = next(c for c in phb.CONFIGS if c.label == "bcrypt cost=10")
    cfg12 = next(c for c in phb.CONFIGS if c.label == "bcrypt cost=12")
    t10 = min(phb.time_config(cfg10, 3)[1])
    t12 = min(phb.time_config(cfg12, 3)[1])
    assert 2.5 < t12 / t10 < 6  # ideal 4x, allowing for noise on shared CI runners


def test_row_fields():
    cfg = phb.CONFIGS[0]
    r = phb.row(cfg, [0.1, 0.2, 0.3], [0.1, 0.2, 0.3])
    assert list(r) == phb.FIELDS
    assert r["median_ms"] == pytest.approx(200)
    assert r["hashes_per_s_1core"] == pytest.approx(5)


# --- the cost model ------------------------------------------------------------------------------

def test_cost_arithmetic():
    rate = pc.GpuRate(3600, "L40S", "measured")       # 3600 guesses/s = 1.296e7 per hour
    assert pc.gpu_hours(3600 * 3600, rate.hashes_per_s) == pytest.approx(1.0)
    assert pc.cost_usd(3600 * 3600, rate, 2.0) == pytest.approx(2.0)
    assert pc.usd_per_billion(rate, 1) == pytest.approx(1e9 / 3600 / 3600 * pc.PRICES["L40S"][1])
    assert pc.gpu_to_cores(250, rate) == pytest.approx(900)


def test_extrapolated_rates_are_attacker_friendly():
    # extrapolated scrypt rows must not be slower than the measured row they come from would imply
    r17 = pc.GPU_RATES["scrypt N=2^17 r=8 p=1"]
    r16 = pc.GPU_RATES["scrypt N=2^16 r=8 p=2"]
    assert r17.how != "measured" and r17.hashes_per_s >= r16.hashes_per_s
    assert sum(g.how != "measured" for g in pc.GPU_RATES.values()) == 3


@pytest.mark.parametrize("x,s", [(0.001, "<$0.01"), (2.013, "$2.01"), (963.2, "$963"), (6773, "$6,773"),
                                 (53_000, "$53 thousand"), (7.1e6, "$7.1 million"), (1.8e9, "$1.8 billion")])
def test_human_usd(x, s):
    assert pc.human_usd(x) == s


@pytest.mark.parametrize("h,s", [(0.5 / 60, "30 s"), (0.5, "30 min"), (1.2, "1.2 h"), (171 * 24, "171 days"),
                                 (4 * 365.25 * 24, "4 years")])
def test_human_time(h, s):
    assert pc.human_time(h) == s


# --- committed results reproduce the write-up ----------------------------------------------------

@pytest.fixture(scope="module")
def committed():
    with open(RESULTS, newline="") as f:
        return {r["label"]: r for r in csv.DictReader(f)}


def test_committed_results_complete(committed):
    assert set(committed) == {c.label for c in phb.CONFIGS}
    for r in committed.values():
        assert int(r["n"]) >= 10
        assert float(r["median_ms"]) > 0 and float(r["cpu_median_ms"]) > 0


DOC_CLAIMS = [  # (label, attacker $ per 1e9 guesses at median price, 1 GPU = N cores)
    ("bcrypt cost=10", "$127", "276"),
    ("bcrypt cost=12", "$503", "279"),
    ("scrypt N=2^17 r=8 p=1", "$830", "199"),
    ("Argon2id m=19MiB t=2 p=1", "$65", "183"),
    ("Argon2id m=64MiB t=3 p=4", "$365", "243"),
    ("Argon2id m=256MiB t=1 p=4", "$361", "455"),
    ("PBKDF2-HMAC-SHA256 600k", "$9.22", "1,575"),
]


@pytest.mark.parametrize("label,usd,cores", DOC_CLAIMS)
def test_doc_numbers_regenerate(committed, label, usd, cores):
    g = pc.GPU_RATES[label]
    assert pc.human_usd(pc.usd_per_billion(g, 1)) == usd
    assert f"{pc.gpu_to_cores(float(committed[label]['cpu_median_ms']), g):,.0f}" == cores
    row = next(line for line in DOC.read_text().splitlines() if line.startswith(f"| {label}"))
    assert usd in row and f"| {cores} |" in row


def test_report_builds(committed, tmp_path):
    md = pc.build_report(list(committed.values()))
    assert "| Argon2id m=64MiB t=3 p=4 |" in md
    pc.figure(list(committed.values()), tmp_path / "fig.png")
    assert (tmp_path / "fig.png").stat().st_size > 10_000
