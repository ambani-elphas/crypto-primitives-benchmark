#!/usr/bin/env python3
"""Cryptographic primitive benchmark harness (v2).

Adds over v1: warm-up, per-sample batching, median/IQR statistics,
payload-size sweep, PyCryptodome cross-check, system_info.json.
Usage:  python benchmark_v2.py [--quick] [--no-pycryptodome] [--out results_v2.csv]
"""
import argparse, csv, hashlib, json, os, platform, statistics, sys, time
import importlib.metadata as md

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

try:
    from Crypto.Cipher import AES as PC_AES, ChaCha20_Poly1305 as PC_CC
    from Crypto.Hash import SHA256 as PC_SHA256, SHA384 as PC_SHA384, SHA3_256 as PC_SHA3
    from Crypto.PublicKey import RSA as PC_RSA, ECC as PC_ECC
    from Crypto.Signature import pss as PC_PSS, DSS as PC_DSS
    HAVE_PC = True
except ImportError:
    HAVE_PC = False

MSG = b"benchmark message" * 8          # 136-byte message for signatures
FIELDS = ["backend", "category", "primitive", "op", "payload_bytes", "n_samples",
          "median_ms", "q1_ms", "q3_ms", "mean_ms", "sd_ms", "min_ms",
          "throughput_MiBps", "output_bytes"]

# ---------------------------------------------------------------- timing
def bench(fn, samples, warmup=3, min_sample_s=0.002):
    """Seconds per call for `samples` samples. Each sample batches calls so it
    lasts >= min_sample_s, which keeps timer overhead negligible for tiny ops."""
    for _ in range(warmup):
        fn()
    t0 = time.perf_counter(); fn(); dt = time.perf_counter() - t0
    reps = max(1, int(min_sample_s / max(dt, 1e-9)))
    out = []
    for _ in range(samples):
        t = time.perf_counter()
        for _ in range(reps):
            fn()
        out.append((time.perf_counter() - t) / reps)
    return out

def bench_once(fn, samples):
    """For random-duration operations (key generation): one call per sample."""
    out = []
    for _ in range(samples):
        t = time.perf_counter(); fn(); out.append(time.perf_counter() - t)
    return out

def summarize(ts):
    s = sorted(ts)
    q = statistics.quantiles(s, n=4, method="inclusive") if len(s) > 1 else [s[0]] * 3
    return dict(n=len(s), median=statistics.median(s), q1=q[0], q3=q[2],
                mean=statistics.fmean(s), sd=statistics.stdev(s) if len(s) > 1 else 0.0, min=s[0])

ROWS = []
def record(backend, category, primitive, op, ts, payload="", output=""):
    st = summarize(ts)
    thr = (payload / (1 << 20)) / st["median"] if payload != "" and category in ("symmetric", "hash") else ""
    ROWS.append(dict(backend=backend, category=category, primitive=primitive, op=op,
                     payload_bytes=payload, n_samples=st["n"],
                     median_ms=st["median"]*1e3, q1_ms=st["q1"]*1e3, q3_ms=st["q3"]*1e3,
                     mean_ms=st["mean"]*1e3, sd_ms=st["sd"]*1e3, min_ms=st["min"]*1e3,
                     throughput_MiBps=thr, output_bytes=output))
    print(f"  {backend:13s} {primitive:18s} {op:8s} {str(payload):>9s} median={st['median']*1e3:9.4f} ms", flush=True)

# ---------------------------------------------------------------- AEAD
AEADS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"]
KEYLEN = {"AES-128-GCM": 16, "AES-256-GCM": 32, "ChaCha20-Poly1305": 32}

def aead_cryptography(name, size, samples):
    key = os.urandom(KEYLEN[name]); nonce = os.urandom(12); data = os.urandom(size)
    c = ChaCha20Poly1305(key) if name.startswith("Cha") else AESGCM(key)
    ct = c.encrypt(nonce, data, None)
    assert c.decrypt(nonce, ct, None) == data, "round-trip failed"
    # NOTE: nonce reuse is acceptable for timing only; never do this in real use.
    record("cryptography", "symmetric", name, "encrypt", bench(lambda: c.encrypt(nonce, data, None), samples), size, len(ct) - size)
    record("cryptography", "symmetric", name, "decrypt", bench(lambda: c.decrypt(nonce, ct, None), samples), size)

def aead_pycryptodome(name, size, samples):
    key = os.urandom(KEYLEN[name]); nonce = os.urandom(12); data = os.urandom(size)
    def enc():
        c = PC_CC.new(key=key, nonce=nonce) if name.startswith("Cha") else PC_AES.new(key, PC_AES.MODE_GCM, nonce=nonce)
        return c.encrypt_and_digest(data)
    def dec():
        c = PC_CC.new(key=key, nonce=nonce) if name.startswith("Cha") else PC_AES.new(key, PC_AES.MODE_GCM, nonce=nonce)
        return c.decrypt_and_verify(ct, tag)
    ct, tag = enc()
    assert dec() == data, "round-trip failed"
    record("pycryptodome", "symmetric", name, "encrypt", bench(enc, samples), size, len(tag))
    record("pycryptodome", "symmetric", name, "decrypt", bench(dec, samples), size)

# ---------------------------------------------------------------- hashes
def hash_cryptography(name, size, samples):
    alg = hashes.SHA256 if name == "SHA-256" else hashes.SHA3_256
    data = os.urandom(size)
    def h():
        d = hashes.Hash(alg()); d.update(data); return d.finalize()
    ref = (hashlib.sha256 if name == "SHA-256" else hashlib.sha3_256)(data).digest()
    assert h() == ref, "digest mismatch"
    record("cryptography", "hash", name, "digest", bench(h, samples), size, 32)

def hash_pycryptodome(name, size, samples):
    mod = PC_SHA256 if name == "SHA-256" else PC_SHA3
    data = os.urandom(size)
    h = lambda: mod.new(data).digest()
    ref = (hashlib.sha256 if name == "SHA-256" else hashlib.sha3_256)(data).digest()
    assert h() == ref, "digest mismatch"
    record("pycryptodome", "hash", name, "digest", bench(h, samples), size, 32)

# ---------------------------------------------------------------- signatures
def sig_cryptography(rsa_bits, ks, sg, vf):
    for bits in rsa_bits:
        name = f"RSA-{bits}-PSS"
        record("cryptography", "signature", name, "keygen",
               bench_once(lambda: rsa.generate_private_key(65537, bits), ks[bits]))
        key = rsa.generate_private_key(65537, bits); pub = key.public_key()
        pss = padding.PSS(padding.MGF1(hashes.SHA256()), 32)   # 32-byte salt, matches pycryptodome default
        sig = key.sign(MSG, pss, hashes.SHA256()); pub.verify(sig, MSG, pss, hashes.SHA256())
        record("cryptography", "signature", name, "sign", bench(lambda: key.sign(MSG, pss, hashes.SHA256()), sg), output=len(sig))
        record("cryptography", "signature", name, "verify", bench(lambda: pub.verify(sig, MSG, pss, hashes.SHA256()), vf))
    for name, curve, h in [("ECDSA-P256", ec.SECP256R1, hashes.SHA256), ("ECDSA-P384", ec.SECP384R1, hashes.SHA384)]:
        record("cryptography", "signature", name, "keygen", bench_once(lambda: ec.generate_private_key(curve()), ks["ec"]))
        key = ec.generate_private_key(curve()); pub = key.public_key()
        sig = key.sign(MSG, ec.ECDSA(h())); pub.verify(sig, MSG, ec.ECDSA(h()))
        record("cryptography", "signature", name, "sign", bench(lambda: key.sign(MSG, ec.ECDSA(h())), sg), output=len(sig))
        record("cryptography", "signature", name, "verify", bench(lambda: pub.verify(sig, MSG, ec.ECDSA(h())), vf))

def sig_pycryptodome(rsa_bits, ks, sg, vf):
    for bits in rsa_bits:
        name = f"RSA-{bits}-PSS"
        # PyCryptodome's RSA prime search is slow for large keys, so time its keygen at 2048 bits only
        # and import a pre-generated key for the sign/verify timing at other sizes.
        if bits == 2048:
            record("pycryptodome", "signature", name, "keygen", bench_once(lambda: PC_RSA.generate(bits), max(2, ks[bits] // 2)))
            key = PC_RSA.generate(bits)
        else:
            from cryptography.hazmat.primitives import serialization
            pem = rsa.generate_private_key(65537, bits).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            key = PC_RSA.import_key(pem)
        sign = lambda: PC_PSS.new(key).sign(PC_SHA256.new(MSG))
        sig = sign()
        ver = lambda: PC_PSS.new(key.publickey()).verify(PC_SHA256.new(MSG), sig)
        ver()
        record("pycryptodome", "signature", name, "sign", bench(sign, sg), output=len(sig))
        record("pycryptodome", "signature", name, "verify", bench(ver, vf))
    for name, curve, hm in [("ECDSA-P256", "P-256", PC_SHA256), ("ECDSA-P384", "P-384", PC_SHA384)]:
        record("pycryptodome", "signature", name, "keygen", bench_once(lambda: PC_ECC.generate(curve=curve).pointQ, ks["ec"]))  # .pointQ forces the lazy public-key computation
        key = PC_ECC.generate(curve=curve)
        sign = lambda: PC_DSS.new(key, "fips-186-3").sign(hm.new(MSG))
        sig = sign()
        ver = lambda: PC_DSS.new(key.public_key(), "fips-186-3").verify(hm.new(MSG), sig)
        ver()
        record("pycryptodome", "signature", name, "sign", bench(sign, sg), output=len(sig))
        record("pycryptodome", "signature", name, "verify", bench(ver, vf))

# ---------------------------------------------------------------- system info
def system_info():
    cpu = platform.processor()
    flags = []
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name") and not cpu: cpu = line.split(":", 1)[1].strip()
            if line.startswith("model name"): cpu = line.split(":", 1)[1].strip()
            if line.startswith("flags"):
                flags = [f for f in ("aes", "pclmulqdq", "avx2", "sha_ni") if f in line.split()]
                break
    except OSError:
        pass
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        ossl = backend.openssl_version_text()
    except Exception:
        ossl = "unknown"
    return dict(platform=platform.platform(), cpu=cpu, logical_cpus=os.cpu_count(), cpu_flags=flags,
                python=sys.version.split()[0], cryptography=md.version("cryptography"),
                pycryptodome=md.version("pycryptodome") if HAVE_PC else None, openssl=ossl,
                OPENSSL_ia32cap=os.environ.get("OPENSSL_ia32cap"))

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="few sizes and samples (smoke test)")
    ap.add_argument("--no-pycryptodome", action="store_true")
    ap.add_argument("--out", default="results_v2.csv")
    a = ap.parse_args()
    use_pc = HAVE_PC and not a.no_pycryptodome

    sizes = [1 << 10, 1 << 20] if a.quick else [64, 1 << 10, 1 << 14, 1 << 18, 1 << 20, 1 << 24]
    n = 8 if a.quick else 30
    ks = {2048: 3 if a.quick else 20, 3072: 2 if a.quick else 12, 4096: 2 if a.quick else 8, "ec": 10 if a.quick else 100}
    sg, vf = (20, 20) if a.quick else (50, 100)
    rsa_bits = (2048,) if a.quick else (2048, 3072, 4096)   # 3072 is the NIST 128-bit match for P-256

    info = system_info()
    json.dump(info, open(os.path.splitext(a.out)[0] + "_system.json", "w"), indent=2)
    print(json.dumps(info, indent=2))

    backends = [("cryptography", aead_cryptography, hash_cryptography, sig_cryptography)]
    if use_pc:
        backends.append(("pycryptodome", aead_pycryptodome, hash_pycryptodome, sig_pycryptodome))
    for bname, aead_fn, hash_fn, sig_fn in backends:
        print(f"== {bname}: AEAD / hash payload sweep", flush=True)
        for size in sizes:
            for nm in AEADS: aead_fn(nm, size, n)
            for nm in ("SHA-256", "SHA3-256"): hash_fn(nm, size, n)
        print(f"== {bname}: signatures", flush=True)
        sig_fn(rsa_bits, ks, sg, vf)

    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(ROWS)
    print(f"wrote {len(ROWS)} rows to {a.out}")

if __name__ == "__main__":
    main()
