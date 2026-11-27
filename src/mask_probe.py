"""Probe which CPU-feature masks (OPENSSL_ia32cap) affect which primitives.
Usage: python mask_probe.py <label> <ia32cap-or-empty> <out.csv>  (run once per replicate)"""
import os, sys, time, statistics, csv
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
label, out = sys.argv[1], sys.argv[3]
d = os.urandom(1 << 20); n = os.urandom(12)
def thr(f, reps=5, samples=15):
    for _ in range(3): f()
    s = []
    for _ in range(samples):
        t = time.perf_counter()
        for _ in range(reps): f()
        s.append((time.perf_counter() - t) / reps)
    return 1 / statistics.median(s)          # MiB/s for a 1 MiB payload
a = AESGCM(AESGCM.generate_key(128)); c = ChaCha20Poly1305(ChaCha20Poly1305.generate_key())
def h256():
    x = hashes.Hash(hashes.SHA256()); x.update(d); x.finalize()
row = dict(config=label, ia32cap=os.environ.get("OPENSSL_ia32cap", ""),
           aes128=thr(lambda: a.encrypt(n, d, None)), chacha=thr(lambda: c.encrypt(n, d, None)), sha256=thr(h256))
new = not os.path.exists(out)
with open(out, "a", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(row)); 
    if new: w.writeheader()
    w.writerow(row)
