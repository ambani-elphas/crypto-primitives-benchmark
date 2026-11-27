"""Measure how much PyCryptodome ECC key generation is understated if the lazily computed public key is not forced.
Writes lazy_keygen_probe.csv (median of 3 repetitions of 200 iterations each)."""
import csv, statistics, time
from Crypto.PublicKey import ECC
def per_call_ms(f, n=200):
    for _ in range(5): f()
    s = time.perf_counter()
    for _ in range(n): f()
    return (time.perf_counter() - s) / n * 1e3
rows = []
for curve in ("P-256", "P-384"):
    a = statistics.median(per_call_ms(lambda: ECC.generate(curve=curve)) for _ in range(3))
    b = statistics.median(per_call_ms(lambda: ECC.generate(curve=curve).pointQ) for _ in range(3))
    rows.append(dict(curve=curve, generate_only_ms=a, with_public_key_ms=b, understated_x=b / a))
with open("lazy_keygen_probe.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
print(rows)
