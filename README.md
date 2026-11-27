# Benchmarking cryptographic primitives: security and performance trade-offs

A self-checking Python benchmark that times AES-GCM, ChaCha20-Poly1305, SHA-256, SHA3-256,
RSA-PSS (2048/3072/4096) and ECDSA (P-256/P-384) through two libraries (`cryptography`,
which uses OpenSSL, and PyCryptodome) across payloads from 64 B to 16 MiB.

## Contents
| Path | Purpose |
|---|---|
| `src/benchmark_v2.py` | Main harness (correctness gate, warm-up, batched timing, medians) |
| `src/mask_probe.py` | 1 MiB probe with CPU features masked via `OPENSSL_ia32cap` |
| `src/lazy_keygen_probe.py` | Shows PyCryptodome ECC key generation is understated unless the public key is forced |
| `src/aggregate.py` | Merges replicate runs |
| `src/make_report_assets.py` | Merges replicates and writes tables, figures and quoted ratios |
| `docs/` | Figures shown in this README |
| `results/` | Raw CSV and system-info JSON from the three default runs, three AES-NI/PCLMULQDQ-masked runs and the probes |

Results were collected on a Windows 11 PC (AMD64 Family 21 Model 101, 4 logical CPUs),
Python 3.15.2, `cryptography` 50.0.2 (OpenSSL 4.0.3), PyCryptodome 4.6.0.
Absolute speeds depend on the machine; rerun to get your own.

## Results summary

Medians of three runs on the machine above. Ratios far above the run-to-run spread are reliable; small ones should be re-measured.

**Key findings**

| Question | Result |
|---|---|
| AES-GCM vs ChaCha20 (1 MiB, default CPU) | AES-128-GCM is **1.3x** faster |
| Mask AES-NI + PCLMULQDQ | AES-128-GCM drops **3.8x** (775 to 199 MiB/s); ChaCha20 is then **3.0x** faster than AES-GCM; ChaCha20 and SHA-256 are unaffected |
| Mask SHA extensions | No measurable effect (consistent with the CPU lacking them; CPU flags were not readable on Windows) |
| AES-128 vs AES-256 | Not reliably distinguishable (7% gap vs 19% spread) |
| ECDSA P-256 vs RSA-3072 (both 128-bit strength) | P-256 signs **92x** faster (86-94x across runs), signature **5.4x** smaller, key generation about 8,600x faster |
| Verification | RSA-3072 is slightly faster in all 3 runs (1.1-1.2x, spread about 1%) |
| Library effect | OpenSSL-backed is up to **7.1x** faster (P-256 signing); equal for SHA3-256; PyCryptodome is faster for P-384 signing |
| Repeatability | Median spread: hashing 3%, signing 5%, verification 1%, bulk AEAD 15% (up to 49%), key generation 18% (up to 96%) |

**Signatures at matched strength** (OpenSSL-backed, median ms)

| Scheme | Strength (bits) | Keygen | Sign | Verify | Signature (B) |
|---|---|---|---|---|---|
| RSA-2048 | 112 | 87.5 | 1.13 | 0.0646 | 256 |
| ECDSA P-256 | 128 | 0.033 | 0.0516 | 0.134 | 71 |
| RSA-3072 | 128 | 282 | 4.76 | 0.117 | 384 |
| RSA-4096 | >128 | 1064 | 10.8 | 0.189 | 512 |
| ECDSA P-384 | 192 | 1.37 | 1.45 | 1.16 | 104 |

**Throughput at 1 MiB** (MiB/s)

| Primitive | OpenSSL-backed | PyCryptodome | Ratio |
|---|---|---|---|
| AES-128-GCM | 756 | 622 | 1.2x |
| AES-256-GCM | 710 | 600 | 1.2x |
| ChaCha20-Poly1305 | 577 | 219 | 2.6x |
| SHA-256 | 384 | 239 | 1.6x |
| SHA3-256 | 298 | 295 | 1.0x |

### Visualizations

Throughput versus payload size (shaded bands span the slowest and fastest run):

![Throughput vs payload size](docs/fig_throughput.png)

Effect of masking AES-NI and PCLMULQDQ at 1 MiB:

![Hardware acceleration effect](docs/fig_hwaccel.png)

Signing and verification latency by scheme (log scale, NIST strength in parentheses):

![Signature latency](docs/fig_sig.png)

## Setup
```
pip install -r requirements.txt
```

## Reproduce (PowerShell)
```
cd results
# three default runs
1..3 | ForEach-Object { python ..\src\benchmark_v2.py --out results_run$_.csv }
# three runs with AES-NI and PCLMULQDQ masked (x86-64 only)
1..3 | ForEach-Object { $env:OPENSSL_ia32cap='~0x200000200000000'; python ..\src\benchmark_v2.py --no-pycryptodome --out results_noaesni_run$_.csv }
Remove-Item Env:OPENSSL_ia32cap
python ..\src\lazy_keygen_probe.py
# feature-mask probe, three repetitions
$masks = @(@("default",""),@("no-AESNI","~0x200000000000000"),@("no-PCLMUL","~0x200000000"),@("no-AESNI+PCLMUL","~0x200000200000000"),@("no-SHA-NI",":~0x20000000"))
1..3 | ForEach-Object { foreach ($m in $masks) { if ($m[1]) { $env:OPENSSL_ia32cap=$m[1] } else { Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue }; python ..\src\mask_probe.py $m[0] x mask_probe.csv } }
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
# merge replicates, write tables, figures and ratios into results\generated\
python ..\src\make_report_assets.py
```
On Linux/macOS use `OPENSSL_ia32cap='...' python ...` instead of `$env:`. A quick smoke test is `python src/benchmark_v2.py --quick --out test.csv`.

## Notes and caveats
- Timing is wall-clock Python; interpreter overhead dominates small payloads.
- The AEAD loop reuses a nonce for timing only. Never do this in real encryption.
- Replicate spread is reported with every comparison; ratios near it should not be trusted.
- CPU feature masks only affect features the CPU has. Windows exposed no CPU flags, so feature support is inferred.
