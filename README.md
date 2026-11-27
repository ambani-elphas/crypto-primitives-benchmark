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
| `results/` | Raw CSV and system-info JSON from the three default runs, three AES-NI/PCLMULQDQ-masked runs and the probes |

Results were collected on a Windows 11 PC (AMD64 Family 21 Model 101, 4 logical CPUs),
Python 3.15.2, `cryptography` 50.0.2 (OpenSSL 4.0.3), PyCryptodome 4.6.0.
Absolute speeds depend on the machine; rerun to get your own.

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
