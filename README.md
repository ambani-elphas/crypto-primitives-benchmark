# Benchmarking cryptographic primitives: security and performance trade-offs

[![Tests](https://github.com/ambani-elphas/crypto-primitives-benchmark/actions/workflows/tests.yml/badge.svg)](https://github.com/ambani-elphas/crypto-primitives-benchmark/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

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
| `src/password_hash_bench.py` | Times bcrypt, scrypt, Argon2id and PBKDF2 at OWASP and stronger settings |
| `src/password_cost.py` | Attacker cost model (GPU speeds and rental prices, with sources) and the password report |
| `docs/password-hashing.md` | Password hashing cost study and recommendation |
| `tests/` | pytest suite: known-answer vectors, harness unit tests, and checks that the committed results reproduce the numbers below |
| `.github/workflows/tests.yml` | Runs the tests on Ubuntu with Python 3.12, 3.13 and 3.14 |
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

## Password hashing cost study
A second study weighs what each password-hashing setting costs the server per login against what it costs an attacker who rents GPUs to crack a stolen database. It covers bcrypt, scrypt, Argon2id and PBKDF2 at the OWASP settings and above. Full write-up: **[docs/password-hashing.md](docs/password-hashing.md)**.

| Setting | Server CPU per login | Attacker $ per 10^9 guesses (median GPU rental) |
|---|---|---|
| PBKDF2-SHA256 600k | 107 ms | $9.22 |
| Argon2id 19 MiB, t=2 (OWASP minimum) | 26 ms | $65 |
| bcrypt cost 10 | 76 ms | $127 |
| Argon2id 64 MiB, t=3, p=4 (RFC 9106) | 193 ms | $365 |
| bcrypt cost 12 | 306 ms | $503 |
| scrypt N=2^17, r=8 | 361 ms | $830 |

- No setting protects a common password: anything in a top-1M leaked list costs one GPU at most $2.01 and 1.2 hours.
- Per millisecond of server time, bcrypt, scrypt and Argon2id cost the attacker about the same: one GPU replaces 140-455 server cores. PBKDF2 is 3.5-11x worse.
- Recommendation: Argon2id at m=64 MiB, t=3, p=4, tuned upward on your own servers, plus a breached-password blocklist, rate limiting and MFA.

## Setup
Python 3.12 or newer.
```
pip install -r requirements.txt
```

## Tests
```
pip install -r requirements-dev.txt
pytest
```
The suite runs in a few seconds and checks four things:

- **Correctness.** SHA-256 and SHA3-256 match the FIPS examples, AES-GCM matches the published GCM test cases, both libraries produce identical ciphertexts, and a flipped ciphertext bit is rejected. A benchmark of a broken primitive is worthless, so this runs before any timing is trusted.
- **Harness.** The median, quartile, batching and throughput arithmetic in `benchmark_v2.py` and the replicate merge in `aggregate.py`.
- **Reproducibility.** `make_report_assets.py` is run on the committed `results/` and every ratio in the summary below (1.3x, 3.8x, 92x, 5.4x, 7.1x, the spread figures) must come out the same.
- **End to end.** A `--quick` run completes and writes a complete CSV and system file.
- **Password study.** Argon2id and scrypt match their RFC test vectors, the cost model's arithmetic is checked, and the committed `results/password_hashing.csv` must reproduce the figures in `docs/password-hashing.md`.

CI runs the same suite on every push and pull request, and uploads a quick Linux benchmark run as the `quick-run-linux` artifact.

## Reproduce
Run in an empty folder: the scripts write to the current directory and `mask_probe.csv` is appended to, not replaced. Use the same machine for every run and close other programs.

### Linux / macOS (bash)
```
mkdir myrun && cd myrun
# three default runs
for i in 1 2 3; do python ../src/benchmark_v2.py --out results_run$i.csv; done
# three runs with AES-NI and PCLMULQDQ masked (x86-64 only)
for i in 1 2 3; do OPENSSL_ia32cap='~0x200000200000000' python ../src/benchmark_v2.py --no-pycryptodome --out results_noaesni_run$i.csv; done
python ../src/lazy_keygen_probe.py
# feature-mask probe, three repetitions
for i in 1 2 3; do
  for m in "default:" "no-AESNI:~0x200000000000000" "no-PCLMUL:~0x200000000" \
           "no-AESNI+PCLMUL:~0x200000200000000" "no-SHA-NI::~0x20000000"; do
    label="${m%%:*}"; cap="${m#*:}"
    if [ -n "$cap" ]; then OPENSSL_ia32cap="$cap" python ../src/mask_probe.py "$label" x mask_probe.csv
    else python ../src/mask_probe.py "$label" x mask_probe.csv; fi
  done
done
# merge replicates, write tables, figures and ratios into generated/
python ../src/make_report_assets.py
```

### Windows (PowerShell)
```
mkdir myrun; cd myrun
1..3 | ForEach-Object { python ..\src\benchmark_v2.py --out results_run$_.csv }
1..3 | ForEach-Object { $env:OPENSSL_ia32cap='~0x200000200000000'; python ..\src\benchmark_v2.py --no-pycryptodome --out results_noaesni_run$_.csv }
Remove-Item Env:OPENSSL_ia32cap
python ..\src\lazy_keygen_probe.py
$masks = @(@("default",""),@("no-AESNI","~0x200000000000000"),@("no-PCLMUL","~0x200000000"),@("no-AESNI+PCLMUL","~0x200000200000000"),@("no-SHA-NI",":~0x20000000"))
1..3 | ForEach-Object { foreach ($m in $masks) { if ($m[1]) { $env:OPENSSL_ia32cap=$m[1] } else { Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue }; python ..\src\mask_probe.py $m[0] x mask_probe.csv } }
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
python ..\src\make_report_assets.py
```
For a quick check use `python src/benchmark_v2.py --quick --out test.csv`. `OPENSSL_ia32cap` masks have no effect on ARM CPUs, including Apple silicon.

## Threats to validity
What could make these numbers wrong or not apply to you:

**Measurement (internal validity)**
- Timing is wall-clock Python. Interpreter and call overhead dominate small payloads, so the 64 B and 1 KiB rows measure the bindings as much as the cipher.
- Frequency scaling, thermal throttling and background processes on a desktop Windows machine add noise. The three replicates show it: bulk AEAD spread reaches 49% and key generation 96%. No ratio inside its spread is claimed as a difference (AES-128 vs AES-256 is the example).
- Three replicate runs is a small sample. Ranges are reported, not confidence intervals or significance tests.
- Key generation time is random by nature (prime search for RSA), so its medians are the least stable numbers here.

**What is being measured (construct validity)**
- The library comparison is not quite like for like. The `cryptography` loop reuses one AEAD object; PyCryptodome needs a new cipher object per message, and that setup cost is included. This matters at small payloads and hardly at all at 1 MiB.
- Signature sizes differ by encoding: OpenSSL returns DER-encoded ECDSA signatures (about 71 B for P-256) and PyCryptodome raw `r||s` (64 B). Both are reported.
- PyCryptodome computes ECC public keys lazily, which would understate key generation 2.9x (P-256) to 4.7x (P-384). The harness forces the public key; `lazy_keygen_probe.py` measures the effect.
- PyCryptodome RSA key generation is only timed at 2048 bits; larger keys are imported for sign/verify timing.
- Windows did not expose CPU flags, so which hardware features the CPU has is inferred from the masking results, not read directly.
- The AEAD loop reuses a nonce. That is fine for timing and never acceptable in real encryption.

**Generalisation (external validity)**
- All results come from one machine: a 4-thread AMD Family 21 (Excavator-era) CPU. Newer x86 CPUs with VAES, AVX-512 or SHA extensions, and ARM CPUs, will rank primitives differently. The AES-NI finding in particular says more about what happens without hardware AES than about any specific modern chip.
- Library versions matter: an OpenSSL or PyCryptodome release can change a ratio more than any effect measured here. Versions are saved in every `*_system.json`.
- Python-level timings include binding overhead that a C or Rust program would not pay.

The safest takeaways are the large, consistent effects: hardware AES support, ECDSA vs RSA signing cost, and OpenSSL vs PyCryptodome for ChaCha20, SHA-256 and P-256. Rerun on your own hardware before relying on the smaller ones.

## License
[MIT](LICENSE)
