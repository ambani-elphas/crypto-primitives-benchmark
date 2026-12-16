#!/usr/bin/env python3
"""Defender-side cost of password hashing: how long one hash takes on this machine for bcrypt,
scrypt, Argon2id and PBKDF2 at the parameters OWASP lists, plus a few stronger settings.

Usage:
  python password_hash_bench.py --out password_hashing.csv            # full run (~5 min)
  python password_hash_bench.py --quick --out ph_quick.csv           # CI / smoke run

Writes one CSV row per configuration and <out>_system.json with the machine and library versions.
Each sample is a single, complete hash of a random 16-byte password with a fresh 16-byte salt,
which is what a server pays per login."""
import argparse
import csv
import hashlib
import json
import os
import pathlib
import time
from dataclasses import dataclass, field
from importlib.metadata import version

import bcrypt
from argon2.low_level import Type, hash_secret_raw

from benchmark_v2 import summarize, system_info

MiB = 1 << 20


@dataclass(frozen=True)
class Config:
    algo: str          # bcrypt | scrypt | argon2id | pbkdf2-sha256
    label: str         # short, unique, human-readable
    params: dict = field(default_factory=dict, hash=False, compare=False)
    source: str = ""   # why this configuration is in the study

    @property
    def memory_bytes(self):
        """Memory one hash needs, from the algorithm's definition (not measured)."""
        p = self.params
        if self.algo == "argon2id":
            return p["m_kib"] * 1024
        if self.algo == "scrypt":
            return 128 * p["n"] * p["r"]  # lanes run one after another in OpenSSL, so p does not multiply memory
        if self.algo == "bcrypt":
            return 4168  # Blowfish S-boxes + P-array
        return 0


def _a2(m_mib, t, p, source):
    m_kib = int(m_mib * 1024)
    return Config("argon2id", f"Argon2id m={m_mib}MiB t={t} p={p}", {"m_kib": m_kib, "t": t, "p": p}, source)


def _sc(log2n, r, p, source):
    return Config("scrypt", f"scrypt N=2^{log2n} r={r} p={p}", {"n": 1 << log2n, "r": r, "p": p}, source)


OWASP = "OWASP Password Storage Cheat Sheet minimum (equivalent options)"
CONFIGS = [
    *[Config("bcrypt", f"bcrypt cost={c}", {"cost": c}, OWASP if c == 10 else "stronger bcrypt")
      for c in (10, 11, 12, 13, 14)],
    _sc(17, 8, 1, OWASP), _sc(16, 8, 2, OWASP), _sc(15, 8, 3, OWASP), _sc(14, 8, 5, OWASP), _sc(13, 8, 10, OWASP),
    _a2(46, 1, 1, OWASP), _a2(19, 2, 1, OWASP), _a2(12, 3, 1, OWASP), _a2(9, 4, 1, OWASP), _a2(7, 5, 1, OWASP),
    _a2(64, 3, 4, "RFC 9106 second recommended option"),
    _a2(128, 2, 4, "stronger Argon2id"),
    _a2(256, 1, 4, "stronger Argon2id"),
    Config("pbkdf2-sha256", "PBKDF2-HMAC-SHA256 600k", {"iterations": 600_000}, "OWASP (FIPS-140 only)"),
]
QUICK = ["bcrypt cost=10", "scrypt N=2^14 r=8 p=5", "Argon2id m=19MiB t=2 p=1", "PBKDF2-HMAC-SHA256 600k"]


def hasher(cfg: Config):
    """Return a zero-argument callable that performs one complete hash with a fresh salt."""
    p = cfg.params
    pw = os.urandom(16)
    if cfg.algo == "bcrypt":
        return lambda: bcrypt.hashpw(pw, bcrypt.gensalt(rounds=p["cost"]))
    if cfg.algo == "scrypt":
        maxmem = 128 * p["n"] * p["r"] * 2 + MiB
        return lambda: hashlib.scrypt(pw, salt=os.urandom(16), n=p["n"], r=p["r"], p=p["p"], maxmem=maxmem, dklen=32)
    if cfg.algo == "argon2id":
        return lambda: hash_secret_raw(pw, os.urandom(16), time_cost=p["t"], memory_cost=p["m_kib"],
                                       parallelism=p["p"], hash_len=32, type=Type.ID)
    if cfg.algo == "pbkdf2-sha256":
        return lambda: hashlib.pbkdf2_hmac("sha256", pw, os.urandom(16), p["iterations"])
    raise ValueError(cfg.algo)


def time_config(cfg: Config, samples: int, warmup: int = 1):
    fn = hasher(cfg)
    for _ in range(warmup):
        fn()
    wall, cpu = [], []
    for _ in range(samples):
        c0, t0 = time.process_time(), time.perf_counter()
        fn()
        wall.append(time.perf_counter() - t0)
        cpu.append(time.process_time() - c0)
    return wall, cpu


FIELDS = ["algo", "label", "params", "memory_MiB", "n", "median_ms", "q1_ms", "q3_ms", "min_ms", "cpu_median_ms",
          "hashes_per_s_1core", "source"]


def row(cfg: Config, wall, cpu):
    """median_ms is wall-clock latency (what a user waits); cpu_median_ms is CPU time summed over all
    threads (what the server pays). They differ when Argon2id p>1 runs lanes on several cores."""
    st = summarize(wall)
    cpu_med = summarize(cpu)["median"]
    return {"algo": cfg.algo, "label": cfg.label, "params": json.dumps(cfg.params, sort_keys=True),
            "memory_MiB": round(cfg.memory_bytes / MiB, 3), "n": st["n"],
            "median_ms": st["median"] * 1e3, "q1_ms": st["q1"] * 1e3, "q3_ms": st["q3"] * 1e3,
            "min_ms": st["min"] * 1e3, "cpu_median_ms": cpu_med * 1e3,
            "hashes_per_s_1core": 1 / cpu_med, "source": cfg.source}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="password_hashing.csv")
    ap.add_argument("--samples", type=int, default=15)
    ap.add_argument("--quick", action="store_true", help="4 configurations, 3 samples each")
    a = ap.parse_args(argv)
    configs = [c for c in CONFIGS if c.label in QUICK] if a.quick else CONFIGS
    samples = 3 if a.quick else a.samples
    rows = []
    for cfg in configs:
        rows.append(row(cfg, *time_config(cfg, samples)))
        print(f"{cfg.label:<30} {rows[-1]['median_ms']:9.1f} ms wall {rows[-1]['cpu_median_ms']:9.1f} ms CPU", flush=True)
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(rows)
    info = system_info()
    info.update(bcrypt=version("bcrypt"), argon2_cffi=version("argon2-cffi"))
    out = pathlib.Path(a.out)
    out.with_name(out.stem + "_system.json").write_text(json.dumps(info, indent=2))
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
