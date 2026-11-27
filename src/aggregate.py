#!/usr/bin/env python3
"""Merge repeated full runs into one file.
Usage: python aggregate.py results_run1.csv results_run2.csv results_run3.csv -o results_merged.csv
In the merged file median_ms is the median of the per-run medians, and q1_ms / q3_ms are the
LOWEST / HIGHEST per-run median (run-to-run spread), so plots.py error bars show repeatability."""
import argparse
import pandas as pd

ap = argparse.ArgumentParser(); ap.add_argument("files", nargs="+"); ap.add_argument("-o", default="results_merged.csv")
a = ap.parse_args()
df = pd.concat([pd.read_csv(f).assign(run=i) for i, f in enumerate(a.files)])
key = ["backend", "category", "primitive", "op", "payload_bytes"]
df["payload_bytes"] = df["payload_bytes"].fillna(-1)
g = df.groupby(key, dropna=False)
out = g.agg(n_runs=("run", "nunique"), median_ms=("median_ms", "median"), q1_ms=("median_ms", "min"),
            q3_ms=("median_ms", "max"), mean_ms=("mean_ms", "mean"), sd_ms=("median_ms", "std"),
            min_ms=("min_ms", "min"), output_bytes=("output_bytes", "first")).reset_index()
out["spread_pct"] = 100 * (out.q3_ms - out.q1_ms) / out.median_ms
out["throughput_MiBps"] = [(p / (1 << 20)) / (m / 1e3) if p > 0 and c in ("symmetric", "hash") else ""
                           for p, m, c in zip(out.payload_bytes, out.median_ms, out.category)]
out["payload_bytes"] = out.payload_bytes.where(out.payload_bytes > 0, "")
out.to_csv(a.o, index=False)
worst = out.sort_values("spread_pct", ascending=False).head(5)[key[:4] + ["payload_bytes", "spread_pct"]]
print(f"wrote {a.o}; noisiest measurements (run-to-run spread %):\n{worst.to_string(index=False)}")
