#!/usr/bin/env python3
"""Attacker-side cost of cracking one salted password hash, and the report that puts it next to
the defender's cost measured by password_hash_bench.py.

Usage:  python password_cost.py password_hashing.csv    (writes generated/password_cost.md and a figure)

Attacker speed comes from published hashcat benchmarks (GPU_RATES below, each with its source).
Price per GPU-hour comes from public rental price trackers (PRICES). Every hash has its own salt,
so the cost is per user: cracking a million users' hashes costs a million times as much."""
import argparse
import csv
import math
import pathlib
from dataclasses import dataclass

L40S_GIST = "https://gist.github.com/mimi89999/c4230180104de3de4c441953fee22ea3"
RTX4090_GIST = "https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd"


@dataclass(frozen=True)
class GpuRate:
    hashes_per_s: float  # one GPU
    gpu: str             # "L40S" or "RTX 4090"
    how: str             # "measured" or a short note on the extrapolation


# hashcat speeds. L40S rows: mimi89999's comparison (hashcat on 1x L40S, 2025).
# RTX 4090 rows: Chick3nman's hashcat 6.2.6 benchmark at stock clocks.
GPU_RATES = {
    "bcrypt cost=10": GpuRate(3614, "L40S", "measured"),
    "bcrypt cost=11": GpuRate(1818, "L40S", "measured"),
    "bcrypt cost=12": GpuRate(911, "L40S", "measured"),
    "bcrypt cost=13": GpuRate(456, "L40S", "measured"),
    "bcrypt cost=14": GpuRate(228, "L40S", "measured"),
    # scrypt: work is linear in p (the gist's own p=1 vs p=2 rows confirm it), and at least linear in N.
    # Extrapolated rows assume the most attacker-friendly scaling, so they understate attacker cost.
    "scrypt N=2^17 r=8 p=1": GpuRate(1104 / 2, "L40S", "from N=2^16 p=1 (1104 H/s), halved for 2x N"),
    "scrypt N=2^16 r=8 p=2": GpuRate(552, "L40S", "measured"),
    "scrypt N=2^15 r=8 p=3": GpuRate(3896 / 3, "L40S", "from N=2^15 p=1 (3896 H/s), divided by p"),
    "scrypt N=2^14 r=8 p=5": GpuRate(2066, "L40S", "measured"),
    "scrypt N=2^13 r=8 p=10": GpuRate(2429, "L40S", "measured"),
    "Argon2id m=46MiB t=1 p=1": GpuRate(7232, "L40S", "measured"),
    "Argon2id m=19MiB t=2 p=1": GpuRate(7066, "L40S", "measured"),
    "Argon2id m=12MiB t=3 p=1": GpuRate(7040, "L40S", "measured"),
    "Argon2id m=9MiB t=4 p=1": GpuRate(6841, "L40S", "measured"),
    "Argon2id m=7MiB t=5 p=1": GpuRate(6931, "L40S", "measured"),
    "Argon2id m=64MiB t=3 p=4": GpuRate(1256, "L40S", "measured"),
    "Argon2id m=128MiB t=2 p=4": GpuRate(1010, "L40S", "measured"),
    "Argon2id m=256MiB t=1 p=4": GpuRate(1270, "L40S", "measured"),
    # 8865.7 kH/s at 999 iterations -> scale to 600,000 iterations
    "PBKDF2-HMAC-SHA256 600k": GpuRate(8865.7e3 * 999 / 600_000, "RTX 4090", "from 999-iteration benchmark, scaled"),
}
GPU_SOURCES = {"L40S": L40S_GIST, "RTX 4090": RTX4090_GIST}

# USD per GPU-hour: (cheapest in-stock on-demand, median on-demand), getdeploying.com, Oct-Dec 2026.
PRICES = {"L40S": (0.38, 1.65), "RTX 4090": (0.33, 0.49)}
PRICE_SOURCES = {"L40S": "https://getdeploying.com/gpus/nvidia-l40s",
                 "RTX 4090": "https://getdeploying.com/reference/cloud-gpu/nvidia-rtx-4090"}

# Guesses needed to find one password, on average (half the space for random passwords).
TARGETS = {
    "top 1M leaked passwords": 1e6,          # worst case for the defender: a common password falls quickly
    "8 random lowercase letters": 26 ** 8 / 2,
    "8 random letters+digits": 62 ** 8 / 2,
    "4 random diceware words": 7776 ** 4 / 2,
}


def gpu_hours(guesses: float, hashes_per_s: float) -> float:
    return guesses / hashes_per_s / 3600


def cost_usd(guesses: float, rate: GpuRate, price_per_hour: float) -> float:
    return gpu_hours(guesses, rate.hashes_per_s) * price_per_hour


def usd_per_billion(rate: GpuRate, which: int = 0) -> float:
    """Attacker dollars per 10^9 guesses at the cheapest (0) or median (1) rental price."""
    return cost_usd(1e9, rate, PRICES[rate.gpu][which])


def human_usd(x: float) -> str:
    if x < 0.01:
        return "<$0.01"
    if x < 10:
        return f"${x:.2f}"
    if x < 1e4:
        return f"${x:,.0f}"
    for unit, div in (("trillion", 1e12), ("billion", 1e9), ("million", 1e6), ("thousand", 1e3)):
        if x >= div:
            if x >= 1e15:
                return f"${x:.1e}"
            v = x / div
            return f"${v:,.0f} {unit}" if v >= 10 else f"${v:.1f} {unit}"
    return f"${x:,.0f}"


def human_time(hours: float) -> str:
    if hours < 1 / 60:
        return f"{hours * 3600:.0f} s"
    if hours < 1:
        return f"{hours * 60:.0f} min"
    if hours < 48:
        return f"{hours:.1f} h"
    days = hours / 24
    if days < 730:
        return f"{days:,.0f} days"
    years = days / 365.25
    return f"{years:,.0f} years" if years < 1e6 else f"{years:.1e} years"


def load(path):
    with open(path, newline="") as f:
        return [r for r in csv.DictReader(f)]


def gpu_to_cores(server_cpu_ms: float, rate: GpuRate) -> float:
    """How many server CPU cores one attacker GPU is worth for this configuration. Lower is better for
    the defender: memory-hardness is meant to shrink the GPU's advantage."""
    return rate.hashes_per_s * server_cpu_ms / 1e3


def build_report(rows, system=None):
    rows = [r for r in rows if r["label"] in GPU_RATES]
    lines = ["# Password hashing: defender cost vs attacker cost", ""]
    if system:
        lines += [f"Defender timings: {system.get('cpu', '?')}, {system.get('platform', '?')}, "
                  f"Python {system.get('python', '?')}, one hash per sample, median of {rows[0]['n']}.", ""]
    lines += ["| Configuration | Memory | Login latency | Server CPU per hash | GPU guesses/s (1 GPU) | $ per 10^9 guesses (cheap-median) | "
              "1 GPU = N server cores |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        g = GPU_RATES[r["label"]]
        lo, hi = usd_per_billion(g, 0), usd_per_billion(g, 1)
        mark = "" if g.how == "measured" else " *"
        lines.append(f"| {r['label']} | {float(r['memory_MiB']):g} MiB | {float(r['median_ms']):.0f} ms | {float(r['cpu_median_ms']):.0f} ms | "
                     f"{g.hashes_per_s:,.0f}{mark} ({g.gpu}) | {human_usd(lo)} - {human_usd(hi)} | "
                     f"{gpu_to_cores(float(r['cpu_median_ms']), g):,.0f} |")
    lines += ["", "\\* extrapolated from a neighbouring measured configuration (see `GPU_RATES` in `password_cost.py`).", ""]
    lines += ["## Cost to crack one user's password (median rental price, 1 GPU)", "",
              "| Configuration | " + " | ".join(TARGETS) + " |", "|---|" + "---|" * len(TARGETS)]
    for r in rows:
        g = GPU_RATES[r["label"]]
        cells = [f"{human_usd(cost_usd(n, g, PRICES[g.gpu][1]))} / {human_time(gpu_hours(n, g.hashes_per_s))}"
                 for n in TARGETS.values()]
        lines.append(f"| {r['label']} | " + " | ".join(cells) + " |")
    lines += ["", "Each cell is dollars / GPU time on one GPU. Times divide by the number of GPUs rented; "
                  "dollars do not.", ""]
    return "\n".join(lines)


def figure(rows, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    colors = {"bcrypt": "#4C72B0", "scrypt": "#DD8452", "argon2id": "#55A868", "pbkdf2-sha256": "#8172B2"}
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    for algo, c in colors.items():
        pts = [(float(r["cpu_median_ms"]), usd_per_billion(GPU_RATES[r["label"]], 1)) for r in rows
               if r["algo"] == algo and r["label"] in GPU_RATES]
        if pts:
            ax.scatter(*zip(*pts), color=c, label=algo, s=36)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Server CPU time per hash (ms, this machine)")
    ax.set_ylabel("Attacker $ per 10^9 guesses (median GPU rental)")
    ax.set_title("Password hashing: what the server pays vs what the attacker pays")
    ax.grid(True, which="major", alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def main(argv=None):
    import json
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--outdir", default="generated")
    a = ap.parse_args(argv)
    rows = load(a.csv)
    sys_path = pathlib.Path(a.csv).with_name(pathlib.Path(a.csv).stem + "_system.json")
    system = json.loads(sys_path.read_text()) if sys_path.exists() else None
    out = pathlib.Path(a.outdir)
    (out / "images").mkdir(parents=True, exist_ok=True)
    (out / "password_cost.md").write_text(build_report(rows, system))
    figure(rows, out / "images" / "password_cost.png")
    print(f"wrote {out / 'password_cost.md'} and {out / 'images' / 'password_cost.png'}")


if __name__ == "__main__":
    main()
