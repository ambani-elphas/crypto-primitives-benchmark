#!/usr/bin/env python3
"""Turn benchmark CSVs into every figure, table and quoted number used in the report.

Inputs  (same folder): results_run{1,2,3}.csv, results_noaesni_run{1,2,3}.csv,
                       mask_probe.csv, lazy_keygen_probe.csv, results_run1_system.json
Outputs (report/):     images/fig_throughput.pdf, images/fig_hwaccel.pdf, tab_spread.tex, tab_sweep.tex,
                       tab_throughput.tex, tab_masks.tex, tab_sig.tex, numbers.tex

Re-run after collecting data on a new machine, then recompile the report:
    python make_report_assets.py && cd report && pdflatex final-report && bibtex final-report && pdflatex final-report && pdflatex final-report
"""
import glob, json, os, sys
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

OUT = "generated"
os.makedirs(f"{OUT}/images", exist_ok=True)
MiB = 1 << 20
KEY = ["backend", "category", "primitive", "op", "payload_bytes"]


def merge(files):
    """Median of per-run medians; q1/q3 hold the lowest/highest per-run median (repeatability)."""
    df = pd.concat([pd.read_csv(f).assign(run=i) for i, f in enumerate(files)])
    df["payload_bytes"] = df["payload_bytes"].fillna(-1)
    g = df.groupby(KEY, dropna=False)
    out = g.agg(n_runs=("run", "nunique"), median_ms=("median_ms", "median"),
                lo_ms=("median_ms", "min"), hi_ms=("median_ms", "max"),
                output_bytes=("output_bytes", "first")).reset_index()
    out["spread_pct"] = 100 * (out.hi_ms - out.lo_ms) / out.median_ms
    return out


def thr(row_ms, payload):            # MiB/s from ms per call
    return (payload / MiB) / (row_ms / 1e3)


def sig(x, n=3):
    """Format with n significant figures without scientific notation."""
    s = f"{x:.{n}g}"
    if "e" in s:
        s = f"{x:.0f}"
    return s


def ratio(x):
    return f"{x:.1f}" if x < 10 else f"{x:.0f}"


default = merge(sorted(glob.glob("results_run[0-9].csv")))
masked = merge(sorted(glob.glob("results_noaesni_run[0-9].csv")))
probe = pd.read_csv("mask_probe.csv")
sysinfo = json.load(open("results_run1_system.json"))
assert default.n_runs.min() >= 3 and masked.n_runs.min() >= 3, "need >= 3 replicate runs of each configuration"


def get(df, backend, prim, op, payload=None):
    q = (df.backend == backend) & (df.primitive == prim) & (df.op == op)
    if payload is not None:
        q &= df.payload_bytes == payload
    r = df[q]
    assert len(r) == 1, (backend, prim, op, payload, len(r))
    return r.iloc[0]


# ------------------------------------------------------------------ palette / style
COL = {"AES-128-GCM": "#0072B2", "AES-256-GCM": "#56B4E9", "ChaCha20-Poly1305": "#E69F00",
       "SHA-256": "#009E73", "SHA3-256": "#CC79A7"}
MK = {"AES-128-GCM": "o", "AES-256-GCM": "s", "ChaCha20-Poly1305": "^", "SHA-256": "D", "SHA3-256": "v"}
SHORT = {"AES-128-GCM": "AES-128", "AES-256-GCM": "AES-256", "ChaCha20-Poly1305": "ChaCha20",
         "SHA-256": "SHA-256", "SHA3-256": "SHA3-256"}
plt.rcParams.update({"font.size": 7, "axes.grid": True, "grid.alpha": 0.25, "axes.spines.top": False,
                     "axes.spines.right": False, "pdf.fonttype": 42})
W, H = 3.3, 2.15
ONE = 1 << 20

# ------------------------------------------------------------------ Fig 1: throughput vs payload
d = default[(default.backend == "cryptography") & default.op.isin(["encrypt", "digest"])]
fig, ax = plt.subplots(figsize=(W, H))
for prim in COL:
    g = d[d.primitive == prim].sort_values("payload_bytes")
    x = g.payload_bytes.values
    ax.fill_between(x, [thr(v, p) for v, p in zip(g.hi_ms, x)], [thr(v, p) for v, p in zip(g.lo_ms, x)],
                    color=COL[prim], alpha=0.18, lw=0)
    ax.plot(x, [thr(v, p) for v, p in zip(g.median_ms, x)], marker=MK[prim], ms=3, lw=1, color=COL[prim],
            label=SHORT[prim])
ax.set_xscale("log", base=2); ax.set_yscale("log")
ticks = [64, 1024, 1 << 14, 1 << 18, 1 << 20, 1 << 24]
ax.set_xticks(ticks); ax.set_xticklabels(["64", "1K", "16K", "256K", "1M", "16M"])
ax.set_xlabel("Payload size (bytes; K = KiB, M = MiB)")
ax.set_ylabel("Throughput (MiB/s)")
ax.legend(fontsize=5.5, ncol=2, frameon=False, loc="lower right")
fig.tight_layout(pad=0.3); fig.savefig(f"{OUT}/images/fig_throughput.pdf"); plt.close(fig)

# ------------------------------------------------------------------ Fig 2: hardware features on/off at 1 MiB
prims = list(COL)
fig, ax = plt.subplots(figsize=(W, H))
w = 0.38
for i, (df, lab, colr, hatch) in enumerate([(default, "default CPU features", "#0072B2", ""),
                                            (masked, "AES-NI + PCLMULQDQ masked", "#D55E00", "///")]):
    vals, lo, hi = [], [], []
    for p in prims:
        op = "digest" if p.startswith("SHA") else "encrypt"
        r = get(df, "cryptography", p, op, ONE)
        vals.append(thr(r.median_ms, ONE)); lo.append(thr(r.hi_ms, ONE)); hi.append(thr(r.lo_ms, ONE))
    xs = [k + (i - 0.5) * w for k in range(len(prims))]
    ax.bar(xs, vals, w, color=colr, hatch=hatch, edgecolor="white" if not hatch else "#7a3300", lw=0.4, label=lab,
           yerr=[[v - l for v, l in zip(vals, lo)], [h - v for v, h in zip(vals, hi)]],
           error_kw=dict(lw=0.6, capsize=1.5))
ax.set_yscale("log"); ax.set_xticks(range(len(prims))); ax.set_xticklabels([SHORT[p] for p in prims])
ax.set_ylabel("Throughput at 1 MiB (MiB/s)")
ax.legend(fontsize=5.5, frameon=False, loc="upper right")
ax.set_ylim(100, 3.5e4)
fig.tight_layout(pad=0.3); fig.savefig(f"{OUT}/images/fig_hwaccel.pdf"); plt.close(fig)

# ------------------------------------------------------------------ Table 1: library comparison at 1 MiB
rows = []
for p in prims:
    op = "digest" if p.startswith("SHA") else "encrypt"
    a = thr(get(default, "cryptography", p, op, ONE).median_ms, ONE)
    b = thr(get(default, "pycryptodome", p, op, ONE).median_ms, ONE)
    rows.append((p, a, b, a / b))
with open(f"{OUT}/tab_throughput.tex", "w") as f:
    f.write("\\begin{tabular}{lrrr}\n\\toprule\nPrimitive & OpenSSL-backed & PyCryptodome & Ratio\\\\\n\\midrule\n")
    for p, a, b, r in rows:
        f.write(f"{p} & {a:,.0f} & {b:,.0f} & {ratio(r)}$\\times$\\\\\n".replace(",", "\\,"))
    f.write("\\bottomrule\n\\end{tabular}\n")
LIB = {p: r for p, _, _, r in rows}

# ------------------------------------------------------------------ Table 2: feature-mask probe
order = ["default", "no-AESNI", "no-PCLMUL", "no-AESNI+PCLMUL", "no-SHA-NI"]
label = {"default": "None (default)", "no-AESNI": "AES-NI", "no-PCLMUL": "PCLMULQDQ",
         "no-AESNI+PCLMUL": "AES-NI + PCLMULQDQ", "no-SHA-NI": "SHA extensions"}
pm = probe.groupby("config")[["aes128", "chacha", "sha256"]].median()
assert (probe.groupby("config").size() >= 3).all(), "mask probe needs >= 3 replicates per config"
with open(f"{OUT}/tab_masks.tex", "w") as f:
    f.write("\\begin{tabular}{lrrr}\n\\toprule\nFeature masked & AES-128 & ChaCha20 & SHA-256\\\\\n\\midrule\n")
    for c in order:
        r = pm.loc[c]
        f.write(f"{label[c]} & {r.aes128:,.0f} & {r.chacha:,.0f} & {r.sha256:,.0f}\\\\\n".replace(",", "\\,"))
    f.write("\\bottomrule\n\\end{tabular}\n")

# ------------------------------------------------------------------ Table 3: signatures at equal strength (+ library ratio)
SIGROWS = [("RSA-2048-PSS", "RSA-2048", "112"), ("ECDSA-P256", "ECDSA P-256", "128"),
           ("RSA-3072-PSS", "RSA-3072", "128"), ("RSA-4096-PSS", "RSA-4096", "$>$128"),
           ("ECDSA-P384", "ECDSA P-384", "192")]
S = {}
with open(f"{OUT}/tab_sig.tex", "w") as f:
    f.write("\\begin{tabular}{llrrrrrr}\n\\toprule\n"
            "Scheme & Strength & Keygen & Sign & Verify & Sig & \\multicolumn{2}{c}{PyCryptodome$/$OpenSSL}\\\\\n"
            " & (bits) & (ms) & (ms) & (ms) & (B) & Sign & Verify\\\\\n\\midrule\n")
    for key, nm, bits in SIGROWS:
        kg, sg, vf = (get(default, "cryptography", key, o) for o in ("keygen", "sign", "verify"))
        psg, pvf = (get(default, "pycryptodome", key, o) for o in ("sign", "verify"))
        S[key] = dict(kg=kg.median_ms, sg=sg.median_ms, vf=vf.median_ms, sz=sg.output_bytes,
                      sp_sg=sg.spread_pct, sp_vf=vf.spread_pct, sp_kg=kg.spread_pct)
        f.write(f"{nm} & {bits} & {sig(kg.median_ms)} & {sig(sg.median_ms)} & {sig(vf.median_ms)} & "
                f"{int(sg.output_bytes)} & {ratio(psg.median_ms / sg.median_ms)}$\\times$ & "
                f"{ratio(pvf.median_ms / vf.median_ms)}$\\times$\\\\\n")
    f.write("\\bottomrule\n\\end{tabular}\n")

# ------------------------------------------------------------------ Table 4: run-to-run spread by operation group
cr = default[default.backend == "cryptography"]
groups = [("AEAD encrypt/decrypt", cr[cr.category == "symmetric"]), ("Hash digest", cr[cr.category == "hash"]),
          ("Sign", cr[cr.op == "sign"]), ("Verify", cr[cr.op == "verify"]), ("Key generation", cr[cr.op == "keygen"])]
with open(f"{OUT}/tab_spread.tex", "w") as f:
    f.write("\\begin{tabular}{lrrrr}\n\\toprule\nOperation group & $n$ & Median & 90th pct. & Max\\\\\n\\midrule\n")
    for nm, g in groups:
        f.write(f"{nm} & {len(g)} & {g.spread_pct.median():.0f}\\% & {g.spread_pct.quantile(0.9):.0f}\\% & {g.spread_pct.max():.0f}\\%\\\\\n")
    f.write("\\bottomrule\n\\end{tabular}\n")
SPG = {nm: g for nm, g in groups}

# ------------------------------------------------------------------ Appendix table: full payload sweep, both libraries
SZ = [64, 1 << 10, 1 << 14, 1 << 18, 1 << 20, 1 << 24]
with open(f"{OUT}/tab_sweep.tex", "w") as f:
    f.write("\\begin{tabular}{llrrrrrr}\n\\toprule\nLibrary & Primitive & 64 B & 1 KiB & 16 KiB & 256 KiB & 1 MiB & 16 MiB\\\\\n\\midrule\n")
    for be, bl in (("cryptography", "OpenSSL-backed"), ("pycryptodome", "PyCryptodome")):
        for p in prims:
            vals = [tp(default, be, p, z) if False else thr(get(default, be, p, "digest" if p.startswith("SHA") else "encrypt", z).median_ms, z) for z in SZ]
            f.write(f"{bl} & {p} & " + " & ".join(f"{v:,.0f}".replace(",", "\\,") for v in vals) + "\\\\\n")
        if be == "cryptography":
            f.write("\\midrule\n")
    f.write("\\bottomrule\n\\end{tabular}\n")

# ------------------------------------------------------------------ numbers.tex (macros quoted in the text)
def tp(df, backend, p, payload=ONE):
    op = "digest" if p.startswith("SHA") else "encrypt"
    return thr(get(df, backend, p, op, payload).median_ms, payload)


def tp_pay(p, payload):
    return tp(default, "cryptography", p, payload)


nonkg = default[(default.op != "keygen") & (default.backend == "cryptography")]
kg = default[(default.op == "keygen")]
M = {}
M["SysCPU"] = sysinfo["cpu"].replace("Intel(R) Xeon(R) Processor @ ", "Intel Xeon @~").replace("(R)", "")
M["SysVCPU"] = str(sysinfo["logical_cpus"])
M["SysPython"] = sysinfo["python"]
M["SysCrypto"] = sysinfo["cryptography"]
M["SysPC"] = sysinfo["pycryptodome"]
M["SysOpenSSL"] = " ".join(sysinfo["openssl"].split()[:2])
M["NRuns"] = str(int(default.n_runs.min()))
M["AESvsChaCha"] = ratio(tp(default, "cryptography", "AES-128-GCM") / tp(default, "cryptography", "ChaCha20-Poly1305"))
M["ShaVsShaThree"] = ratio(tp(default, "cryptography", "SHA-256") / tp(default, "cryptography", "SHA3-256"))
M["LibAES"] = ratio(LIB["AES-128-GCM"]); M["LibChaCha"] = ratio(LIB["ChaCha20-Poly1305"])
M["LibShaTwo"] = ratio(LIB["SHA-256"]); M["LibShaThree"] = ratio(LIB["SHA3-256"])
ecp = lambda k, b="cryptography": get(default, b, k, "sign").median_ms
M["LibECSign"] = ratio(ecp("ECDSA-P256", "pycryptodome") / ecp("ECDSA-P256"))
M["LibECVerify"] = ratio(get(default, "pycryptodome", "ECDSA-P256", "verify").median_ms /
                         get(default, "cryptography", "ECDSA-P256", "verify").median_ms)
M["LibRSAsign"] = ratio(ecp("RSA-2048-PSS", "pycryptodome") / ecp("RSA-2048-PSS"))
M["LibRSAverify"] = ratio(get(default, "pycryptodome", "RSA-2048-PSS", "verify").median_ms /
                          get(default, "cryptography", "RSA-2048-PSS", "verify").median_ms)
P, R3, R2, R4, P4 = (S[k] for k in ("ECDSA-P256", "RSA-3072-PSS", "RSA-2048-PSS", "RSA-4096-PSS", "ECDSA-P384"))
sub = default[default.payload_bytes.isin([-1, ONE])]
piv = sub.pivot_table(index=["primitive", "op", "payload_bytes"], columns="backend", values="median_ms").dropna()
M["LibMax"] = ratio((piv.pycryptodome / piv.cryptography).max())
M["PCAES"] = f"{tp(default, 'pycryptodome', 'AES-128-GCM'):,.0f}".replace(",", "\\,")
M["SignPvR"] = ratio(R3["sg"] / P["sg"]); M["VerifyRvP"] = ratio(P["vf"] / R3["vf"])
M["SizeRvP"] = ratio(R3["sz"] / P["sz"]); M["KeygenRvP"] = f"{float(f'{R3[chr(107)+chr(103)] / P[chr(107)+chr(103)]:.2g}'):,.0f}".replace(",", "\\,")
M["SignPvRtwo"] = ratio(R2["sg"] / P["sg"])
M["RSAcostSign"] = ratio(R4["sg"] / R2["sg"]); M["RSAthreeSign"] = ratio(R3["sg"] / R2["sg"])
M["ECcostSign"] = ratio(P4["sg"] / P["sg"]); M["ECcostVerify"] = ratio(P4["vf"] / P["vf"])
M["AESNIdrop"] = ratio(tp(default, "cryptography", "AES-128-GCM") / tp(masked, "cryptography", "AES-128-GCM"))
M["ChaChaMasked"] = f"{tp(masked, 'cryptography', 'ChaCha20-Poly1305'):.0f}"
M["ChaChaVsAESmasked"] = ratio(tp(masked, "cryptography", "ChaCha20-Poly1305") / tp(masked, "cryptography", "AES-128-GCM"))
M["ChaChaDrop"] = ratio(tp(default, "cryptography", "ChaCha20-Poly1305") / tp(masked, "cryptography", "ChaCha20-Poly1305"))
M["ShaMaskedDrop"] = ratio(tp(default, "cryptography", "SHA-256") / tp(masked, "cryptography", "SHA-256"))
M["ShaVsShaThreeMasked"] = ratio(tp(masked, "cryptography", "SHA3-256") / tp(masked, "cryptography", "SHA-256"))
M["ShaNIdrop"] = ratio(pm.loc["default"].sha256 / pm.loc["no-SHA-NI"].sha256)
M["AESmaskedMiB"] = f"{tp(masked, 'cryptography', 'AES-128-GCM'):.0f}"
M["SpreadMed"] = f"{nonkg.spread_pct.median():.0f}"
M["SpreadPninety"] = f"{nonkg.spread_pct.quantile(0.9):.0f}"
M["SpreadMax"] = f"{nonkg.spread_pct.max():.0f}"
M["SpreadKeygenRSAfour"] = f"{R4['sp_kg']:.0f}"
M["SpreadSignRSAthree"] = f"{R3['sp_sg']:.0f}"
M["SpreadSignP"] = f"{P['sp_sg']:.0f}"
a, b = tp(default, "cryptography", "AES-128-GCM"), tp(default, "cryptography", "AES-256-GCM")
M["AESkeyGap"] = f"{100 * (a / b - 1):.0f}"
sp = get(default, "cryptography", "AES-128-GCM", "encrypt", ONE).spread_pct
M["SpreadAESone"] = f"{sp:.0f}"
# AES-128 vs AES-256 across all payload sizes: how many sizes does 128 win outside of replicate spread?
cnt = 0
for pay in sorted(default[default.payload_bytes > 0].payload_bytes.unique()):
    r1 = get(default, "cryptography", "AES-128-GCM", "encrypt", pay); r2 = get(default, "cryptography", "AES-256-GCM", "encrypt", pay)
    if r1.hi_ms < r2.lo_ms:          # 128's slowest run still faster than 256's fastest run
        cnt += 1
M["AESsep"] = str(cnt)
M["SmallAES"] = f"{tp_pay('AES-128-GCM', 64):.0f}"
M["SmallAESus"] = f"{get(default, 'cryptography', 'AES-128-GCM', 'encrypt', 64).median_ms * 1e3:.2f}"
peak = {p: max(tp_pay(p, s) for s in [1 << 14, 1 << 18, 1 << 20, 1 << 24]) for p in COL}
M["AESPeak"] = f"{peak['AES-128-GCM']:,.0f}".replace(",", "\\,")
M["AESBig"] = f"{tp_pay('AES-128-GCM', 1 << 24):,.0f}".replace(",", "\\,")
M["AESMid"] = f"{tp_pay('AES-128-GCM', 1 << 18):,.0f}".replace(",", "\\,")
M["AESBigDrop"] = f"{100 * (1 - tp_pay('AES-128-GCM', 1 << 24) / tp_pay('AES-128-GCM', 1 << 18)):.0f}"
M["ShaThreeFlat"] = f"{tp_pay('SHA3-256', 1 << 14):.0f}--{tp_pay('SHA3-256', 1 << 24):.0f}"
M["AEADtag"] = str(int(get(default, "cryptography", "AES-128-GCM", "encrypt", ONE).output_bytes))
M["PCsizeP"] = str(int(get(default, "pycryptodome", "ECDSA-P256", "sign").output_bytes))
M["PCsizePfour"] = str(int(get(default, "pycryptodome", "ECDSA-P384", "sign").output_bytes))
M["DERsizeP"] = str(int(P["sz"])); M["DERsizePfour"] = str(int(P4["sz"]))
M["KeygenRSAtwo"] = sig(R2["kg"]); M["KeygenRSAfour"] = sig(R4["kg"])
M["NSampleDigest"] = "30"


dec = []
for p_ in ("AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"):
    dec.append(get(default, "cryptography", p_, "encrypt", ONE).median_ms / get(default, "cryptography", p_, "decrypt", ONE).median_ms)
M["DecEncLo"] = f"{min(dec):.2f}"; M["DecEncHi"] = f"{max(dec):.2f}"
M["NMeas"] = str(len(default))
M["NSigRows"] = str(len(SIGROWS))
lazy = pd.read_csv("lazy_keygen_probe.csv").set_index("curve")
M["LazyPtwo"] = ratio(lazy.loc["P-256"].understated_x); M["LazyPthree"] = ratio(lazy.loc["P-384"].understated_x)
for nm, key in (("Aead", "AEAD encrypt/decrypt"), ("Hash", "Hash digest"), ("SignG", "Sign"), ("VerG", "Verify"), ("KeyG", "Key generation")):
    M[f"SpMed{nm}"] = f"{SPG[key].spread_pct.median():.0f}"; M[f"SpMax{nm}"] = f"{SPG[key].spread_pct.max():.0f}"


# per-run ratios (same-run numerator and denominator) so headline ratios can be quoted with their run-to-run range
RUNF = sorted(glob.glob("results_run[0-9].csv"))
def per_run(prim, op):
    out = []
    for f_ in RUNF:
        d_ = pd.read_csv(f_)
        r_ = d_[(d_.backend == "cryptography") & (d_.primitive == prim) & (d_.op == op) & d_.payload_bytes.isna()]
        out.append(float(r_.median_ms.iloc[0]))
    return out
sg_r, sg_p = per_run("RSA-3072-PSS", "sign"), per_run("ECDSA-P256", "sign")
vf_r, vf_p = per_run("RSA-3072-PSS", "verify"), per_run("ECDSA-P256", "verify")
SIGN_RUN = [a / b for a, b in zip(sg_r, sg_p)]; VER_RUN = [b / a for a, b in zip(vf_r, vf_p)]
M["SignPvRLo"] = ratio(min(SIGN_RUN)); M["SignPvRHi"] = ratio(max(SIGN_RUN))
M["VerifyRvPLo"] = ratio(min(VER_RUN)); M["VerifyRvPHi"] = ratio(max(VER_RUN))
M["VerifyRunsWin"] = str(sum(x > 1 for x in VER_RUN))
M["SpreadVerifyP"] = f"{S['ECDSA-P256']['sp_vf']:.0f}"; M["SpreadVerifyR"] = f"{S['RSA-3072-PSS']['sp_vf']:.0f}"


# ------------------------------------------------------------------ Fig: signature latency
import numpy as np
schemes=[("RSA-2048-PSS","RSA-2048 (112)"),("ECDSA-P256","P-256 (128)"),("RSA-3072-PSS","RSA-3072 (128)"),
         ("RSA-4096-PSS","RSA-4096 (>128)"),("ECDSA-P384","P-384 (192)")]
fig, axs = plt.subplots(1, 2, figsize=(3.35, 2.1), sharey=True)
for ax, op, ttl in zip(axs, ["sign", "verify"], ["Sign", "Verify"]):
    meds=[];los=[];his=[]
    for p,_ in schemes:
        r=get(default,"cryptography",p,op); meds.append(r.median_ms*1000); los.append(r.lo_ms*1000); his.append(r.hi_ms*1000)
    meds=np.array(meds);los=np.array(los);his=np.array(his)
    y=np.arange(len(schemes))
    cols=["#0072B2" if "RSA" in p else "#E69F00" for p,_ in schemes]
    ax.barh(y,meds,color=cols,xerr=[meds-los,his-meds],error_kw=dict(lw=0.7,capsize=1.5))
    ax.set_xscale("log"); ax.set_title(ttl+" (\u00b5s)",fontsize=7); ax.tick_params(labelsize=6)
    ax.set_yticks(y); ax.set_yticklabels([l for _,l in schemes],fontsize=6); ax.invert_yaxis()
    ax.grid(axis="x",lw=0.3,alpha=0.5)
fig.tight_layout(pad=0.3); fig.savefig(f"{OUT}/images/fig_sig.pdf"); plt.close(fig)

with open(f"{OUT}/numbers.tex", "w") as f:
    f.write("% AUTO-GENERATED by make_report_assets.py -- do not edit by hand\n")
    for k, v in M.items():
        f.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
print(f"wrote {len(M)} macros, 3 tables, 2 figures to {OUT}/")
for k in ("AESvsChaCha", "ShaVsShaThree", "SignPvR", "VerifyRvP", "SizeRvP", "KeygenRvP", "AESNIdrop", "ChaChaMasked",
          "SpreadMed", "SpreadPninety", "SpreadMax", "AESsep", "AESkeyGap", "AESBigDrop"):
    print(f"  {k:18s} {M[k]}")
