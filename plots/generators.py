import pathlib

BASE = pathlib.Path(__file__).resolve().parents[1] / "data"
OUT_PDF = OUT_PNG = S_PDF = PNG_DIR = BASE.parent / "output/figures"
OUT_PDF.mkdir(parents=True, exist_ok=True)
import json, pathlib
import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
from matplotlib.colors import LinearSegmentedColormap

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 8.5,
        "axes.titlesize": 9.3,
        "axes.labelsize": 8.3,
        "xtick.labelsize": 7.9,
        "ytick.labelsize": 7.9,
        "legend.fontsize": 7.5,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)


C_BLUE, C_GREEN, C_ORANGE, C_VERM, C_PURPLE = (
    "#0072B2",
    "#009E73",
    "#E69F00",
    "#D55E00",
    "#CC79A7",
)


def save_fig(fig, pdf_dir, stem):
    fig.savefig(pdf_dir / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.06)
    fig.savefig(PNG_DIR / f"{stem}.png", dpi=200, bbox_inches="tight", pad_inches=0.06)
    plt.close(fig)


def make_fig8():
    v4 = json.load(open(BASE / "summary.json"))
    man = json.load(open(BASE / "sboms_manifest.json"))
    man_by_pkg = {p["package"]: p for p in man["packages"]}

    ratios_by_fam = {
        "auditwheel\nonly (n=33)": [],
        "cargo-cdx\nonly (n=12)": [],
        "Multi-gen.\n(n=2)": [],
    }
    for r in v4["per_release"]:
        pkg = r["package"]
        gens = set()
        for pl, info in man_by_pkg[pkg]["platforms"].items():
            for t in info.get("tools", []):
                gens.add(t)
            for doc in info.get("docs", []):
                if pkg == "pillow" and doc["specVersion"] == "1.7":
                    gens.add("generate-sbom.py")
                elif pkg == "cryptography" and doc["inner_path"].endswith("/sbom.json"):
                    gens.add("custom-openssl")
        fam = (
            "Multi-gen.\n(n=2)"
            if len(gens) > 1
            else (
                "auditwheel\nonly (n=33)"
                if "auditwheel" in gens
                else "cargo-cdx\nonly (n=12)"
            )
        )
        ratios_by_fam[fam].append(r["m4_bytes"] / r["raw_bytes_unique"])

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(7.6, 3.5), gridspec_kw={"width_ratios": [1.18, 1.0]}
    )
    fig.subplots_adjust(wspace=0.34)

    fams = ["auditwheel\nonly (n=33)", "cargo-cdx\nonly (n=12)", "Multi-gen.\n(n=2)"]
    dup_pct = [100.0, 0.0, 100.0]
    dep_pct = [7 / 33 * 100, 10 / 12 * 100, 100.0]
    api_pct = [4 / 33 * 100, 4 / 12 * 100, 0.0]

    x = np.arange(len(fams))
    w = 0.24
    b1 = ax1.bar(
        x - 0.26,
        dup_pct,
        width=w,
        color=C_VERM,
        edgecolor="#222222",
        linewidth=0.6,
        label="Raw dup bom-ref",
    )
    b2 = ax1.bar(
        x,
        dep_pct,
        width=w,
        color=C_BLUE,
        edgecolor="#222222",
        linewidth=0.6,
        label="Dep. drift",
    )
    b3 = ax1.bar(
        x + 0.26,
        api_pct,
        width=w,
        color=C_ORANGE,
        edgecolor="#222222",
        linewidth=0.6,
        label="OSV API drift",
    )

    for bars in [b1, b2, b3]:
        for b in bars:
            h = b.get_height()
            ax1.text(
                b.get_x() + b.get_width() / 2,
                h + 2.2,
                f"{h:.0f}%",
                ha="center",
                va="bottom",
                fontsize=6.7,
                fontweight="bold",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(fams, fontsize=7.6)
    ax1.set_ylim(0, 128)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.set_ylabel("Share of Releases in Family (%)", fontsize=8.1)
    ax1.set_title(
        "(a) Hygiene & Drift by Generator Family",
        fontsize=8.7,
        fontweight="bold",
        pad=8,
    )
    ax1.legend(
        loc="upper center",
        ncol=3,
        frameon=True,
        fontsize=6.5,
        columnspacing=0.8,
        handletextpad=0.4,
        bbox_to_anchor=(0.5, 0.995),
    )
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.set_axisbelow(True)

    y = np.arange(len(fams))[::-1]
    colors = [C_BLUE, C_GREEN, C_PURPLE]
    ax2.axvline(1.0, color=C_VERM, linestyle="--", linewidth=1.3, label="1.0× Parity")
    rng = np.random.default_rng(42)
    for yi, fam, col in zip(y, fams, colors):
        vals = np.array(ratios_by_fam[fam])
        jitter = rng.uniform(-0.14, 0.14, size=len(vals))
        ax2.scatter(
            vals,
            yi + jitter,
            s=26,
            color=col,
            alpha=0.75,
            edgecolor="#222222",
            linewidth=0.4,
            zorder=3,
        )
        med = float(np.median(vals))
        ax2.plot(
            [med, med], [yi - 0.28, yi + 0.28], color="#111111", linewidth=2.2, zorder=5
        )
        ax2.text(
            med,
            yi + 0.34,
            f"med {med:.3f}×",
            ha="center",
            va="bottom",
            fontsize=7.0,
            fontweight="bold",
            color="#111111",
        )

    ax2.set_yticks(y)
    ax2.set_yticklabels(fams, fontsize=7.6)
    ax2.set_xlim(0.70, 1.28)
    ax2.set_ylim(-0.55, 2.75)
    ax2.set_xlabel("M4 Fused / Unique Raw Size Ratio", fontsize=8.1)
    ax2.set_title(
        "(b) Two-Regime Storage Ratio", fontsize=8.7, fontweight="bold", pad=8
    )
    ax2.legend(loc="lower left", frameon=True, fontsize=7.1)
    ax2.grid(axis="x", linestyle="--", alpha=0.4)
    ax2.set_axisbelow(True)

    save_fig(fig, S_PDF, "fig8_generator_regimes")


make_fig8()
