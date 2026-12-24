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
        "axes.titlesize": 9.5,
        "axes.labelsize": 8.5,
        "xtick.labelsize": 8.0,
        "ytick.labelsize": 8.0,
        "legend.fontsize": 7.8,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)


v4 = json.load(open(BASE / "summary.json"))

C_BLUE = "#0072B2"
C_GREEN = "#009E73"
C_ORANGE = "#E69F00"
C_VERM = "#D55E00"
C_PURPLE = "#CC79A7"


def save_fig(fig, stem):
    fig.savefig(OUT_PDF / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.06)
    fig.savefig(OUT_PNG / f"{stem}.png", dpi=200, bbox_inches="tight", pad_inches=0.06)
    plt.close(fig)


def make_fig5():
    pipelines = [
        "M0: Separate + Index\n(Multi-File Baseline)",
        "M1: Flat Merge\n(cyclonedx merge)",
        "M2: Native Hierarchical\n(--hierarchical)",
        "M3: Group-Prefixed\n(group = whl-<sha12>)",
        "M4: WheelSBOM-Fuse\n(Proposed Single-File)",
    ]
    cols = [
        "Draft7\nSchema\n(47)",
        "Unique\nbom-refs\n(47)",
        "Comp. Recov.\n(19 Div.)",
        "OSV API Attr.\n(8 Div.)",
        "OSV CLI Attr.\n(5 Div.)",
        "Syft Orig.\nRoots (162)",
    ]
    data = [
        [
            (1.0, "47/47\n100%"),
            (12 / 47, "12/47†\n25.5%"),
            (1.0, "19/19\n100%"),
            (1.0, "8/8\n100%"),
            (1.0, "5/5\n100%"),
            (1.0, "162/162\n100%"),
        ],
        [
            (1.0, "47/47\n100%"),
            (0.0, "0/47\n0%"),
            (0.0, "0/19\n0%"),
            (0.0, "0/8\n199 FP"),
            (0.0, "0/5\n11 FP"),
            (139 / 162, "139/162\n85.8%"),
        ],
        [
            (1 / 47, "1/47\n2.1%"),
            (0.0, "0/47\n0%"),
            (0.0, "0/19\n0%"),
            (0.0, "0/8\nUnattr."),
            (0.0, "0/5\nUnattr."),
            (131 / 162, "131/162\n80.9%"),
        ],
        [
            (1.0, "47/47\n100%"),
            (1.0, "47/47\n100%"),
            (1.0, "19/19\n100%"),
            (1.0, "8/8\n100%"),
            (1.0, "4/5‡\n+2 fix"),
            (33 / 162, "33/162\n20.4%"),
        ],
        [
            (1.0, "47/47\n100%"),
            (1.0, "47/47\n100%"),
            (1.0, "19/19\n100%"),
            (1.0, "8/8\n100%"),
            (1.0, "4/5‡\n+2 fix"),
            (1.0, "162/162\n100%"),
        ],
    ]
    cmap = LinearSegmentedColormap.from_list(
        "fid", ["#FADBD8", "#F9E79F", "#A9DFBF", "#52BE80"]
    )
    nrows, ncols = len(pipelines), len(cols)
    fig, ax = plt.subplots(figsize=(7.5, 3.45))

    for i in range(nrows):
        for j in range(ncols):
            sc, txt = data[i][j]
            rect = mpatches.Rectangle(
                (j, nrows - 1 - i),
                1,
                1,
                facecolor=cmap(sc),
                edgecolor="#FFFFFF",
                linewidth=1.8,
            )
            ax.add_patch(rect)
            tc = "#0B5345" if sc >= 0.99 else ("#7B241C" if sc <= 0.26 else "#7D6608")
            fw = "bold" if (i == 4 or sc <= 0.26) else "normal"
            ax.text(
                j + 0.5,
                nrows - 1 - i + 0.5,
                txt,
                ha="center",
                va="center",
                fontsize=7.6,
                fontweight=fw,
                color=tc,
                linespacing=1.18,
            )

    ax.plot([0, ncols], [nrows - 1, nrows - 1], color="#222222", linewidth=1.3)
    ax.add_patch(
        mpatches.Rectangle(
            (0.02, 0.02),
            ncols - 0.04,
            0.96,
            facecolor="none",
            edgecolor="#0E6251",
            linewidth=2.0,
        )
    )

    ax.set_xlim(0, ncols)
    ax.set_ylim(0, nrows)
    ax.set_xticks(np.arange(ncols) + 0.5)
    ax.set_xticklabels(cols, fontsize=7.9, fontweight="bold")
    ax.xaxis.tick_top()
    ax.set_yticks(np.arange(nrows) + 0.5)
    ax.set_yticklabels(pipelines[::-1], fontsize=7.9)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)

    ax.set_title(
        "Uniform Output-Only Fidelity Matrix Across 47 Multi-Platform Releases (M0–M4)",
        fontsize=9.3,
        fontweight="bold",
        pad=16,
    )
    ax.text(
        ncols / 2,
        -0.18,
        "†81/81 raw auditwheel docs inherit dup bom-refs.  ‡M3/M4 match 4/4 Rust CLI-div releases and recover +2 pillow advisories missed by raw M0 CLI.",
        ha="center",
        va="top",
        fontsize=7.0,
        color="#444444",
    )

    save_fig(fig, "fig5_pipeline_matrix")


def make_fig6():
    raw_kb = np.array([r["raw_bytes_unique"] / 1024.0 for r in v4["per_release"]])
    m4_kb = np.array([r["m4_bytes"] / 1024.0 for r in v4["per_release"]])
    mem_ms = np.array([r["mem_p50_us"] / 1000.0 for r in v4["per_release"]])
    e2e_ms = np.array([r["e2e_p50_us"] / 1000.0 for r in v4["per_release"]])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.5, 3.25))
    fig.subplots_adjust(wspace=0.28)

    ax1.scatter(
        raw_kb,
        mem_ms,
        s=36,
        color=C_BLUE,
        edgecolor="#222222",
        linewidth=0.5,
        label="In-memory fusion",
        zorder=4,
    )
    ax1.scatter(
        raw_kb,
        e2e_ms,
        s=38,
        marker="^",
        color=C_VERM,
        edgecolor="#222222",
        linewidth=0.5,
        label="End-to-end (parse + serialize)",
        zorder=4,
    )

    xs = np.linspace(0, 4000, 100)
    m_slope = np.sum(raw_kb * mem_ms) / np.sum(raw_kb**2)
    e_slope = np.sum(raw_kb * e2e_ms) / np.sum(raw_kb**2)
    ax1.plot(
        xs,
        m_slope * xs,
        "--",
        color=C_BLUE,
        linewidth=1.3,
        label=f"In-mem fit ({m_slope*1000:.1f} µs/KB)",
    )
    ax1.plot(
        xs,
        e_slope * xs,
        ":",
        color=C_VERM,
        linewidth=1.5,
        label=f"E2E fit ({e_slope*1000:.1f} µs/KB)",
    )

    ax1.annotate(
        "uv 0.14.0\n(3.87 MB, 61.7 ms)",
        xy=(3855, 61.3),
        xytext=(2480, 41),
        fontsize=7.2,
        color="#222222",
        arrowprops=dict(arrowstyle="->", color="#444444", lw=0.95),
    )
    ax1.set_xlabel("Aggregate Unique Raw SBOM Size (KB)", fontsize=8.3)
    ax1.set_ylabel("Single-Core Median Latency (ms)", fontsize=8.3)
    ax1.set_title(
        "(a) Core-0 Latency Scaling (47 Releases)",
        fontsize=8.8,
        fontweight="bold",
        pad=8,
    )
    ax1.legend(loc="upper left", frameon=True, fontsize=7.1)
    ax1.grid(linestyle="--", alpha=0.4)
    ax1.set_axisbelow(True)

    ax2.scatter(
        raw_kb,
        m4_kb,
        s=38,
        color=C_GREEN,
        edgecolor="#222222",
        linewidth=0.5,
        label="WheelSBOM-Fuse (M4)",
        zorder=4,
    )
    ax2.plot(
        [0, 4050],
        [0, 4050],
        "--",
        color=C_VERM,
        linewidth=1.4,
        label="1.0× Parity (Unique Raw Sum)",
    )
    ax2.annotate(
        "Megabyte Rust SBOMs:\n0.77×–0.87× (shrinks via\nclone & indent removal)",
        xy=(2330, 1870),
        xytext=(1920, 480),
        fontsize=7.1,
        color="#0E6251",
        arrowprops=dict(arrowstyle="->", color="#0E6251", lw=0.95),
    )
    ax2.set_xlabel("Sum of Unique Raw SBOM Files (KB)", fontsize=8.3)
    ax2.set_ylabel("Fused Single-File CycloneDX 1.5 (KB)", fontsize=8.3)
    ax2.set_title(
        "(b) Storage Overhead vs. Raw Sum", fontsize=8.8, fontweight="bold", pad=8
    )
    ax2.legend(loc="upper left", frameon=True, fontsize=7.3)
    ax2.grid(linestyle="--", alpha=0.4)
    ax2.set_axisbelow(True)

    save_fig(fig, "fig6_overhead_scaling")


make_fig5()
make_fig6()
