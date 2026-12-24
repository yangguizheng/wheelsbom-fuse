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


OUT_PDF.mkdir(parents=True, exist_ok=True)
OUT_PNG.mkdir(parents=True, exist_ok=True)

v4 = json.load(open(BASE / "summary.json"))
deep = json.load(open(BASE / "analysis.json"))

C_BLUE = "#0072B2"
C_SKY = "#56B4E9"
C_GREEN = "#009E73"
C_ORANGE = "#E69F00"
C_VERM = "#D55E00"
C_PURPLE = "#CC79A7"
C_GRAY = "#7F8C8D"
C_LIGHT = "#F4F6F7"


def save_fig(fig, stem):
    fig.savefig(OUT_PDF / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.06)
    fig.savefig(OUT_PNG / f"{stem}.png", dpi=200, bbox_inches="tight", pad_inches=0.06)
    plt.close(fig)


def make_fig2():
    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(7.5, 3.2), gridspec_kw={"width_ratios": [1.35, 1.0]}
    )
    fig.subplots_adjust(wspace=0.36)

    plats = [
        "musl\nx86_64",
        "musl\naarch64",
        "many\nx86_64",
        "many\naarch64",
        "macOS\narm64",
        "Win\namd64",
    ]
    pcts = [
        41 / 42 * 100,
        39 / 40 * 100,
        26 / 48 * 100,
        26 / 48 * 100,
        14 / 48 * 100,
        14 / 48 * 100,
    ]
    fracs = ["41/42", "39/40", "26/48", "26/48", "14/48", "14/48"]
    cols = [C_BLUE, C_BLUE, C_ORANGE, C_ORANGE, C_VERM, C_VERM]

    x = np.arange(len(plats))
    bars = ax1.bar(x, pcts, width=0.58, color=cols, edgecolor="#222222", linewidth=0.7)
    ax1.set_xticks(x)
    ax1.set_xticklabels(plats, fontsize=7.8)
    ax1.set_ylabel("Adopters with SBOM (%)", fontsize=8.3)
    ax1.set_ylim(0, 118)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.set_axisbelow(True)
    ax1.set_title(
        "(a) Coverage Across 6 Platform Slots (48 Adopters)",
        fontsize=8.8,
        fontweight="bold",
        pad=8,
    )

    for b, pct, fr in zip(bars, pcts, fracs):
        ax1.text(
            b.get_x() + b.get_width() / 2,
            pct + 2.5,
            f"{pct:.1f}%\n({fr})",
            ha="center",
            va="bottom",
            fontsize=7.1,
            fontweight="bold",
            color="#222222",
        )

    gens = [
        "auditwheel\n(Linux C/C++/F)",
        "cargo-cyclonedx\n(Cross-OS Rust)",
        "generate-sbom.py\n(Pillow custom)",
        "custom OpenSSL\n(cryptography)",
    ]
    vals = [82, 75, 6, 6]
    gcols = [C_BLUE, C_GREEN, C_ORANGE, C_PURPLE]
    y = np.arange(len(gens))[::-1]
    hbars = ax2.barh(
        y, vals, height=0.56, color=gcols, edgecolor="#222222", linewidth=0.7
    )
    ax2.set_yticks(y)
    ax2.set_yticklabels(gens, fontsize=7.6)
    ax2.set_xlabel("Unique SBOM-Bearing Wheels", fontsize=8.3)
    ax2.set_xlim(0, 104)
    ax2.grid(axis="x", linestyle="--", alpha=0.4)
    ax2.set_axisbelow(True)
    ax2.set_title(
        "(b) SBOM Generators (157 Wheels)", fontsize=8.8, fontweight="bold", pad=8
    )

    for b, v in zip(hbars, vals):
        ax2.text(
            v + 2.0,
            b.get_y() + b.get_height() / 2,
            f"{v}",
            ha="left",
            va="center",
            fontsize=8.0,
            fontweight="bold",
            color="#222222",
        )

    save_fig(fig, "fig2_platform_coverage")


def make_fig3():
    rows = [
        (
            "psycopg2-binary 2.9.13",
            [(0, 0), (57, 0), (0, 0), (0, 0), None, None],
            "0/57 Blind\n(AlmaLinux)",
        ),
        (
            "uv 0.14.0",
            [(29, 29), (29, 29), (29, 29), (29, 29), (26, 26), (26, 26)],
            "26–29 OK\n(OS D-Bus)",
        ),
        (
            "maturin 1.16.0",
            [(24, 24), (24, 24), (24, 24), (24, 24), (24, 24), (23, 23)],
            "23–24 OK\n(Unix rustix)",
        ),
        (
            "safetensors 0.8.0",
            [(9, 9), (9, 9), (9, 9), (9, 9), (9, 9), (8, 8)],
            "8–9 OK\n(Unix rustix)",
        ),
        (
            "ruff 0.17.8",
            [(7, 7), (7, 7), (7, 7), (7, 7), (7, 7), (6, 6)],
            "6–7 OK\n(Unix rustix)",
        ),
        (
            "scipy 1.18.1",
            [(6, 0), (6, 0), (0, 0), (0, 0), None, None],
            "0/6 Blind\n(AlmaLinux)",
        ),
        (
            "scs 3.4.0",
            [(4, 0), (4, 0), (0, 0), None, None, None],
            "0/4 Blind\n(AlmaLinux)",
        ),
        (
            "psycopg-binary 3.3.10",
            [(0, 0), (1, 0), (0, 0), (0, 0), None, None],
            "0/1 Blind\n(AlmaLinux)",
        ),
        (
            "pillow 13.0.0*",
            [(1, 1), (1, 1), (1, 1), (1, 1), (1, 0), (1, 0)],
            "Mac/Win 0/1\n(meta.comp)",
        ),
    ]
    col_labels = [
        "manylinux\nx86_64",
        "manylinux\naarch64",
        "musllinux\nx86_64",
        "musllinux\naarch64",
        "macOS\narm64",
        "Windows\namd64",
    ]

    nrows, ncols = len(rows), len(col_labels)
    fig, ax = plt.subplots(figsize=(7.5, 4.15))

    cmap = LinearSegmentedColormap.from_list(
        "osv_heat", ["#F7FAF8", "#FDEBD0", "#F5B041", "#D35400", "#A93226"]
    )

    for i, (pkg, cells, note) in enumerate(rows):
        for j, val in enumerate(cells):
            if val is None:
                fc = "#ECEFF1"
                txt = "No SBOM"
                tc = "#7F8C8D"
                fw = "normal"
                fs = 7.0
            else:
                api_n, cli_n = val
                norm_v = np.log1p(api_n) / np.log1p(57.0)
                fc = cmap(norm_v)
                if api_n == 0:
                    txt = "0"
                    tc = "#1E8449"
                    fw = "normal"
                    fs = 8.2
                elif cli_n < api_n:
                    txt = f"{api_n}\n(CLI: {cli_n})"
                    tc = "#FFFFFF" if norm_v > 0.58 else "#7B241C"
                    fw = "bold"
                    fs = 7.3
                else:
                    txt = f"{api_n}"
                    tc = "#FFFFFF" if norm_v > 0.62 else "#111111"
                    fw = "bold"
                    fs = 8.2
            rect = mpatches.Rectangle(
                (j, nrows - 1 - i),
                1,
                1,
                facecolor=fc,
                edgecolor="#FFFFFF",
                linewidth=1.6,
            )
            ax.add_patch(rect)
            if val is not None and val[1] < val[0]:
                inner = mpatches.Rectangle(
                    (j + 0.04, nrows - 1 - i + 0.04),
                    0.92,
                    0.92,
                    facecolor="none",
                    edgecolor="#922B21",
                    linewidth=1.3,
                    linestyle="--",
                )
                ax.add_patch(inner)
            ax.text(
                j + 0.5,
                nrows - 1 - i + 0.5,
                txt,
                ha="center",
                va="center",
                fontsize=fs,
                fontweight=fw,
                color=tc,
            )

        is_blind = ("Blind" in note) or ("Mac/Win" in note)
        bfc = "#FDEDEC" if is_blind else "#E8F8F5"
        bec = "#C0392B" if is_blind else "#117A65"
        btc = "#922B21" if is_blind else "#0E6251"
        badge = FancyBboxPatch(
            (6.16, nrows - 1 - i + 0.12),
            1.38,
            0.76,
            boxstyle="round,pad=0.04,rounding_size=0.12",
            facecolor=bfc,
            edgecolor=bec,
            linewidth=0.8,
        )
        ax.add_patch(badge)
        ax.text(
            6.85,
            nrows - 1 - i + 0.5,
            note,
            ha="center",
            va="center",
            fontsize=6.9,
            fontweight="bold",
            color=btc,
            linespacing=1.15,
        )

    ax.plot([0, 7.56], [1.0, 1.0], color="#222222", linewidth=1.3)

    ax.set_xlim(0, 7.62)
    ax.set_ylim(0, nrows)
    ax.set_xticks(np.arange(ncols) + 0.5)
    ax.set_xticklabels(col_labels, fontsize=7.9)
    ax.set_yticks(np.arange(nrows) + 0.5)
    ax.set_yticklabels([r[0] for r in rows][::-1], fontsize=8.0)
    ax.tick_params(length=0)
    ax.text(
        6.85,
        -0.35,
        "osv-scanner\nv2.8.1 Status",
        ha="center",
        va="top",
        fontsize=7.8,
        fontweight="bold",
        color="#222222",
    )
    ax.set_title(
        "Cross-Platform OSV.dev Advisory Matrix & osv-scanner v2.8.1 Blind Spots",
        fontsize=9.4,
        fontweight="bold",
        pad=10,
    )
    for sp in ax.spines.values():
        sp.set_visible(False)

    ax.text(
        3.8,
        -1.15,
        "Cell values show OSV.dev PURL API advisory counts; dashed red cells indicate osv-scanner v2.8.1 misses (CLI count in parentheses). *pillow diverges only in CLI.",
        ha="center",
        va="top",
        fontsize=7.1,
        color="#444444",
    )

    save_fig(fig, "fig3_advisory_heatmap")


def make_fig4():
    div19 = deep["div19"]
    rows = sorted(div19, key=lambda d: (d["min_j"], -d["diff"], d["pkg"]))
    names = [f"{d['pkg']}" for d in rows]
    min_js = [d["min_j"] for d in rows]
    diffs = [d["diff"] for d in rows]
    unions = [d["union"] for d in rows]

    def gcol(gens):
        if len(gens) > 1:
            return C_PURPLE
        return C_BLUE if gens[0] == "auditwheel" else C_GREEN

    cols = [gcol(d["gens"]) for d in rows]
    y = np.arange(len(rows))[::-1]

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(7.5, 4.6), sharey=True, gridspec_kw={"width_ratios": [1.0, 1.15]}
    )
    fig.subplots_adjust(wspace=0.10)

    ax1.barh(y, min_js, height=0.66, color=cols, edgecolor="#222222", linewidth=0.55)
    for yi, mj in zip(y, min_js):
        if mj == 0.0:
            ax1.text(
                0.03,
                yi,
                "0.00 (disjoint)",
                ha="left",
                va="center",
                fontsize=6.9,
                fontweight="bold",
                color="#922B21",
            )
        else:
            ax1.text(
                mj + 0.025,
                yi,
                f"{mj:.2f}",
                ha="left",
                va="center",
                fontsize=7.0,
                color="#222222",
            )

    ax1.set_yticks(y)
    ax1.set_yticklabels(names, fontsize=7.7)
    ax1.set_xlim(0, 1.18)
    ax1.set_xticks([0.0, 0.25, 0.50, 0.75, 1.00])
    ax1.set_xlabel("Min. Pairwise Jaccard Similarity", fontsize=8.2)
    ax1.set_title(
        "(a) Cross-Platform Dependency Overlap", fontsize=8.8, fontweight="bold", pad=8
    )
    ax1.grid(axis="x", linestyle="--", alpha=0.4)
    ax1.set_axisbelow(True)

    ax2.barh(y, diffs, height=0.66, color=cols, edgecolor="#222222", linewidth=0.55)
    ax2.set_xscale("log")
    ax2.set_xlim(0.7, 900)
    ax2.set_xticks([1, 5, 10, 50, 100, 250])
    ax2.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax2.set_xlabel("Platform-Conditional Non-Root PURLs (log)", fontsize=8.2)
    ax2.set_title(
        "(b) Divergent PURLs (|Union \\ Inter.| / Union)",
        fontsize=8.8,
        fontweight="bold",
        pad=8,
    )
    ax2.grid(axis="x", linestyle="--", alpha=0.4)
    ax2.set_axisbelow(True)

    for yi, df, un in zip(y, diffs, unions):
        ax2.text(
            df * 1.15,
            yi,
            f"{df} / {un}",
            ha="left",
            va="center",
            fontsize=7.0,
            color="#222222",
        )

    handles = [
        mpatches.Patch(
            facecolor=C_BLUE, edgecolor="#222222", label="auditwheel (Linux C/C++/F)"
        ),
        mpatches.Patch(
            facecolor=C_GREEN,
            edgecolor="#222222",
            label="cargo-cyclonedx (Cross-OS Rust)",
        ),
        mpatches.Patch(
            facecolor=C_PURPLE,
            edgecolor="#222222",
            label="Multi-generator (pillow, cryptography)",
        ),
    ]
    fig.legend(
        handles=handles,
        loc="upper center",
        bbox_to_anchor=(0.55, 1.03),
        ncol=3,
        frameon=True,
        fontsize=7.5,
    )

    save_fig(fig, "fig4_dep_divergence")


make_fig2()
make_fig3()
make_fig4()
