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
        "legend.fontsize": 7.6,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)


PNG_DIR.mkdir(parents=True, exist_ok=True)

C_BLUE, C_SKY, C_GREEN, C_ORANGE, C_VERM, C_PURPLE = (
    "#0072B2",
    "#56B4E9",
    "#009E73",
    "#E69F00",
    "#D55E00",
    "#CC79A7",
)


def save_fig(fig, pdf_dir, stem):
    fig.savefig(pdf_dir / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.06)
    fig.savefig(PNG_DIR / f"{stem}.png", dpi=200, bbox_inches="tight", pad_inches=0.06)
    plt.close(fig)


def make_fig7():
    plats = [
        "win_amd64",
        "musllinux_x86_64",
        "musllinux_aarch64",
        "macosx_arm64",
        "manylinux_aarch64",
    ]
    dep_fn = [217, 38, 33, 34, 12]
    dep_fp = [187, 46, 48, 52, 17]
    adv_fn = [0, 0, 0, 0, 58]
    adv_fp = [6, 10, 6, 3, 0]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.6, 3.3), sharey=True)
    fig.subplots_adjust(wspace=0.16)
    y = np.arange(len(plats))[::-1]
    h = 0.34

    ax1.barh(
        y + h / 2,
        dep_fn,
        height=h,
        color=C_VERM,
        edgecolor="#222222",
        linewidth=0.6,
        label="Missed deps (FN: 334)",
    )
    ax1.barh(
        y - h / 2,
        dep_fp,
        height=h,
        color=C_BLUE,
        edgecolor="#222222",
        linewidth=0.6,
        label="Phantom deps (FP: 350)",
    )
    for yi, fn, fp in zip(y, dep_fn, dep_fp):
        ax1.text(
            fn + 4,
            yi + h / 2,
            str(fn),
            ha="left",
            va="center",
            fontsize=7.3,
            fontweight="bold",
            color="#922B21",
        )
        ax1.text(
            fp + 4,
            yi - h / 2,
            str(fp),
            ha="left",
            va="center",
            fontsize=7.3,
            fontweight="bold",
            color="#1B4F72",
        )
    ax1.set_yticks(y)
    ax1.set_yticklabels(plats, fontsize=7.8)
    ax1.set_xlim(0, 265)
    ax1.set_xlabel("Non-Root Dependency Errors (Count)", fontsize=8.1)
    ax1.set_title(
        "(a) Dependency Distortion (18/26 Releases)",
        fontsize=8.7,
        fontweight="bold",
        pad=8,
    )
    ax1.legend(loc="lower right", frameon=True, fontsize=7.1)
    ax1.grid(axis="x", linestyle="--", alpha=0.4)
    ax1.set_axisbelow(True)

    ax2.barh(
        y + h / 2,
        adv_fn,
        height=h,
        color=C_VERM,
        edgecolor="#222222",
        linewidth=0.6,
        label="Missed advisories (FN: 58)",
    )
    ax2.barh(
        y - h / 2,
        adv_fp,
        height=h,
        color=C_ORANGE,
        edgecolor="#222222",
        linewidth=0.6,
        label="Phantom advisories (FP: 25)",
    )
    for yi, fn, fp in zip(y, adv_fn, adv_fp):
        if fn > 0:
            ax2.text(
                fn + 1.4,
                yi + h / 2,
                str(fn),
                ha="left",
                va="center",
                fontsize=7.4,
                fontweight="bold",
                color="#922B21",
            )
        if fp > 0:
            ax2.text(
                fp + 1.4,
                yi - h / 2,
                str(fp),
                ha="left",
                va="center",
                fontsize=7.4,
                fontweight="bold",
                color="#9C640C",
            )
    ax2.set_xlim(0, 72)
    ax2.set_xlabel("OSV.dev Advisory Errors (Count)", fontsize=8.1)
    ax2.set_title(
        "(b) Advisory Distortion (8/26 Releases)",
        fontsize=8.7,
        fontweight="bold",
        pad=8,
    )
    ax2.legend(loc="upper right", frameon=True, fontsize=7.1)
    ax2.grid(axis="x", linestyle="--", alpha=0.4)
    ax2.set_axisbelow(True)

    save_fig(fig, S_PDF, "fig7_proxy_reuse_errors")


make_fig7()
