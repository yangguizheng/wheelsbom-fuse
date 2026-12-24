import pathlib

BASE = pathlib.Path(__file__).resolve().parents[1] / "data"
OUT_PDF = OUT_PNG = S_PDF = PNG_DIR = BASE.parent / "output/figures"
OUT_PDF.mkdir(parents=True, exist_ok=True)
import pathlib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

plt.rcParams.update(
    {"font.family": "DejaVu Sans", "pdf.fonttype": 42, "ps.fonttype": 42}
)


C_BLUE, C_GREEN, C_ORANGE, C_VERM, C_PURPLE = (
    "#0072B2",
    "#009E73",
    "#E69F00",
    "#D55E00",
    "#CC79A7",
)

fig, ax = plt.subplots(figsize=(7.8, 4.45))
ax.set_xlim(0, 100)
ax.set_ylim(0, 60)
ax.axis("off")


def card(x, y, w, h, title, lines, fc, ec, title_col, header_h=4.3, body_fs=6.5):
    p = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.32,rounding_size=1.0",
        facecolor=fc,
        edgecolor=ec,
        linewidth=1.15,
    )
    ax.add_patch(p)
    ax.plot(
        [x + 0.8, x + w - 0.8],
        [y + h - header_h, y + h - header_h],
        color=ec,
        linewidth=0.6,
        alpha=0.5,
    )
    ax.text(
        x + w / 2,
        y + h - header_h / 2,
        title,
        ha="center",
        va="center",
        fontsize=7.5,
        fontweight="bold",
        color=title_col,
    )
    ax.text(
        x + 1.3,
        y + (h - header_h) / 2,
        "\n".join(lines),
        ha="left",
        va="center",
        fontsize=body_fs,
        color="#1F2933",
        linespacing=1.44,
    )


def arrow(x1, y1, x2, y2):
    ax.add_patch(
        FancyArrowPatch(
            (x1, y1),
            (x2, y2),
            arrowstyle="-|>,head_length=4.2,head_width=2.4",
            color="#444444",
            linewidth=1.1,
            mutation_scale=1.0,
        )
    )


ax.text(
    50,
    58.3,
    "Multi-Platform PEP 770 Measurement, Scanner Audit, and WheelSBOM-Fuse Pipeline",
    ha="center",
    va="center",
    fontsize=9.2,
    fontweight="bold",
    color="#111111",
)

card(
    0.6,
    35.5,
    23.2,
    19.5,
    "1. Six-Platform Corpus",
    [
        "• 121 compiled PyPI pkgs",
        "• 108 eligible multi-plat",
        "• HTTP-Range ZIP EOCD",
        "• 48 adopters (44.4%)",
        "• 157 wheels / 169 docs",
    ],
    "#EAF4FB",
    C_BLUE,
    C_BLUE,
    body_fs=6.45,
)

card(
    26.2,
    35.5,
    24.0,
    19.5,
    "2. Dual-Track Audit",
    [
        "• Track 1: OSV.dev API",
        "  (1,559 unique PURLs)",
        "• Track 2: osv-scanner 2.8.1",
        "• Proxy-reuse error sim.",
        "• Single-factor ablation",
    ],
    "#FEF5E7",
    C_ORANGE,
    "#9C640C",
    body_fs=6.45,
)

card(
    52.6,
    35.5,
    46.8,
    19.5,
    "3. Structural Gaps Found (RQ1–RQ2)",
    [
        "• 70.8% asymmetric gaps (musl 97.6% vs Mac/Win 29.2%)",
        "• 40.4% (19/47) dep. drift; 7 releases have 0.00 overlap",
        "• 17.0% (8/47) OSV.dev drift (up to 57 vs 0 advisories)",
        "• osv-scanner blind: 0/64 AlmaLinux & pillow meta.comp",
        "• 81/81 auditwheel dup bom-refs; 20 Alpine APK splits",
    ],
    "#FDEDEC",
    C_VERM,
    "#922B21",
    body_fs=6.35,
)

arrow(24.1, 45.2, 25.9, 45.2)
arrow(50.5, 45.2, 52.3, 45.2)

arrow(12.2, 35.1, 12.2, 29.2)
ax.text(
    13.5,
    32.1,
    "47 multi-platform releases (156 unique wheels, 168 unique docs)",
    ha="left",
    va="center",
    fontsize=6.7,
    style="italic",
    color="#333333",
)

p4 = FancyBboxPatch(
    (0.6, 2.0),
    65.2,
    26.6,
    boxstyle="round,pad=0.32,rounding_size=1.0",
    facecolor="#E8F8F5",
    edgecolor=C_GREEN,
    linewidth=1.2,
)
ax.add_patch(p4)
ax.text(
    33.2,
    26.4,
    "4. WheelSBOM-Fuse (M4): Four-Stage CycloneDX 1.5 Pipeline",
    ha="center",
    va="center",
    fontsize=7.6,
    fontweight="bold",
    color="#0E6251",
)

stages = [
    (
        1.6,
        "S1: Dedup &\nProvenance",
        ["Key: (sha256, idx)", "wheelsbom:wheel:*", "Synthetic root flag"],
    ),
    (
        17.9,
        "S2: Canonical\nRef Map",
        ["whl:<h12>:d<idx>", "Rewrite all refs &", "dependsOn edges"],
    ),
    (
        34.2,
        "S3: Subtree &\nCloning",
        ["Mount roots into", "components[]", "Prune dup leaves"],
    ),
    (
        50.5,
        "S4: Alpine\nPURL Repair",
        ["Fix 20 @libs- splits", "Keep original in", "repair:raw_purl"],
    ),
]
for sx, stitle, slines in stages:
    sp = FancyBboxPatch(
        (sx, 3.6),
        14.3,
        20.4,
        boxstyle="round,pad=0.2,rounding_size=0.8",
        facecolor="#FFFFFF",
        edgecolor=C_GREEN,
        linewidth=0.95,
    )
    ax.add_patch(sp)
    ax.plot(
        [sx + 0.5, sx + 13.8], [18.5, 18.5], color=C_GREEN, linewidth=0.55, alpha=0.5
    )
    ax.text(
        sx + 7.15,
        21.3,
        stitle,
        ha="center",
        va="center",
        fontsize=6.5,
        fontweight="bold",
        color="#0E6251",
        linespacing=1.18,
    )
    ax.text(
        sx + 7.15,
        11.0,
        "\n".join(slines),
        ha="center",
        va="center",
        fontsize=5.95,
        color="#222222",
        linespacing=1.45,
    )

for sx in [16.1, 32.4, 48.7]:
    arrow(sx, 13.8, sx + 1.55, 13.8)

card(
    68.4,
    2.0,
    31.0,
    26.6,
    "5. Output-Only Benchmark",
    [
        "• Baselines: M0–M3 vs M4",
        "• OWASP CLI 0.33.1 + Draft7",
        "• Per-wheel Comp. & OSV Attr.",
        "• Adversarial swap neg. ctrl.",
        "• Anchore Syft 1.58.0 RT",
        "• Core-0 timing (36.6 µs med.)",
    ],
    "#F4ECF7",
    C_PURPLE,
    "#6C3483",
    header_h=4.6,
    body_fs=6.4,
)

arrow(66.1, 15.3, 68.1, 15.3)

fig.savefig(OUT_PDF / "fig1_architecture.pdf", bbox_inches="tight", pad_inches=0.06)
fig.savefig(
    OUT_PNG / "fig1_architecture.png", dpi=200, bbox_inches="tight", pad_inches=0.06
)
plt.close(fig)
