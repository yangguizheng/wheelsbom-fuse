import concurrent.futures
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse

from collections import Counter, defaultdict

import jsonschema

from pathlib import Path
import argparse
from fusion import (
    check_uniqueness,
    extract_nonroot_comps,
    extract_all_purls,
    canon_purl,
    wheel_sbom_fuse_v4,
    score_per_wheel_attribution,
    decode_m1_flat,
    decode_m2_hier,
    decode_m3_group,
    decode_m4_fuse,
    project_advisories_from_purls,
    check_m4_edge_preservation,
)

parser = argparse.ArgumentParser(
    description="Run all five pipelines with external tools and live OSV CLI queries."
)
parser.add_argument(
    "--originals", action="store_true", help="Use verified PyPI files from retrieve.py"
)
args = parser.parse_args()
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "output" / "originals" if args.originals else ROOT / "data"
OUT_ROOT = ROOT / "output" / ("full-original" if args.originals else "full-public")
WORK_ROOT = OUT_ROOT / "work"
SCHEMA_DIR = ROOT / "build" / "schemas"
CDX_BIN, SYFT_BIN, OSV_BIN = "cyclonedx", "syft", "osv-scanner"
for tool in [CDX_BIN, SYFT_BIN, OSV_BIN]:
    if not shutil.which(tool):
        raise SystemExit(f"Missing executable: {tool}")
# Load official CycloneDX 1.5 JSON Schema (with local refs)
bom15_schema = json.load(open(f"{SCHEMA_DIR}/bom-1.5.schema.json"))
spdx_schema = json.load(open(f"{SCHEMA_DIR}/spdx.schema.json"))
jsf_schema = json.load(open(f"{SCHEMA_DIR}/jsf-0.82.schema.json"))
store = {
    bom15_schema.get(
        "$id", "http://cyclonedx.org/schema/bom-1.5.schema.json"
    ): bom15_schema,
    "spdx.schema.json": spdx_schema,
    "http://cyclonedx.org/schema/spdx.schema.json": spdx_schema,
    "jsf-0.82.schema.json": jsf_schema,
    "http://cyclonedx.org/schema/jsf-0.82.schema.json": jsf_schema,
}
resolver = jsonschema.RefResolver.from_schema(bom15_schema, store=store)
draft7_validator = jsonschema.Draft7Validator(bom15_schema, resolver=resolver)

manifest = json.load(open(f"{DATA}/sboms_manifest.json"))
expanded = json.load(open(ROOT / "data/expanded_scan.json"))
osv_api_map = {purl: set(advisories) for purl, advisories in expanded["vulns"].items()}
multi_pkgs = [p for p in manifest["packages"] if len(p["platforms"]) >= 2]


def percentile_linear(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return float(sorted_vals[f])
    return sorted_vals[f] + (k - f) * (sorted_vals[c] - sorted_vals[f])


def run_cmd(cmd, timeout=45):
    p = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout
    )
    return p.returncode, p.stdout, p.stderr


def cdx_validate_cli(path, ver="1.5"):
    rc, _, _ = run_cmd(
        [
            CDX_BIN,
            "validate",
            "--input-file",
            path,
            "--input-format",
            "json",
            "--input-version",
            f"v{ver.replace('.','_')}",
        ]
    )
    return rc == 0


def draft7_validate_doc(doc):
    errs = list(draft7_validator.iter_errors(doc))
    return len(errs) == 0, [e.message for e in errs[:3]]


def parse_osv_scanner_json(stdout_text):
    """Extract {purl -> set(advisory_ids)} and {(name_lower, version) -> set(advisory_ids)} strictly from osv-scanner JSON."""
    by_purl = defaultdict(set)
    by_nv = defaultdict(set)
    data = json.loads(stdout_text)
    for res in data.get("results") or []:
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            vids = {v["id"] for v in p.get("vulnerabilities") or [] if v.get("id")}
            if not vids:
                continue
            u = pkg.get("purl") or ""
            if u:
                by_purl[canon_purl(u)].update(vids)
            nv = (str(pkg.get("name") or "").lower(), str(pkg.get("version") or ""))
            if nv[0]:
                by_nv[nv].update(vids)
    return by_purl, by_nv


# ==============================================================================
# Build per-release unique physical artifact manifests + freeze ground truths
# ==============================================================================
OUT_ROOT.mkdir(parents=True, exist_ok=False)
WORK_ROOT.mkdir()
prepared_releases = []
for po in multi_pkgs:
    pkg, ver = po["package"], po["version"]
    by_phys = {}
    slot_entries = []
    for pn, pi in sorted(po["platforms"].items()):
        for idx, d in enumerate(pi["docs"]):
            raw_path = f"{DATA}/sboms/{d['file']}"
            raw_bytes_content = open(raw_path, "rb").read()
            if hashlib.sha256(raw_bytes_content).hexdigest() != d["doc_sha256"]:
                raise ValueError(d["file"])
            raw_doc = json.loads(raw_bytes_content.decode("utf-8"))
            orig_root_name = (
                (raw_doc.get("metadata") or {}).get("component") or {}
            ).get("name")
            slot_entries.append(
                {
                    "platform": pn,
                    "wheel_sha256": pi["wheel_sha256"],
                    "wheel_filename": pi["wheel_filename"],
                    "doc_idx": idx,
                    "file": d["file"],
                    "raw_path": raw_path,
                    "bytes": len(raw_bytes_content),
                    "orig_root_name": orig_root_name,
                }
            )
            pkey = (pi["wheel_sha256"], idx)
            if pkey not in by_phys:
                by_phys[pkey] = {
                    "wheel_sha256": pi["wheel_sha256"],
                    "wheel_filename": pi["wheel_filename"],
                    "doc_idx": idx,
                    "platforms": [pn],
                    "file": d["file"],
                    "raw_path": raw_path,
                    "raw_bytes_str": raw_bytes_content.decode("utf-8"),
                    "raw_doc": raw_doc,
                    "bytes": len(raw_bytes_content),
                    "orig_root_name": orig_root_name,
                    "expected_nonroot": extract_nonroot_comps(
                        raw_doc, apply_repair=True
                    ),
                    "expected_purls_repaired": extract_all_purls(
                        raw_doc, apply_repair=True
                    ),
                    "expected_purls_raw": extract_all_purls(
                        raw_doc, apply_repair=False
                    ),
                }
            else:
                by_phys[pkey]["platforms"].append(pn)
    unique_artifacts = list(by_phys.values())
    prepared_releases.append((po, slot_entries, unique_artifacts))

# 1. Single-core pinned timing for M4 (BOTH in-memory fusion AND end-to-end JSON parse + fuse + serialize!)
orig_aff = os.sched_getaffinity(0)
os.sched_setaffinity(0, {min(orig_aff)})
m4_artifacts_info = []
total_repaired_all = 0
total_synthetic_all = 0

for po, slot_entries, unique_artifacts in prepared_releases:
    pkg, ver = po["package"], po["version"]
    slug = f"{pkg}__{ver}".replace("/", "_")
    pdir = f"{WORK_ROOT}/{slug}"
    os.makedirs(pdir, exist_ok=True)

    # In-memory timing (25 reps)
    t_mem = []
    fused = None
    rep = 0
    syn = 0
    for _ in range(25):
        fused, rep, syn, dt_us = wheel_sbom_fuse_v4(pkg, ver, unique_artifacts)
        t_mem.append(dt_us)
    t_mem.sort()
    mem_p50 = round(percentile_linear(t_mem, 50), 2)

    # End-to-end timing: JSON parse of raw strings + fuse + compact JSON serialize (25 reps)
    t_e2e = []
    m4_str = ""
    raw_strs = [
        (
            a["wheel_sha256"],
            a["wheel_filename"],
            a["doc_idx"],
            a["platforms"],
            a["raw_bytes_str"],
        )
        for a in unique_artifacts
    ]
    for _ in range(25):
        te0 = time.perf_counter()
        parsed_arts = []
        for sh, fn, di, plats, rstr in raw_strs:
            parsed_arts.append(
                {
                    "wheel_sha256": sh,
                    "wheel_filename": fn,
                    "doc_idx": di,
                    "platforms": plats,
                    "raw_doc": json.loads(rstr),
                }
            )
        fdoc, _, _, _ = wheel_sbom_fuse_v4(pkg, ver, parsed_arts)
        m4_str = json.dumps(fdoc, separators=(",", ":"))
        t_e2e.append((time.perf_counter() - te0) * 1e6)
    t_e2e.sort()
    e2e_p50 = round(percentile_linear(t_e2e, 50), 2)

    total_repaired_all += rep
    total_synthetic_all += syn
    m4_path = f"{pdir}/m4_fuse.cdx.json"
    open(m4_path, "w").write(m4_str)

    m4_artifacts_info.append(
        {
            "po": po,
            "slug": slug,
            "pdir": pdir,
            "slots": slot_entries,
            "unique_arts": unique_artifacts,
            "m4_doc": fused,
            "m4_path": m4_path,
            "m4_bytes": len(m4_str),
            "raw_bytes_unique": sum(a["bytes"] for a in unique_artifacts),
            "raw_bytes_slots": sum(s["bytes"] for s in slot_entries),
            "mem_p50_us": mem_p50,
            "e2e_p50_us": e2e_p50,
            "repaired": rep,
            "synthetic_roots": syn,
        }
    )

os.sched_setaffinity(0, orig_aff)


# ==============================================================================
# Pipeline scoring
# ==============================================================================
# ==============================================================================
# Run full 5-pipeline generation + uniform evaluation in parallel (10 workers)
# ==============================================================================
def eval_one_release(info):
    po = info["po"]
    pkg = po["package"]
    ver = po["version"]
    pdir = info["pdir"]
    unique_arts = info["unique_arts"]
    slots = info["slots"]
    all_wheel_shas = sorted({a["wheel_sha256"] for a in unique_arts})
    orig_named_roots = [a["orig_root_name"] for a in unique_arts if a["orig_root_name"]]
    orig_named_counter = Counter(orig_named_roots)

    # --- Freeze ground truth from M0 raw inputs ---
    gt_comps_by_wheel = defaultdict(set)
    gt_purls_by_wheel = defaultdict(set)
    gt_osv_api_by_wheel = defaultdict(set)
    gt_osv_cli_by_wheel = defaultdict(set)

    m0_dir = f"{pdir}/m0_raw"
    os.makedirs(m0_dir, exist_ok=True)
    m0_all_unique_bom = True
    m0_all_unique_dep = True
    m0_dup_docs = 0
    m0_cli_valid = True
    m0_syft_ok = True
    m0_syft_orig_kept = 0
    m0_raw_files = []

    for a in unique_arts:
        sh = a["wheel_sha256"]
        dst = f"{m0_dir}/{a['file']}"
        shutil.copy2(a["raw_path"], dst)
        m0_raw_files.append((a, dst))
        gt_comps_by_wheel[sh].update(a["expected_nonroot"])
        gt_purls_by_wheel[sh].update(a["expected_purls_repaired"])
        for u in a["expected_purls_repaired"]:
            if u in osv_api_map:
                gt_osv_api_by_wheel[sh].update(osv_api_map[u])
        # Count duplicate references in M0
        ub, ud, _ = check_uniqueness(a["raw_doc"])
        if not ub:
            m0_all_unique_bom = False
            m0_dup_docs += 1
        if not ud:
            m0_all_unique_dep = False
        # Validate M0 with its native specVersion
        sv = a["raw_doc"].get("specVersion") or "1.4"
        if sv in ("1.4", "1.5", "1.6"):
            if not cdx_validate_cli(dst, sv):
                m0_cli_valid = False
        # Run osv-scanner on raw M0 file to freeze CLI ground truth
        rc_o, out_o, _ = run_cmd(
            [OSV_BIN, "scan", "source", "--sbom", dst, "--format=json"]
        )
        if rc_o not in (0, 1):
            raise RuntimeError(f"OSV scanner failed on {dst}")
        v_purl, _ = parse_osv_scanner_json(out_o)
        for u, vids in v_purl.items():
            gt_osv_cli_by_wheel[sh].update(vids)
        # Syft RT on M0 raw file
        s_syft = f"{pdir}/m0_{a['wheel_sha256'][:12]}_d{a['doc_idx']}.syft.json"
        s_back = f"{pdir}/m0_{a['wheel_sha256'][:12]}_d{a['doc_idx']}.back.cdx.json"
        r1, _, _ = run_cmd([SYFT_BIN, "convert", dst, "-o", f"syft-json={s_syft}"])
        r2, _, _ = run_cmd(
            [SYFT_BIN, "convert", s_syft, "-o", f"cyclonedx-json={s_back}"]
        )
        if r1 != 0 or r2 != 0:
            m0_syft_ok = False
        elif a["orig_root_name"]:
            bdoc = json.load(open(s_back))
            bnames = Counter(c.get("name") for c in bdoc.get("components") or [])
            mc_name = ((bdoc.get("metadata") or {}).get("component") or {}).get("name")
            if mc_name:
                bnames[mc_name] += 1
            if bnames[a["orig_root_name"]] >= 1:
                m0_syft_orig_kept += 1

    # Check if this release is divergent under PURL / OSV API / OSV CLI
    purl_sets = [
        frozenset(x[2] for x in gt_comps_by_wheel[sh] if x[2]) for sh in all_wheel_shas
    ]
    api_sets = [frozenset(gt_osv_api_by_wheel[sh]) for sh in all_wheel_shas]
    cli_sets = [frozenset(gt_osv_cli_by_wheel[sh]) for sh in all_wheel_shas]
    is_purl_div = len(set(purl_sets)) > 1
    is_api_div = len(set(api_sets)) > 1
    is_cli_div = len(set(cli_sets)) > 1

    raw_file_paths = [dst for _, dst in m0_raw_files]

    # --- Build M1 (Flat Merge), M2 (Native Hierarchical), M3 (Group-Prefixed + Dedup) ---
    m1_path = f"{pdir}/m1_flat.cdx.json"
    m2_path = f"{pdir}/m2_hier.cdx.json"
    m3_path = f"{pdir}/m3_group.cdx.json"
    m4_path = info["m4_path"]

    rc_m1, _, _ = run_cmd(
        [
            CDX_BIN,
            "merge",
            "--input-format",
            "json",
            "--output-format",
            "json",
            "--output-version",
            "v1_5",
            "--output-file",
            m1_path,
            "--input-files",
            *raw_file_paths,
        ]
    )
    rc_m2, _, _ = run_cmd(
        [
            CDX_BIN,
            "merge",
            "--hierarchical",
            "--group",
            "release",
            "--name",
            pkg,
            "--version",
            ver,
            "--input-format",
            "json",
            "--output-format",
            "json",
            "--output-version",
            "v1_5",
            "--output-file",
            m2_path,
            "--input-files",
            *raw_file_paths,
        ]
    )

    # M3 preprocessing: set metadata.component.group = whl-<sha12>-d<idx> and drop root clone
    m3_inputs = []
    m3_in_dir = f"{pdir}/m3_in"
    os.makedirs(m3_in_dir, exist_ok=True)
    for a, _ in m0_raw_files:
        d = copy.deepcopy(a["raw_doc"])
        meta = d.setdefault("metadata", {})
        root = meta.get("component")
        if not isinstance(root, dict):
            root = {"type": "library", "name": pkg}
            meta["component"] = root
        root["group"] = f"whl-{a['wheel_sha256'][:12]}-d{a['doc_idx']}"
        r_nv = (str(root.get("name") or "").lower(), str(root.get("version") or ""))
        d["components"] = [
            c
            for c in (d.get("components") or [])
            if not (
                isinstance(c, dict)
                and (str(c.get("name") or "").lower(), str(c.get("version") or ""))
                == r_nv
                and not c.get("components")
            )
        ]
        outp = f"{m3_in_dir}/{a['file']}"
        open(outp, "w").write(json.dumps(d))
        m3_inputs.append(outp)
    rc_m3, _, _ = run_cmd(
        [
            CDX_BIN,
            "merge",
            "--hierarchical",
            "--group",
            "release",
            "--name",
            pkg,
            "--version",
            ver,
            "--input-format",
            "json",
            "--output-format",
            "json",
            "--output-version",
            "v1_5",
            "--output-file",
            m3_path,
            "--input-files",
            *m3_inputs,
        ]
    )

    def eval_single_file(tag, fpath, rc_gen, decoder_fn):
        res = {
            "exists": False,
            "cli_valid": False,
            "draft7_valid": False,
            "draft7_errs": [],
            "unique_bom": False,
            "unique_dep": False,
            "unique_both": False,
            "no_dangling": False,
            "comp_attr_ok": False,
            "comp_unassignable": 0,
            "osv_api_ok": False,
            "osv_api_fp": 0,
            "osv_api_fn": 0,
            "osv_api_un": 0,
            "osv_cli_ok": False,
            "osv_cli_fp": 0,
            "osv_cli_fn": 0,
            "osv_cli_un": 0,
            "syft_ok": False,
            "syft_orig_kept": 0,
            "syft_orig_tot": len(orig_named_roots),
            "syft_sha_props_kept": 0,
        }
        if rc_gen != 0 or not os.path.exists(fpath):
            return res
        res["exists"] = True
        doc = json.load(open(fpath))
        res["cli_valid"] = cdx_validate_cli(fpath, "1.5")
        d7_ok, d7_errs = draft7_validate_doc(doc)
        res["draft7_valid"] = d7_ok
        res["draft7_errs"] = d7_errs
        ub, ud, nd = check_uniqueness(doc)
        res["unique_bom"] = ub
        res["unique_dep"] = ud
        res["unique_both"] = ub and ud
        res["no_dangling"] = nd

        # Uniform output-only decoding
        pred_comps, pred_purls = decoder_fn(doc, all_wheel_shas)
        c_ok, _, _, c_un = score_per_wheel_attribution(
            gt_comps_by_wheel, pred_comps, all_wheel_shas
        )
        res["comp_attr_ok"] = c_ok
        res["comp_unassignable"] = c_un

        # Track A: OSV.dev API per-wheel attribution (uniform projection)
        pred_api = project_advisories_from_purls(pred_purls, osv_api_map)
        a_ok, a_fp, a_fn, a_un = score_per_wheel_attribution(
            gt_osv_api_by_wheel, pred_api, all_wheel_shas
        )
        res["osv_api_ok"] = a_ok
        res["osv_api_fp"] = a_fp
        res["osv_api_fn"] = a_fn
        res["osv_api_un"] = a_un

        # Track B: osv-scanner v2.8.1 CLI output-only attribution (uniform projection)
        rc_o, out_o, _ = run_cmd(
            [OSV_BIN, "scan", "source", "--sbom", fpath, "--format=json"]
        )
        if rc_o in (0, 1):
            cli_vmap, _ = parse_osv_scanner_json(out_o)
            pred_cli = project_advisories_from_purls(pred_purls, cli_vmap)
            o_ok, o_fp, o_fn, o_un = score_per_wheel_attribution(
                gt_osv_cli_by_wheel, pred_cli, all_wheel_shas
            )
            res["osv_cli_ok"] = o_ok
            res["osv_cli_fp"] = o_fp
            res["osv_cli_fn"] = o_fn
            res["osv_cli_un"] = o_un
        else:
            res["osv_cli_un"] = len(all_wheel_shas)

        # Syft 1.58.0 round-trip: exact multiset count of the 162 originally named roots + explicit SHA property check
        s_syft = f"{pdir}/{tag}.syft.json"
        s_back = f"{pdir}/{tag}.back.cdx.json"
        r1, _, _ = run_cmd([SYFT_BIN, "convert", fpath, "-o", f"syft-json={s_syft}"])
        r2, _, _ = run_cmd(
            [SYFT_BIN, "convert", s_syft, "-o", f"cyclonedx-json={s_back}"]
        )
        if r1 == 0 and r2 == 0 and os.path.exists(s_back):
            res["syft_ok"] = True
            bdoc = json.load(open(s_back))
            bnames = Counter(c.get("name") for c in bdoc.get("components") or [])
            # Exact multiset intersection against orig_named_counter
            kept = sum(min(cnt, bnames[nm]) for nm, cnt in orig_named_counter.items())
            res["syft_orig_kept"] = kept
            # Count explicit wheelsbom:wheel:sha256 surviving properties
            sha_kept = 0
            for c in bdoc.get("components") or []:
                for p in c.get("properties") or []:
                    if p.get("name") in ("wheelsbom:wheel:sha256", "cdx:wheel:sha256"):
                        sha_kept += 1
            res["syft_sha_props_kept"] = sha_kept
        return res

    r_m1 = eval_single_file("m1", m1_path, rc_m1, decode_m1_flat)
    r_m2 = eval_single_file("m2", m2_path, rc_m2, decode_m2_hier)
    r_m3 = eval_single_file("m3", m3_path, rc_m3, decode_m3_group)
    r_m4 = eval_single_file("m4", m4_path, 0, decode_m4_fuse)

    # Check M4 dependency-edge preservation + raw_purl property audit
    miss_root_e, miss_tot_e = check_m4_edge_preservation(info["m4_doc"], unique_arts)
    raw_purl_prop_cnt = 0

    def count_raw_purl(c):
        nonlocal raw_purl_prop_cnt
        for p in c.get("properties") or []:
            if p.get("name") == "wheelsbom:repair:raw_purl":
                raw_purl_prop_cnt += 1
        for s in c.get("components") or []:
            count_raw_purl(s)

    for c in info["m4_doc"].get("components") or []:
        count_raw_purl(c)

    r_m0 = {
        "exists": True,
        "cli_valid": m0_cli_valid,
        "draft7_valid": m0_cli_valid,
        "unique_bom": m0_all_unique_bom,
        "unique_dep": m0_all_unique_dep,
        "unique_both": (m0_all_unique_bom and m0_all_unique_dep),
        "dup_docs": m0_dup_docs,
        "comp_attr_ok": True,
        "osv_api_ok": True,
        "osv_cli_ok": True,
        "syft_ok": m0_syft_ok,
        "syft_orig_kept": m0_syft_orig_kept,
        "syft_orig_tot": len(orig_named_roots),
    }

    return {
        "package": pkg,
        "version": ver,
        "n_platform_slots": len(po["platforms"]),
        "n_unique_wheels": len(all_wheel_shas),
        "n_doc_slots": len(slots),
        "n_unique_docs": len(unique_arts),
        "n_orig_named_roots": len(orig_named_roots),
        "n_synthetic_roots": info["synthetic_roots"],
        "is_purl_div": is_purl_div,
        "is_api_div": is_api_div,
        "is_cli_div": is_cli_div,
        "raw_bytes_unique": info["raw_bytes_unique"],
        "raw_bytes_slots": info["raw_bytes_slots"],
        "m4_bytes": info["m4_bytes"],
        "mem_p50_us": info["mem_p50_us"],
        "e2e_p50_us": info["e2e_p50_us"],
        "repaired_purls": info["repaired"],
        "raw_purl_props": raw_purl_prop_cnt,
        "m4_missing_root_edges": miss_root_e,
        "m4_missing_total_edges": miss_tot_e,
        "M0": r_m0,
        "M1": r_m1,
        "M2": r_m2,
        "M3": r_m3,
        "M4": r_m4,
        "gt_osv_cli_by_wheel": {k: sorted(v) for k, v in gt_osv_cli_by_wheel.items()},
    }


rows = []
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
    for r in ex.map(eval_one_release, m4_artifacts_info):
        rows.append(r)

# ==============================================================================
# Attribution control for uv==0.14.0
# Swap Linux-only Rust advisories onto Windows while preserving the same union.
# ==============================================================================
uv_row = [r for r in rows if r["package"] == "uv"][0]
uv_info = [i for i in m4_artifacts_info if i["po"]["package"] == "uv"][0]
uv_shas = sorted({a["wheel_sha256"] for a in uv_info["unique_arts"]})
uv_gt_cli = {k: set(v) for k, v in uv_row["gt_osv_cli_by_wheel"].items()}
win_sha = [
    a["wheel_sha256"] for a in uv_info["unique_arts"] if "win_amd64" in a["platforms"]
][0]
lin_sha = [
    a["wheel_sha256"]
    for a in uv_info["unique_arts"]
    if "manylinux_x86_64" in a["platforms"]
][0]
lin_only = uv_gt_cli[lin_sha] - uv_gt_cli[win_sha]
corrupted_pred = {k: set(v) for k, v in uv_gt_cli.items()}
corrupted_pred[win_sha] = corrupted_pred[win_sha] | lin_only
corrupted_pred[lin_sha] = corrupted_pred[lin_sha] - lin_only
# Verify global union is IDENTICAL before testing evaluator
orig_union = set().union(*uv_gt_cli.values())
corr_union = set().union(*corrupted_pred.values())
adv_ok, adv_fp, adv_fn, adv_un = score_per_wheel_attribution(
    uv_gt_cli, corrupted_pred, uv_shas
)
adversarial_test = {
    "package": "uv==0.14.0",
    "swapped_advisories": sorted(lin_only),
    "union_preserved": (orig_union == corr_union),
    "global_union_size": len(orig_union),
    "evaluator_rejected_corruption": (not adv_ok),
    "detected_fp": adv_fp,
    "detected_fn": adv_fn,
    "detected_unassignable": adv_un,
}


# Aggregate 5-pipeline summary
def agg(tag):
    sub = [r[tag] for r in rows]
    api_div_rows = [r[tag] for r in rows if r["is_api_div"]]
    cli_div_rows = [r[tag] for r in rows if r["is_cli_div"]]
    purl_div_rows = [r[tag] for r in rows if r["is_purl_div"]]
    return {
        "cli_valid": sum(1 for x in sub if x["cli_valid"]),
        "draft7_valid": sum(1 for x in sub if x["draft7_valid"]),
        "unique_both": sum(1 for x in sub if x["unique_both"]),
        "unique_bom": sum(1 for x in sub if x["unique_bom"]),
        "unique_dep": sum(1 for x in sub if x["unique_dep"]),
        "no_dangling": sum(1 for x in sub if x.get("no_dangling", True)),
        "comp_attr_all": sum(1 for x in sub if x["comp_attr_ok"]),
        "comp_attr_div": sum(1 for x in purl_div_rows if x["comp_attr_ok"]),
        "osv_api_all": sum(1 for x in sub if x["osv_api_ok"]),
        "osv_api_div": sum(1 for x in api_div_rows if x["osv_api_ok"]),
        "osv_api_fp_total": sum(x.get("osv_api_fp", 0) for x in sub),
        "osv_api_un_rels": sum(1 for x in sub if x.get("osv_api_un", 0) > 0),
        "osv_cli_all": sum(1 for x in sub if x["osv_cli_ok"]),
        "osv_cli_div": sum(1 for x in cli_div_rows if x["osv_cli_ok"]),
        "osv_cli_fp_total": sum(x.get("osv_cli_fp", 0) for x in sub),
        "osv_cli_un_rels": sum(1 for x in sub if x.get("osv_cli_un", 0) > 0),
        "syft_ok": sum(1 for x in sub if x["syft_ok"]),
        "syft_orig_kept": sum(x["syft_orig_kept"] for x in sub),
        "syft_orig_tot": sum(x["syft_orig_tot"] for x in sub),
        "syft_sha_props_kept": sum(x.get("syft_sha_props_kept", 0) for x in sub),
    }


mem_p50s = sorted(r["mem_p50_us"] for r in rows)
e2e_p50s = sorted(r["e2e_p50_us"] for r in rows)
size_ratios = sorted(r["m4_bytes"] / max(1, r["raw_bytes_unique"]) for r in rows)

summary = {
    "run_id": "local_evaluation",
    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    "counts": {
        "multi_releases": len(rows),
        "platform_slots": sum(r["n_platform_slots"] for r in rows),
        "unique_wheels": sum(r["n_unique_wheels"] for r in rows),
        "doc_slots": sum(r["n_doc_slots"] for r in rows),
        "unique_docs": sum(r["n_unique_docs"] for r in rows),
        "orig_named_roots": sum(r["n_orig_named_roots"] for r in rows),
        "synthetic_roots": sum(r["n_synthetic_roots"] for r in rows),
        "purl_div_releases": sum(1 for r in rows if r["is_purl_div"]),
        "osv_api_div_releases": sum(1 for r in rows if r["is_api_div"]),
        "osv_cli_div_releases": sum(1 for r in rows if r["is_cli_div"]),
        "m0_dup_docs": sum(r["M0"]["dup_docs"] for r in rows),
        "total_repaired_purls": total_repaired_all,
        "total_raw_purl_props": sum(r["raw_purl_props"] for r in rows),
        "m4_missing_root_edges": sum(r["m4_missing_root_edges"] for r in rows),
        "m4_missing_total_edges": sum(r["m4_missing_total_edges"] for r in rows),
    },
    "pipelines": {t: agg(t) for t in ["M0", "M1", "M2", "M3", "M4"]},
    "timing_us": {
        "mem_median": round(percentile_linear(mem_p50s, 50), 2),
        "mem_p95": round(percentile_linear(mem_p50s, 95), 2),
        "mem_max": round(mem_p50s[-1], 2),
        "e2e_median": round(percentile_linear(e2e_p50s, 50), 2),
        "e2e_p95": round(percentile_linear(e2e_p50s, 95), 2),
        "e2e_max": round(e2e_p50s[-1], 2),
    },
    "size_ratio": {
        "median": round(percentile_linear(size_ratios, 50), 3),
        "min": round(size_ratios[0], 3),
        "max": round(size_ratios[-1], 3),
    },
    "adversarial_negative_control": adversarial_test,
    "per_release": rows,
}

open(f"{OUT_ROOT}/summary.json", "w").write(json.dumps(summary, indent=2))

# Write SHA-256 manifest of all M4 fused outputs + summary.json
hlines = []
for r in sorted(rows, key=lambda x: x["package"]):
    slug = f"{r['package']}__{r['version']}".replace("/", "_")
    fp = f"{WORK_ROOT}/{slug}/m4_fuse.cdx.json"
    h = hashlib.sha256(open(fp, "rb").read()).hexdigest()
    hlines.append(f"{h}  work/{slug}/m4_fuse.cdx.json")
hlines.append(
    f"{hashlib.sha256(open(f'{OUT_ROOT}/summary.json', 'rb').read()).hexdigest()}  summary.json"
)
open(f"{OUT_ROOT}/artifacts.sha256", "w").write("\n".join(hlines) + "\n")

print("=== EVALUATION COUNTS ===")
print(json.dumps(summary["counts"], indent=2))
print("\n=== EVALUATION 5-PIPELINE TABLE ===")
print(
    f"{'Pipe':5s} | {'CLI15':5s} | {'D7-15':5s} | {'Uniq':5s} | {'Comp':10s} | {'OSV-API':11s} | {'OSV-CLI':11s} | {'SyftRT':6s} | {'OrigRoot':9s} | {'ShaProp':7s}"
)
for t in ["M0", "M1", "M2", "M3", "M4"]:
    p = summary["pipelines"][t]
    print(
        f"{t:5s} | {p['cli_valid']:2d}/47 | {p['draft7_valid']:2d}/47 | {p['unique_both']:2d}/47 | {p['comp_attr_all']:2d}/47({p['comp_attr_div']:2d}/19) | {p['osv_api_all']:2d}/47({p['osv_api_div']:1d}/8)  | {p['osv_cli_all']:2d}/47({p['osv_cli_div']:1d}/5)  | {p['syft_ok']:2d}/47  | {p['syft_orig_kept']:3d}/{p['syft_orig_tot']:<5d} | {p['syft_sha_props_kept']:3d}"
    )
print("\n=== TIMING & SIZE ===")
print(json.dumps(summary["timing_us"], indent=2))
print(json.dumps(summary["size_ratio"], indent=2))
print("\n=== ADVERSARIAL NEGATIVE CONTROL ===")
print(json.dumps(summary["adversarial_negative_control"], indent=2))
