"""WheelSBOM-Fuse, attribution scoring and dependency checks."""

import copy
import re
import time
import urllib.parse
from collections import Counter, defaultdict


def canon_purl(u):
    return urllib.parse.unquote(u or "").split("?")[0]


ALPINE_SPLIT_RE = re.compile(r"^pkg:apk/alpine/([a-z0-9._+-]+)@(libs)-([0-9].*)$")


def repair_apk_purl(purl):
    if not purl:
        return purl, False
    m = ALPINE_SPLIT_RE.match(purl)
    if m:
        base, subpkg, ver = m.groups()
        return f"pkg:apk/alpine/{base}-{subpkg}@{ver}", True
    return purl, False


def check_uniqueness(doc):
    refs = []
    mr = (doc.get("metadata") or {}).get("component") or {}
    if mr.get("bom-ref"):
        refs.append(mr["bom-ref"])

    def w(c):
        if isinstance(c, dict):
            if c.get("bom-ref"):
                refs.append(c["bom-ref"])
            for s in c.get("components") or []:
                w(s)

    for s in mr.get("components") or []:
        w(s)
    for c in doc.get("components") or []:
        w(c)
    drefs = [x.get("ref") for x in doc.get("dependencies") or [] if x.get("ref")]
    ref_set = set(refs)
    dangling = False
    for x in doc.get("dependencies") or []:
        r = x.get("ref")
        if r and r not in ref_set:
            dangling = True
        for ch in x.get("dependsOn") or []:
            if ch not in ref_set:
                dangling = True
    return (len(refs) == len(ref_set)), (len(drefs) == len(set(drefs))), (not dangling)


def extract_nonroot_comps(doc, apply_repair=True):
    """Uniform non-root component extractor including metadata.component.components[]."""
    root = (doc.get("metadata") or {}).get("component") or {}
    rnv = (str(root.get("name") or "").lower(), str(root.get("version") or ""))
    out = set()

    def w(c):
        if not isinstance(c, dict):
            return
        nv = (str(c.get("name") or "").lower(), str(c.get("version") or ""))
        purl = c.get("purl") or ""
        if apply_repair:
            purl = repair_apk_purl(purl)[0]
        if nv != rnv:
            out.add((nv[0], nv[1], purl))
        for s in c.get("components") or []:
            w(s)

    for s in root.get("components") or []:
        w(s)
    for c in doc.get("components") or []:
        w(c)
    return out


def extract_all_purls(doc, apply_repair=True):
    out = set()

    def w(c):
        if not isinstance(c, dict):
            return
        u = c.get("purl") or ""
        if u:
            out.add(repair_apk_purl(u)[0] if apply_repair else u)
        for s in c.get("components") or []:
            w(s)

    root = (doc.get("metadata") or {}).get("component") or {}
    w(root)
    for c in doc.get("components") or []:
        w(c)
    return out


def wheel_sbom_fuse_v4(pkg, ver, unique_artifacts):
    """
    WheelSBOM-Fuse v4:
    - Deduplicates by unique physical artifact (wheel_sha256, doc_idx) so multi-platform-tagged
      wheels (e.g. uv, maturin) appear once with wheelsbom:wheel:platforms listing all platforms.
    - Non-reserved CycloneDX Property Taxonomy namespace: wheelsbom:wheel:* and wheelsbom:repair:raw_purl.
    - Synthesizes missing metadata.component.name (flagged via wheelsbom:synthetic_root_name=true)
      for strict CycloneDX 1.5 Draft7 JSON Schema compliance.
    - Single canonical final_ref_map shared identically across components[] and dependencies[],
      with collision handling for repeated identifiers.
    """
    t0 = time.perf_counter()
    top_comps = []
    dep_map = {}
    top_refs = []
    total_repaired = 0
    synthetic_roots = 0
    global_used_refs = {f"release:{pkg}@{ver}"}

    for a in unique_artifacts:
        sha12 = a["wheel_sha256"][:12]
        prefix = f"whl:{sha12}:d{a['doc_idx']}"
        d = copy.deepcopy(a["raw_doc"])
        meta = d.setdefault("metadata", {})
        root = meta.get("component")
        if not isinstance(root, dict):
            root = {}
            meta["component"] = root
        if not root.get("type"):
            root["type"] = "library"

        props = root.setdefault("properties", [])
        if not root.get("name"):
            root["name"] = pkg
            synthetic_roots += 1
            props.append({"name": "wheelsbom:synthetic_root_name", "value": "true"})

        for pk, pv in [
            ("wheelsbom:wheel:sha256", a["wheel_sha256"]),
            ("wheelsbom:wheel:platforms", ",".join(sorted(a["platforms"]))),
            ("wheelsbom:wheel:filename", a["wheel_filename"]),
            ("wheelsbom:wheel:doc_index", str(a["doc_idx"])),
        ]:
            props.append({"name": pk, "value": pv})

        # First-pass deterministic final ref allocation per original bom-ref
        final_ref_map = {}
        auto_n = [0]

        def alloc_final_ref(orig_ref):
            if not orig_ref:
                auto_n[0] += 1
                orig_ref = f"auto_{auto_n[0]}"
            if orig_ref in final_ref_map:
                return final_ref_map[orig_ref]
            base = f"{prefix}::{orig_ref}"
            cand = base
            k = 2
            while cand in global_used_refs:
                cand = f"{base}#{k}"
                k += 1
            global_used_refs.add(cand)
            final_ref_map[orig_ref] = cand
            return cand

        def alloc_distinct_clone_ref(orig_ref):
            base = f"{prefix}::{orig_ref or 'auto'}"
            cand = base
            k = 2
            while cand in global_used_refs:
                cand = f"{base}#{k}"
                k += 1
            global_used_refs.add(cand)
            return cand

        orig_root_ref = (
            root.get("bom-ref") or root.get("purl") or root.get("name") or "root"
        )
        root_ref = alloc_final_ref(orig_root_ref)
        root["bom-ref"] = root_ref

        if root.get("purl"):
            fp, chg = repair_apk_purl(root["purl"])
            if chg:
                props.append(
                    {"name": "wheelsbom:repair:raw_purl", "value": root["purl"]}
                )
                root["purl"] = fp
                total_repaired += 1

        r_nv = (str(root.get("name") or "").lower(), str(root.get("version") or ""))
        seen_in_doc = set()
        assigned_in_doc = {root_ref}

        def clean_tree(clist):
            nonlocal total_repaired
            res = []
            for c in clist or []:
                if not isinstance(c, dict):
                    continue
                if not c.get("type"):
                    c["type"] = "library"
                if not c.get("name"):
                    c["name"] = c.get("purl") or c.get("bom-ref") or "unnamed"
                if c.get("purl"):
                    fp, chg = repair_apk_purl(c["purl"])
                    if chg:
                        c.setdefault("properties", []).append(
                            {"name": "wheelsbom:repair:raw_purl", "value": c["purl"]}
                        )
                        c["purl"] = fp
                        total_repaired += 1
                nv = (str(c.get("name") or "").lower(), str(c.get("version") or ""))
                orig_cref = c.get("bom-ref")
                if nv == r_nv and not c.get("components"):
                    if orig_cref:
                        final_ref_map[orig_cref] = root_ref
                    continue
                sig = (nv[0], nv[1], c.get("purl") or "", orig_cref or "")
                if sig in seen_in_doc and not c.get("components"):
                    continue
                seen_in_doc.add(sig)
                key = orig_cref or c.get("purl") or c.get("name")
                cand = alloc_final_ref(key)
                if cand in assigned_in_doc:
                    cand = alloc_distinct_clone_ref(key)
                assigned_in_doc.add(cand)
                c["bom-ref"] = cand
                if c.get("components"):
                    c["components"] = clean_tree(c["components"])
                res.append(c)
            return res

        sub_from_root = clean_tree(root.get("components") or [])
        sub_from_top = clean_tree(d.get("components") or [])
        merged_subs = sub_from_root + sub_from_top
        if merged_subs:
            root["components"] = merged_subs
        else:
            root.pop("components", None)

        top_comps.append(root)
        top_refs.append(root_ref)

        # Remap every dependency using the exact same final_ref_map (only keeping edges whose endpoints exist)
        for dep in d.get("dependencies") or []:
            if not isinstance(dep, dict) or not dep.get("ref"):
                continue
            old_r = dep["ref"]
            nr = final_ref_map.get(old_r)
            if not nr:
                continue
            cur = dep_map.setdefault(nr, [])
            for child in dep.get("dependsOn") or []:
                nc = final_ref_map.get(child)
                if nc and nc not in cur:
                    cur.append(nc)

    deps_list = [{"ref": f"release:{pkg}@{ver}", "dependsOn": top_refs}]
    for r, ds_on in dep_map.items():
        if ds_on:
            deps_list.append({"ref": r, "dependsOn": ds_on})
        else:
            deps_list.append({"ref": r})

    fused = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"release:{pkg}@{ver}",
                "name": pkg,
                "version": ver,
                "purl": f"pkg:pypi/{pkg}@{ver}",
            }
        },
        "components": top_comps,
        "dependencies": deps_list,
    }
    return fused, total_repaired, synthetic_roots, (time.perf_counter() - t0) * 1e6


def score_per_wheel_attribution(gt_by_wheel, pred_by_wheel, all_wheel_shas):
    """
    Uniform attribution evaluator:
    Compares recovered wheel_sha256 -> set(items) against frozen M0 ground truth.
    Returns (exact_ok, n_fp_bleed, n_fn_omit, n_unassignable).
    """
    if pred_by_wheel is None:
        return False, 0, 0, len(all_wheel_shas)
    fp = 0
    fn = 0
    un = 0
    for sh in all_wheel_shas:
        if sh not in pred_by_wheel or pred_by_wheel[sh] is None:
            un += 1
            continue
        g = gt_by_wheel.get(sh, set())
        p = pred_by_wheel[sh]
        fp += len(p - g)
        fn += len(g - p)
    return (fp == 0 and fn == 0 and un == 0), fp, fn, un


def decode_m1_flat(doc, all_wheel_shas):
    """Flat merge has no per-wheel containers: consumer can only pool all components across every wheel."""
    pooled_comps = extract_nonroot_comps(doc, apply_repair=True)
    pooled_purls = extract_all_purls(doc, apply_repair=True)
    return {sh: pooled_comps for sh in all_wheel_shas}, {
        sh: pooled_purls for sh in all_wheel_shas
    }


def decode_m2_hier(doc, all_wheel_shas):
    """Native hierarchical merge carries no wheel SHA-256 or platform identifier on identically named roots."""
    # Check if any top-level component carries an explicit wheel SHA-256 or unambiguous wheel filename/tag
    by_comp = {}
    by_purl = {}
    for c in doc.get("components") or []:
        props = {
            p["name"]: p["value"]
            for p in c.get("properties") or []
            if isinstance(p, dict)
        }
        sh = props.get("wheelsbom:wheel:sha256") or props.get("cdx:wheel:sha256")
        if sh and sh in all_wheel_shas:
            by_comp.setdefault(sh, set()).update(
                extract_nonroot_comps(
                    {"metadata": {"component": c}, "components": []}, apply_repair=True
                )
            )
            by_purl.setdefault(sh, set()).update(
                extract_all_purls(
                    {"metadata": {"component": c}, "components": []}, apply_repair=True
                )
            )
    if len(by_comp) == 0:
        return None, None
    return by_comp, by_purl


def decode_m3_group(doc, all_wheel_shas):
    """Group-prefixed merge encodes whl-<sha12>-d<idx> in component.group."""
    sha12_to_full = {sh[:12]: sh for sh in all_wheel_shas}
    by_comp = defaultdict(set)
    by_purl = defaultdict(set)
    for c in doc.get("components") or []:
        grp = c.get("group") or ""
        m = re.match(r"^whl-([0-9a-f]{12})-d\d+$", grp)
        if not m:
            continue
        sh = sha12_to_full.get(m.group(1))
        if not sh:
            continue
        subdoc = {"metadata": {"component": c}, "components": []}
        by_comp[sh].update(extract_nonroot_comps(subdoc, apply_repair=True))
        by_purl[sh].update(extract_all_purls(subdoc, apply_repair=True))
    if not by_comp:
        return None, None
    return dict(by_comp), dict(by_purl)


def decode_m4_fuse(doc, all_wheel_shas):
    """WheelSBOM-Fuse encodes full wheelsbom:wheel:sha256 directly on each wheel container."""
    by_comp = defaultdict(set)
    by_purl = defaultdict(set)
    for c in doc.get("components") or []:
        props = {
            p["name"]: p["value"]
            for p in c.get("properties") or []
            if isinstance(p, dict)
        }
        sh = props.get("wheelsbom:wheel:sha256")
        if not sh or sh not in all_wheel_shas:
            continue
        subdoc = {"metadata": {"component": c}, "components": []}
        by_comp[sh].update(extract_nonroot_comps(subdoc, apply_repair=True))
        by_purl[sh].update(extract_all_purls(subdoc, apply_repair=True))
    if not by_comp:
        return None, None
    return dict(by_comp), dict(by_purl)


def project_advisories_from_purls(purls_by_wheel, vuln_map_by_purl):
    if purls_by_wheel is None:
        return None
    out = {}
    for sh, pset in purls_by_wheel.items():
        v = set()
        for u in pset:
            cu = canon_purl(u)
            if u in vuln_map_by_purl:
                v.update(vuln_map_by_purl[u])
            elif cu in vuln_map_by_purl:
                v.update(vuln_map_by_purl[cu])
        out[sh] = v
    return out


def check_m4_edge_preservation(m4_doc, unique_arts):
    """Verify every original dependency edge (between valid components in each unique doc) survives in m4_doc."""
    # Build set of all edges in m4_doc
    m4_edges = defaultdict(set)
    for dep in m4_doc.get("dependencies") or []:
        r = dep.get("ref")
        for ch in dep.get("dependsOn") or []:
            m4_edges[r].add(ch)
    # Build set of all component bom-refs per (sha256, doc_idx) container in m4_doc
    containers = {}
    for c in m4_doc.get("components") or []:
        props = {
            p["name"]: p["value"]
            for p in c.get("properties") or []
            if isinstance(p, dict)
        }
        key = (
            props.get("wheelsbom:wheel:sha256"),
            props.get("wheelsbom:wheel:doc_index"),
        )
        containers[key] = c
    missing_root_edges = 0
    missing_total_edges = 0
    for a in unique_arts:
        d = a["raw_doc"]
        key = (a["wheel_sha256"], str(a["doc_idx"]))
        c = containers.get(key)
        if not c:
            missing_root_edges += 1
            continue
        root_ref = c["bom-ref"]
        orig_root = (d.get("metadata") or {}).get("component") or {}
        orig_root_ref = (
            orig_root.get("bom-ref")
            or orig_root.get("purl")
            or orig_root.get("name")
            or "root"
        )
        # Check whether original doc had non-empty edges from root_ref
        orig_root_children = set()
        for dep in d.get("dependencies") or []:
            if dep.get("ref") == orig_root_ref:
                orig_root_children.update(dep.get("dependsOn") or [])
        if orig_root_children and not m4_edges.get(root_ref):
            missing_root_edges += 1
        # Count total original valid edges (edges whose endpoints existed in raw doc)
        prefix = f"whl:{a['wheel_sha256'][:12]}:d{a['doc_idx']}::"
        # Map suffix -> scoped ref present in container
        present_suffixes = set()

        def collect(node):
            br = node.get("bom-ref") or ""
            if br.startswith(prefix):
                present_suffixes.add(br[len(prefix) :].split("#")[0])
            for s in node.get("components") or []:
                collect(s)

        collect(c)
        for dep in d.get("dependencies") or []:
            r = dep.get("ref")
            if r not in present_suffixes:
                continue
            src_ref = root_ref if r == orig_root_ref else f"{prefix}{r}"
            for ch in dep.get("dependsOn") or []:
                if ch not in present_suffixes:
                    continue
                dst_ref = root_ref if ch == orig_root_ref else f"{prefix}{ch}"
                if dst_ref not in m4_edges.get(src_ref, set()):
                    missing_total_edges += 1
    return missing_root_edges, missing_total_edges
