import json, collections, pathlib

base = pathlib.Path(__file__).resolve().parent / "data"
scan = json.load(open(base / "expanded_scan.json"))
v4 = json.load(open(base / "summary.json"))
manifest = json.load(open(base / "sboms_manifest.json"))
vulns = scan["vulns"]
PLATS = [
    "manylinux_x86_64",
    "manylinux_aarch64",
    "musllinux_x86_64",
    "musllinux_aarch64",
    "macosx_arm64",
    "win_amd64",
]


def load_doc_purls(doc_file):
    d = json.load(open(base / "sboms" / doc_file))
    purls = set()
    mc = d.get("metadata", {}).get("component") or {}
    if mc.get("purl"):
        purls.add(mc["purl"])

    def walk(comps):
        for c in comps or []:
            if c.get("purl"):
                purls.add(c["purl"])
            walk(c.get("components"))

    walk(mc.get("components"))
    walk(d.get("components"))
    return purls, d


man_by_pkg = {p["package"]: p for p in manifest["packages"]}
v4_by_pkg = {r["package"]: r for r in v4["per_release"]}

gen_by_pkg = {}
for p in manifest["packages"]:
    pkg = p["package"]
    gens = set()
    for pl, info in p["platforms"].items():
        for t in info.get("tools", []):
            gens.add(t)
        for doc in info.get("docs", []):
            ip = doc["inner_path"]
            if "generate-sbom" in ip or (
                pkg == "pillow" and doc["specVersion"] == "1.7"
            ):
                gens.add("generate-sbom.py")
            elif pkg == "cryptography" and ip.endswith("/sbom.json"):
                gens.add("custom-openssl")
    gen_by_pkg[pkg] = sorted(gens)

print("=== 1. EXACT 6-PLATFORM MATRIX FOR 8 API-DIV + PILLOW (API/CLI) ===")
targets = [
    "psycopg2-binary",
    "uv",
    "maturin",
    "safetensors",
    "ruff",
    "scipy",
    "scs",
    "psycopg-binary",
    "pillow",
]
print(f"  {'Package':18s} {'Ver':7s} | " + " | ".join(f"{pl[:9]:>9s}" for pl in PLATS))
for pkg in targets:
    p = man_by_pkg[pkg]
    r = v4_by_pkg[pkg]
    cells = []
    for pl in PLATS:
        info = p["platforms"].get(pl)
        if not info:
            cells.append("--")
            continue
        all_purls = set()
        for doc in info["docs"]:
            dp, _ = load_doc_purls(doc["file"])
            all_purls |= dp
        advs = set()
        for u in all_purls:
            advs.update(vulns.get(u, []))
        cli_cnt = len(r["gt_osv_cli_by_wheel"].get(info["wheel_sha256"], []))
        cells.append(f"{len(advs)}/{cli_cnt}")
    print(f"  {pkg:18s} {p['version']:7s} | " + " | ".join(f"{c:>9s}" for c in cells))

print("\n=== 2. ALL 19 PURL-DIVERGENT RELEASES (EXACT PER-PLATFORM NON-ROOT PURLS) ===")
div19 = []
for r in v4["per_release"]:
    if not r["is_purl_div"]:
        continue
    pkg, ver = r["package"], r["version"]
    p = man_by_pkg[pkg]
    norm_pkg = pkg.lower().replace("_", "-")
    plat_nr = {}
    plat_adv = {}
    for pl in PLATS:
        info = p["platforms"].get(pl)
        if not info:
            continue
        all_p = set()
        for doc in info["docs"]:
            dp, _ = load_doc_purls(doc["file"])
            all_p |= dp
        nr = {
            u
            for u in all_p
            if not (
                u.startswith("pkg:pypi/")
                and u.split("/")[1].split("@")[0].lower().replace("_", "-") == norm_pkg
            )
        }
        plat_nr[pl] = nr
        adv = set()
        for u in all_p:
            adv.update(vulns.get(u, []))
        plat_adv[pl] = adv
    cnts = [len(s) for s in plat_nr.values()]
    union_p = set().union(*plat_nr.values())
    inter_p = set.intersection(*plat_nr.values())
    pls = list(plat_nr.keys())
    min_j = 1.0
    for i in range(len(pls)):
        for j in range(i + 1, len(pls)):
            a, b = plat_nr[pls[i]], plat_nr[pls[j]]
            jac = len(a & b) / len(a | b) if (a | b) else 1.0
            if jac < min_j:
                min_j = jac
    div19.append(
        {
            "pkg": pkg,
            "ver": ver,
            "n_plats": len(plat_nr),
            "n_uwhl": r["n_unique_wheels"],
            "min_nr": min(cnts),
            "max_nr": max(cnts),
            "union": len(union_p),
            "diff": len(union_p - inter_p),
            "min_j": min_j,
            "api_min": min(len(a) for a in plat_adv.values()),
            "api_max": max(len(a) for a in plat_adv.values()),
            "gens": gen_by_pkg[pkg],
            "per_plat": {pl: len(plat_nr[pl]) for pl in plat_nr},
        }
    )

div19.sort(key=lambda x: (-x["diff"], x["min_j"], x["pkg"]))
for d in div19:
    print(
        f"  {d['pkg']:24s} {d['ver']:8s} p={d['n_plats']} min={d['min_nr']:3d} max={d['max_nr']:3d} U={d['union']:3d} diff={d['diff']:3d} minJ={d['min_j']:.2f} api={d['api_min']}-{d['api_max']} gen={d['gens']}"
    )

print(
    "\n=== 3. PROXY REUSE ERROR SIMULATION (COPY manylinux_x86_64 -> OTHER SBOM-BEARING PLATFORMS) ==="
)
proxy_rels = 0
no_x86_rels = 0
target_slots = 0
dep_err_rels = 0
dep_err_slots = 0
dep_fn_total = 0
dep_fp_total = 0
adv_err_rels = 0
adv_err_slots = 0
adv_fn_total = 0
adv_fp_total = 0
by_target_plat = collections.defaultdict(
    lambda: {
        "slots": 0,
        "dep_err": 0,
        "dep_fn": 0,
        "dep_fp": 0,
        "adv_err": 0,
        "adv_fn": 0,
        "adv_fp": 0,
    }
)

for r in v4["per_release"]:
    pkg = r["package"]
    p = man_by_pkg[pkg]
    if "manylinux_x86_64" not in p["platforms"]:
        no_x86_rels += 1
        continue
    proxy_rels += 1
    norm_pkg = pkg.lower().replace("_", "-")
    src_all = set()
    for doc in p["platforms"]["manylinux_x86_64"]["docs"]:
        dp, _ = load_doc_purls(doc["file"])
        src_all |= dp
    src_nr = {
        u
        for u in src_all
        if not (
            u.startswith("pkg:pypi/")
            and u.split("/")[1].split("@")[0].lower().replace("_", "-") == norm_pkg
        )
    }
    src_adv = set()
    for u in src_all:
        src_adv.update(vulns.get(u, []))
    r_de, r_ae = False, False
    for pl in PLATS:
        if pl == "manylinux_x86_64" or pl not in p["platforms"]:
            continue
        target_slots += 1
        by_target_plat[pl]["slots"] += 1
        tgt_all = set()
        for doc in p["platforms"][pl]["docs"]:
            dp, _ = load_doc_purls(doc["file"])
            tgt_all |= dp
        tgt_nr = {
            u
            for u in tgt_all
            if not (
                u.startswith("pkg:pypi/")
                and u.split("/")[1].split("@")[0].lower().replace("_", "-") == norm_pkg
            )
        }
        tgt_adv = set()
        for u in tgt_all:
            tgt_adv.update(vulns.get(u, []))
        fn_d, fp_d = len(tgt_nr - src_nr), len(src_nr - tgt_nr)
        fn_a, fp_a = len(tgt_adv - src_adv), len(src_adv - tgt_adv)
        if fn_d or fp_d:
            r_de = True
            dep_err_slots += 1
            dep_fn_total += fn_d
            dep_fp_total += fp_d
            by_target_plat[pl]["dep_err"] += 1
            by_target_plat[pl]["dep_fn"] += fn_d
            by_target_plat[pl]["dep_fp"] += fp_d
        if fn_a or fp_a:
            r_ae = True
            adv_err_slots += 1
            adv_fn_total += fn_a
            adv_fp_total += fp_a
            by_target_plat[pl]["adv_err"] += 1
            by_target_plat[pl]["adv_fn"] += fn_a
            by_target_plat[pl]["adv_fp"] += fp_a
    if r_de:
        dep_err_rels += 1
    if r_ae:
        adv_err_rels += 1

print(f"proxy_rels={proxy_rels}/47 (no_x86={no_x86_rels}), target_slots={target_slots}")
print(
    f"DEP: {dep_err_rels}/{proxy_rels} rels, {dep_err_slots}/{target_slots} slots, FN={dep_fn_total}, FP={dep_fp_total}"
)
print(
    f"ADV: {adv_err_rels}/{proxy_rels} rels, {adv_err_slots}/{target_slots} slots, FN={adv_fn_total}, FP={adv_fp_total}"
)
for pl in PLATS[1:]:
    s = by_target_plat[pl]
    print(
        f"  {pl:20s}: slots={s['slots']:2d} | dep_err={s['dep_err']:2d} (FN={s['dep_fn']:3d}, FP={s['dep_fp']:3d}) | adv_err={s['adv_err']:2d} (FN={s['adv_fn']:2d}, FP={s['adv_fp']:2d})"
    )

print("\n=== 4. M0 DUPLICATE BOM-REF DOCS (81/168) BY GENERATOR ===")
dup_by_gen = collections.Counter()
tot_by_gen = collections.Counter()
seen_docs = set()
for r in v4["per_release"]:
    pkg = r["package"]
    p = man_by_pkg[pkg]
    for pl, info in p["platforms"].items():
        wsha = info["wheel_sha256"]
        for idx, doc in enumerate(info["docs"]):
            key = (wsha, idx)
            if key in seen_docs:
                continue
            seen_docs.add(key)
            _, dj = load_doc_purls(doc["file"])
            ip = doc["inner_path"]
            if "auditwheel" in ip:
                g = "auditwheel"
            elif pkg == "pillow" and doc["specVersion"] == "1.7":
                g = "generate-sbom.py"
            elif pkg == "cryptography" and ip.endswith("/sbom.json"):
                g = "custom-openssl"
            else:
                g = "cargo-cyclonedx"
            tot_by_gen[g] += 1
            refs = []
            mc = dj.get("metadata", {}).get("component") or {}
            if mc.get("bom-ref"):
                refs.append(mc["bom-ref"])

            def walk_r(cs):
                for c in cs or []:
                    if c.get("bom-ref"):
                        refs.append(c["bom-ref"])
                    walk_r(c.get("components"))

            walk_r(mc.get("components"))
            walk_r(dj.get("components"))
            if len(refs) != len(set(refs)):
                dup_by_gen[g] += 1

for g in sorted(tot_by_gen):
    print(f"  {g:20s}: dup={dup_by_gen[g]:2d} / {tot_by_gen[g]:2d}")

print("\n=== 5. ALL 48 ADOPTER NAMES ===")
print(sorted(man_by_pkg.keys()))

print("\n=== 6. CHECK REPAIRED PURLS BY PACKAGE ===")
for r in v4["per_release"]:
    if r["repaired_purls"] > 0:
        print(
            f"  {r['package']}=={r['version']}: repaired={r['repaired_purls']} props={r['raw_purl_props']}"
        )

# Save compact json for figure generation!
out = {
    "div19": div19,
    "proxy": {
        "proxy_rels": proxy_rels,
        "no_x86_rels": no_x86_rels,
        "target_slots": target_slots,
        "dep_err_rels": dep_err_rels,
        "dep_err_slots": dep_err_slots,
        "dep_fn": dep_fn_total,
        "dep_fp": dep_fp_total,
        "adv_err_rels": adv_err_rels,
        "adv_err_slots": adv_err_slots,
        "adv_fn": adv_fn_total,
        "adv_fp": adv_fp_total,
        "by_target": dict(by_target_plat),
    },
    "dup_by_gen": {
        g: {"dup": dup_by_gen[g], "tot": tot_by_gen[g]} for g in sorted(tot_by_gen)
    },
}
output = base.parent / "output"
output.mkdir(exist_ok=True)
(output / "analysis.json").write_text(json.dumps(out, indent=2))
if out != json.loads((base / "analysis.json").read_text()):
    raise ValueError("Analysis differs from the frozen results")
print("Matched the archived analysis.")
