"""Offline replay of the fusion algorithm on published or restored inputs."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import argparse
import json

from fusion import (
    wheel_sbom_fuse_v4,
    decode_m4_fuse,
    extract_nonroot_comps,
    extract_all_purls,
    project_advisories_from_purls,
    score_per_wheel_attribution,
    check_uniqueness,
    check_m4_edge_preservation,
)

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"


def require(value, message):
    if not value:
        raise ValueError(message)


def artifacts(package, source):
    docs = {}
    for platform, wheel in sorted(package["platforms"].items()):
        for i, info in enumerate(wheel["docs"]):
            key = (wheel["wheel_sha256"], i)
            raw = (source / "sboms" / info["file"]).read_bytes()
            require(sha256(raw).hexdigest() == info["doc_sha256"], info["file"])
            if key not in docs:
                docs[key] = dict(
                    wheel_sha256=key[0],
                    wheel_filename=wheel["wheel_filename"],
                    doc_idx=i,
                    platforms=[],
                    raw_doc=json.loads(raw),
                )
            docs[key]["platforms"].append(platform)
    return list(docs.values())


def run(originals):
    source = ROOT / "output/originals" if originals else DATA
    out = ROOT / "output" / ("replay-original" if originals else "replay")
    packages = json.loads((source / "sboms_manifest.json").read_text())["packages"]
    summary = json.loads((DATA / "summary.json").read_text())
    rows = {r["package"]: r for r in summary["per_release"]}
    osv = json.loads((DATA / "expanded_scan.json").read_text())["vulns"]
    digests = {
        x.split()[1]: x.split()[0]
        for x in (DATA / "original-digests.txt").read_text().splitlines()
    }
    unique = set()
    checked = doc_count = div = api_div = 0
    require(len(packages) == 48, "cohort size")
    for package in packages:
        name = package["package"]
        docs = artifacts(package, source)
        unique.update((x["wheel_sha256"], x["doc_idx"]) for x in docs)
        if len(package["platforms"]) < 2:
            continue
        v = package["version"]
        merged, repairs, synthetic, _ = wheel_sbom_fuse_v4(name, v, docs)
        ref = rows[name]
        require(
            (repairs, synthetic) == (ref["repaired_purls"], ref["n_synthetic_roots"]),
            name,
        )
        require(all(check_uniqueness(merged)), name + " references")
        require(check_m4_edge_preservation(merged, docs) == (0, 0), name + " edges")
        by_component = defaultdict(set)
        by_api = defaultdict(set)
        for d in docs:
            sh = d["wheel_sha256"]
            by_component[sh].update(extract_nonroot_comps(d["raw_doc"]))
            by_api[sh].update(
                x for p in extract_all_purls(d["raw_doc"]) for x in osv.get(p, [])
            )
        keys = set(by_component)
        components, purls = decode_m4_fuse(merged, keys)
        api = project_advisories_from_purls(purls, osv)
        for gold, observed in ((by_component, components), (by_api, api)):
            require(
                score_per_wheel_attribution(gold, observed, keys)[0],
                name + " attribution",
            )
        diverges = (
            len({frozenset(c[2] for c in cs if c[2]) for cs in by_component.values()})
            > 1
        )
        differs = len({frozenset(advs) for advs in by_api.values()}) > 1
        require(
            (diverges, differs) == (ref["is_purl_div"], ref["is_api_div"]),
            name + " divergence",
        )
        div += diverges
        api_div += differs
        checked += 1
        doc_count += len(docs)
        payload = json.dumps(merged, separators=(",", ":")).encode()
        slug = name + "__" + v
        if originals:
            require(
                sha256(payload).hexdigest() == digests[f"work/{slug}/m4_fuse.cdx.json"],
                slug + " digest",
            )
        out.mkdir(parents=True, exist_ok=True)
        (out / (slug + ".cdx.json")).write_bytes(payload)
    require(
        (checked, len(unique), doc_count, div, api_div) == (47, 169, 168, 19, 8),
        "totals",
    )
    print(
        f"Fusion and attribution passed on {checked} releases ({doc_count} documents)."
    )
    print(f"Component divergence {div}/{checked}, API divergence {api_div}/{checked}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--originals", action="store_true")
    run(parser.parse_args().originals)
