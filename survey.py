import concurrent.futures
import io
import json
import os
import re
import struct
import time
import urllib.request
import zipfile
from collections import defaultdict

from pathlib import Path

out_dir = Path(__file__).resolve().parent / "output" / "survey"
out_dir.mkdir(parents=True, exist_ok=False)
CANDIDATES = [
    "cryptography",
    "numpy",
    "scipy",
    "pillow",
    "lxml",
    "psycopg2-binary",
    "psycopg-binary",
    "orjson",
    "pydantic-core",
    "pyyaml",
    "markupsafe",
    "bcrypt",
    "pynacl",
    "cffi",
    "grpcio",
    "protobuf",
    "pyarrow",
    "pandas",
    "matplotlib",
    "scikit-learn",
    "opencv-python-headless",
    "shapely",
    "pyproj",
    "rasterio",
    "fiona",
    "h5py",
    "netcdf4",
    "tables",
    "numba",
    "llvmlite",
    "uvloop",
    "httptools",
    "websockets",
    "aiohttp",
    "yarl",
    "multidict",
    "frozenlist",
    "propcache",
    "ujson",
    "msgpack",
    "cbor2",
    "zstandard",
    "lz4",
    "brotli",
    "pycryptodome",
    "pycryptodomex",
    "argon2-cffi-bindings",
    "rpds-py",
    "tiktoken",
    "tokenizers",
    "safetensors",
    "polars",
    "duckdb",
    "sqlalchemy",
    "greenlet",
    "gevent",
    "psutil",
    "regex",
    "rapidfuzz",
    "levenshtein",
    "fonttools",
    "pymupdf",
    "pypdfium2",
    "pdfminer-six",
    "av",
    "imageio-ffmpeg",
    "soundfile",
    "pyaudio",
    "cchardet",
    "charset-normalizer",
    "kiwisolver",
    "contourpy",
    "statsmodels",
    "lightgbm",
    "xgboost",
    "catboost",
    "cvxpy",
    "ecos",
    "osqp",
    "scs",
    "igraph",
    "pycairo",
    "pygobject",
    "pycurl",
    "confluent-kafka",
    "mysqlclient",
    "pyodbc",
    "cx-oracle",
    "oracledb",
    "pymongo",
    "redis",
    "hiredis",
    "pyzmq",
    "pycares",
    "dnspython",
    "dulwich",
    "pygit2",
    "pynput",
    "setproctitle",
    "xxhash",
    "mmh3",
    "bitarray",
    "blosc2",
    "pytables",
    "cython",
    "pybind11",
    "cymem",
    "murmurhash",
    "preshed",
    "blis",
    "thinc",
    "spacy",
    "lxml-html-clean",
    "pendulum",
    "jiter",
    "nh3",
    "cryptography-vectors",
    "watchfiles",
    "ruff",
    "uv",
    "maturin",
]

PLAT_TARGETS = {
    "manylinux_x86_64": lambda fn: "manylinux" in fn
    and ("x86_64" in fn)
    and fn.endswith(".whl"),
    "manylinux_aarch64": lambda fn: "manylinux" in fn
    and ("aarch64" in fn)
    and fn.endswith(".whl"),
    "musllinux_x86_64": lambda fn: "musllinux" in fn
    and ("x86_64" in fn)
    and fn.endswith(".whl"),
    "musllinux_aarch64": lambda fn: "musllinux" in fn
    and ("aarch64" in fn)
    and fn.endswith(".whl"),
    "macosx_arm64": lambda fn: "macosx" in fn
    and ("arm64" in fn or "universal2" in fn)
    and fn.endswith(".whl"),
    "win_amd64": lambda fn: "win_amd64" in fn and fn.endswith(".whl"),
}


def http_get(url, headers=None, timeout=15):
    req = urllib.request.Request(
        url, headers=headers or {"User-Agent": "wheel-sbom-study/1.0"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def extract_sboms_via_range(url, size):
    """Read ONLY the ZIP central directory via HTTP Range (fast, ~10-64KB!) and fetch ONLY .dist-info/sboms/* entries!"""
    # 1. Fetch last min(size, 65536) bytes for EOCD + Central Directory
    tail_len = min(size, 65536)
    tail = http_get(
        url,
        headers={
            "Range": f"bytes={size - tail_len}-{size - 1}",
            "User-Agent": "wheel-sbom-study/1.0",
        },
    )
    eocd_pos = tail.rfind(b"PK\x05\x06")
    if eocd_pos < 0:
        return None
    cd_size, cd_offset = struct.unpack_from("<II", tail, eocd_pos + 12)
    # If CD wasn't fully inside tail, fetch exact CD bytes
    if cd_offset < size - tail_len:
        cd_bytes = http_get(
            url,
            headers={
                "Range": f"bytes={cd_offset}-{cd_offset + cd_size - 1}",
                "User-Agent": "wheel-sbom-study/1.0",
            },
        )
    else:
        start = cd_offset - (size - tail_len)
        cd_bytes = tail[start : start + cd_size]

    # Walk CD entries
    pos = 0
    sbom_entries = []
    while pos + 46 <= len(cd_bytes):
        if cd_bytes[pos : pos + 4] != b"PK\x01\x02":
            break
        # 10: method(H), 12: time(H), 14: date(H), 16: crc(I), 20: comp_sz(I), 24: uncomp_sz(I), 28: fn_len(H), 30: ex_len(H), 32: cm_len(H), 42: local_hdr_off(I)
        comp_method = struct.unpack_from("<H", cd_bytes, pos + 10)[0]
        comp_size, uncomp_size = struct.unpack_from("<II", cd_bytes, pos + 20)
        fn_len, ex_len, cm_len = struct.unpack_from("<HHH", cd_bytes, pos + 28)
        local_off = struct.unpack_from("<I", cd_bytes, pos + 42)[0]
        fname = cd_bytes[pos + 46 : pos + 46 + fn_len].decode("utf-8", errors="replace")
        pos += 46 + fn_len + ex_len + cm_len
        if ".dist-info/sboms/" in fname and not fname.endswith("/"):
            sbom_entries.append((fname, comp_method, comp_size, local_off))

    if not sbom_entries:
        return []

    import zlib

    docs = []
    for fname, method, csz, loff in sbom_entries:
        # Fetch local header + compressed payload
        chunk = http_get(
            url,
            headers={
                "Range": f"bytes={loff}-{loff + 30 + 256 + csz + 64}",
                "User-Agent": "wheel-sbom-study/1.0",
            },
        )
        l_fn_len, l_ex_len = struct.unpack_from("<HH", chunk, 26)
        data_start = 30 + l_fn_len + l_ex_len
        raw = chunk[data_start : data_start + csz]
        if method == 8:
            raw = zlib.decompress(raw, -15)
        try:
            docs.append({"path": fname, "doc": json.loads(raw.decode("utf-8"))})
        except Exception:
            pass
    return docs


def probe_package(pkg):
    try:
        meta = json.loads(http_get(f"https://pypi.org/pypi/{pkg}/json", timeout=12))
    except Exception:
        return None
    ver = meta["info"]["version"]
    urls = meta.get("urls", [])
    # Pick matching wheel for cp313 or cp312 or abi3 (same py tag preferred across platforms!)
    # Group by (py_tag, abi_tag) and pick the group covering the most target platforms
    by_tag = defaultdict(dict)
    for u in urls:
        fn = u["filename"]
        if not fn.endswith(".whl"):
            continue
        parts = fn[:-4].split("-")
        if len(parts) < 5:
            continue
        py_abi = (parts[2], parts[3])
        for pname, pred in PLAT_TARGETS.items():
            if pred(fn) and pname not in by_tag[py_abi]:
                by_tag[py_abi][pname] = u
    if not by_tag:
        return None
    # Prefer cp313/cp312/abi3 with max platform coverage
    best_tag = max(
        by_tag.keys(),
        key=lambda t: (
            len(by_tag[t]),
            "cp313" in t[0] or "abi3" in t[1],
            "cp312" in t[0],
        ),
    )
    chosen = by_tag[best_tag]
    if len(chosen) < 2:
        return None

    res = {
        "package": pkg,
        "version": ver,
        "py_abi": f"{best_tag[0]}-{best_tag[1]}",
        "platforms": {},
    }
    any_sbom = False
    for pname, u in chosen.items():
        try:
            docs = extract_sboms_via_range(u["url"], u["size"])
        except Exception:
            docs = None
        if docs:
            any_sbom = True
            purls = set()
            tools = set()
            for d in docs:
                doc = d["doc"]
                # Detect generator tool
                tinfo = (doc.get("metadata") or {}).get("tools")
                if isinstance(tinfo, list):
                    for t in tinfo:
                        if isinstance(t, dict) and t.get("name"):
                            tools.add(t["name"])
                elif isinstance(tinfo, dict):
                    for t in tinfo.get("components") or []:
                        if isinstance(t, dict) and t.get("name"):
                            tools.add(t["name"])

                def walk(c):
                    if isinstance(c, dict):
                        if c.get("purl"):
                            purls.add(c["purl"])
                        for sub in c.get("components") or []:
                            walk(sub)

                for comp in doc.get("components") or []:
                    walk(comp)
            res["platforms"][pname] = {
                "filename": u["filename"],
                "sha256": (u.get("digests") or {}).get("sha256"),
                "n_sboms": len(docs),
                "tools": sorted(tools),
                "purls": sorted(purls),
            }
        else:
            res["platforms"][pname] = {
                "filename": u["filename"],
                "sha256": (u.get("digests") or {}).get("sha256"),
                "n_sboms": 0,
                "tools": [],
                "purls": [],
            }
    return (
        res
        if any_sbom
        else {
            "package": pkg,
            "version": ver,
            "py_abi": f"{best_tag[0]}-{best_tag[1]}",
            "has_sbom": False,
            "n_plats": len(chosen),
        }
    )


t0 = time.time()
found = []
no_sbom = 0
with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
    for r in ex.map(probe_package, CANDIDATES):
        if r is None:
            continue
        if r.get("has_sbom") is False:
            no_sbom += 1
        else:
            found.append(r)

print(
    f"Scanned {len(CANDIDATES)} popular binary PyPI packages in {time.time()-t0:.1f}s"
)
print(f"Packages WITH embedded PEP 770 SBOMs: {len(found)} | Without SBOMs: {no_sbom}")

# Collect all unique PURLs + malformed APK PURLs + query live OSV
all_purls = sorted(
    {p for r in found for pl in r["platforms"].values() for p in pl["purls"]}
)
malformed_apk = []
for p in all_purls:
    if p.startswith("pkg:apk/alpine/") and "@" in p:
        name_part, ver_part = p[len("pkg:apk/alpine/") :].split("@", 1)
        if ver_part and ver_part[0].isalpha() and "-" in ver_part:
            segs = ver_part.split("-")
            for idx, seg in enumerate(segs):
                if seg and seg[0].isdigit():
                    fixed = f"pkg:apk/alpine/{name_part}-{'-'.join(segs[:idx])}@{'-'.join(segs[idx:])}"
                    malformed_apk.append((p, fixed))
                    break

query_purls = sorted(set(all_purls) | {f for _, f in malformed_apk})
vulns = {}
for i in range(0, len(query_purls), 100):
    batch = [{"package": {"purl": p}} for p in query_purls[i : i + 100]]
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": batch}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        data = json.loads(resp.read())
    for p, it in zip(query_purls[i : i + 100], data.get("results", [])):
        vs = [v["id"] for v in it.get("vulns", [])]
        if vs:
            vulns[p] = sorted(set(vs))

# Analyze per-package cross-platform SBOM coverage, PURL diffs, and LIVE OSV CVE divergence!
multi_plat_sbom = 0
purl_diff_pkgs = 0
cve_diff_pkgs = 0
partial_sbom_pkgs = 0
cve_diff_rows = []
for r in found:
    with_sbom = {k: v for k, v in r["platforms"].items() if v["n_sboms"] > 0}
    without_sbom = [k for k, v in r["platforms"].items() if v["n_sboms"] == 0]
    if without_sbom and with_sbom:
        partial_sbom_pkgs += 1
    if len(with_sbom) >= 2:
        multi_plat_sbom += 1
        # Compare normalized PURL sets (strip root pkg purl)
        root_prefix = f"pkg:pypi/{r['package'].lower().replace('_','-')}@"
        nonroot_sets = {
            k: {p for p in v["purls"] if not p.lower().startswith(root_prefix)}
            for k, v in with_sbom.items()
        }
        if len({frozenset(s) for s in nonroot_sets.values()}) > 1:
            purl_diff_pkgs += 1
        # Compare live OSV advisory sets
        v_sets = {
            k: {vid for p in v["purls"] for vid in vulns.get(p, [])}
            for k, v in with_sbom.items()
        }
        if len({frozenset(s) for s in v_sets.values()}) > 1:
            cve_diff_pkgs += 1
            cve_diff_rows.append(
                (r["package"], r["version"], {k: len(s) for k, s in v_sets.items()})
            )

print(f"\n=== COHORT SUMMARY ===")
print(f"Packages with >=1 platform SBOM:      {len(found)}")
print(
    f"Packages with PARTIAL platform SBOMs: {partial_sbom_pkgs} (some OS/arch have SBOM, others have NONE!)"
)
print(f"Packages with >=2 platform SBOMs:     {multi_plat_sbom}")
print(f"  -> Cross-platform non-root PURL diff: {purl_diff_pkgs} / {multi_plat_sbom}")
print(f"  -> Cross-platform LIVE CVE diff:      {cve_diff_pkgs} / {multi_plat_sbom}")
print(
    f"Total unique PURLs: {len(all_purls)} | PURLs with live OSV vulns: {sum(1 for p in all_purls if p in vulns)}"
)
print(f"Malformed auditwheel Alpine APK PURLs: {len(malformed_apk)}")
for orig, fix in malformed_apk[:12]:
    print(
        f"  MALFORMED: {orig} -> {fix} (OSV orig={len(vulns.get(orig,[]))}, fixed={len(vulns.get(fix,[]))})"
    )
print("\nPackages with LIVE cross-platform OSV CVE divergence:")
for pkg, ver, counts in cve_diff_rows:
    print(f"  {pkg}=={ver}: {counts}")

out = {
    "scanned": len(CANDIDATES),
    "with_sbom": len(found),
    "partial_sbom_pkgs": partial_sbom_pkgs,
    "multi_plat_sbom": multi_plat_sbom,
    "purl_diff_pkgs": purl_diff_pkgs,
    "cve_diff_pkgs": cve_diff_pkgs,
    "total_unique_purls": len(all_purls),
    "malformed_apk_purls": malformed_apk,
    "cve_diff_rows": cve_diff_rows,
    "packages": found,
    "vulns": vulns,
}
json.dump(out, open(out_dir / "expanded_scan.json", "w"), indent=2)
