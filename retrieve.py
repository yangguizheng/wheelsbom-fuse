import concurrent.futures
import hashlib
import json
import os
import struct
import time
import urllib.request
import zlib

from pathlib import Path

base = Path(__file__).resolve().parent
scan = json.loads((base / "data/expanded_scan.json").read_text())
frozen = json.loads((base / "data/sboms_manifest.json").read_text())
OUT = base / "output" / "originals"
OUT_DIR = OUT / "sboms"
OUT_DIR.mkdir(parents=True, exist_ok=False)


def http_get(url, headers=None, timeout=15):
    req = urllib.request.Request(
        url, headers=headers or {"User-Agent": "wheel-sbom-study/1.0"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def extract_raw_sboms(url, size):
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
        return []
    cd_size, cd_offset = struct.unpack_from("<II", tail, eocd_pos + 12)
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
    pos = 0
    entries = []
    while pos + 46 <= len(cd_bytes):
        if cd_bytes[pos : pos + 4] != b"PK\x01\x02":
            break
        method = struct.unpack_from("<H", cd_bytes, pos + 10)[0]
        csz = struct.unpack_from("<I", cd_bytes, pos + 20)[0]
        fn_len, ex_len, cm_len = struct.unpack_from("<HHH", cd_bytes, pos + 28)
        loff = struct.unpack_from("<I", cd_bytes, pos + 42)[0]
        fname = cd_bytes[pos + 46 : pos + 46 + fn_len].decode("utf-8", errors="replace")
        pos += 46 + fn_len + ex_len + cm_len
        if ".dist-info/sboms/" in fname and not fname.endswith("/"):
            entries.append((fname, method, csz, loff))
    docs = []
    for fname, method, csz, loff in entries:
        chunk = http_get(
            url,
            headers={
                "Range": f"bytes={loff}-{loff + 30 + 256 + csz + 64}",
                "User-Agent": "wheel-sbom-study/1.0",
            },
        )
        l_fn, l_ex = struct.unpack_from("<HH", chunk, 26)
        raw = chunk[30 + l_fn + l_ex : 30 + l_fn + l_ex + csz]
        if method == 8:
            raw = zlib.decompress(raw, -15)
        try:
            doc = json.loads(raw.decode("utf-8"))
            docs.append((fname, raw, doc))
        except Exception:
            pass
    return docs


def fetch_pkg(pkg_entry):
    pkg = pkg_entry["package"]
    ver = pkg_entry["version"]
    meta = json.loads(http_get(f"https://pypi.org/pypi/{pkg}/{ver}/json", timeout=15))
    by_fn = {u["filename"]: u for u in meta.get("urls", [])}
    saved = {}
    for pname, pinfo in pkg_entry["platforms"].items():
        if pinfo["n_sboms"] == 0:
            continue
        u = by_fn.get(pinfo["filename"])
        if not u or u["digests"]["sha256"] != pinfo["sha256"]:
            raise ValueError(pinfo["filename"])
        docs = extract_raw_sboms(u["url"], u["size"])
        files = []
        for idx, (inner_path, raw_bytes, doc) in enumerate(docs):
            sha = pinfo["sha256"]
            out_name = f"{pkg}__{ver}__{pname}__{sha[:12]}__{idx}.cdx.json"
            out_path = os.path.join(OUT_DIR, out_name)
            with open(out_path, "wb") as f:
                f.write(raw_bytes)
            files.append(
                {
                    "file": out_name,
                    "inner_path": inner_path,
                    "bomFormat": doc.get("bomFormat"),
                    "specVersion": doc.get("specVersion"),
                    "doc_sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "bytes": len(raw_bytes),
                }
            )
        saved[pname] = {
            "wheel_filename": pinfo["filename"],
            "wheel_sha256": pinfo["sha256"],
            "tools": pinfo["tools"],
            "docs": files,
        }
    return {
        "package": pkg,
        "version": ver,
        "py_abi": pkg_entry["py_abi"],
        "platforms": saved,
    }


t0 = time.time()
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    packages = list(pool.map(fetch_pkg, scan["packages"]))


def index(entries, field):
    return {
        (p["package"], k, d["inner_path"]): d[field]
        for p in entries
        for k, pl in p["platforms"].items()
        for d in pl["docs"]
    }


if index(packages, "doc_sha256") != index(frozen["packages"], "original_sha256"):
    raise ValueError("Retrieved documents differ from the study manifest")
(OUT / "sboms_manifest.json").write_text(json.dumps(dict(packages=packages), indent=2))
print("Verified original document hashes.")
