# Data provenance and interpretation

The study sampled 121 candidate packages, with 108 eligible releases and 48 adopters. The archived survey retains adopter records. It does not contain a complete historical response for every excluded candidate.

| Scope | Platform slots | Physical wheels | Document slots | Unique documents |
| --- | ---: | ---: | ---: | ---: |
| 48 adopters | 160 | 157 | 172 | 169 |
| 47 multi-platform adopters | 159 | 156 | 171 | 168 |

## Files under data/

- `sboms_manifest.json` lists PyPI wheel filenames, wheel SHA-256 digests, inner paths and document slots. `doc_sha256` and `bytes` describe the published projection. `original_sha256` and `original_bytes` describe the source document. Compound platform tags can point to a single physical wheel.
- `sboms/` contains 172 projected JSON documents. Author and contact fields, descriptive metadata, external links and other nonessential fields were removed. Build roots were normalized consistently across identifiers and edges. These research projections are unsuitable as upstream license records. Consult each original distribution for its terms.
- `expanded_scan.json` contains the original survey-level counts and the sparse map of recorded advisory hits. Its preliminary dependency comparison differs from the final normalized evaluation. Use `summary.json` and `analysis.json` for study comparisons.
- `osv_queries.json` reconstructs the lookup inventory from 1,541 top-level identifiers, 18 additional nested identifiers and two additional normalized repair keys. The source retained 55 nonempty ID lists. A null value means no hit list was stored for the key. Raw HTTP responses and individual response receipts for the nested identifiers are unavailable. The offline evaluation uses the archived sparse mapping. The CLI matches are stored by wheel in `summary.json`.
- `summary.json` contains the original five-pipeline results, timing, size, attribution control and per-release measurements. Verbose schema errors were removed because they reproduced upstream metadata. `analysis.json` contains the detailed divergence and proxy results.
- `original-digests.txt` records the original 47 M4 file digests and the private run summary digest for provenance. The cleaned summary has a new digest. Verify public files with the root SHA256SUMS.

## Sources

[PEP 770](https://peps.python.org/pep-0770/), [PyPI](https://pypi.org/), [OSV](https://osv.dev/), and the [CycloneDX specification](https://github.com/CycloneDX/specification/tree/1.5/schema) supply the public formats and source data. Upstream terms apply to their respective materials. The repository contains no wheel binaries or external tool executables.
