# WheelSBOM-Fuse

Replication materials for **One Release, Many Inventories: Cross-Platform PEP 770 SBOM Divergence, Scanner Blind Spots, and Traceable Multi-Wheel Aggregation in PyPI**.

[Dataset notes](DATA.md) · [Reference figures](reference/) · [Frozen results](data/summary.json)

## Offline reproduction

From the repository root, use Python 3.10+ and the standard library. No scanners or network access are needed for this path.

```sh
sha256sum --quiet -c SHA256SUMS
python3 replay.py
python3 analyze.py
```

`fusion.py` implements WheelSBOM-Fuse and the scoring functions. The replay validates the input digests, produces 47 fused inventories in `output/replay/`, checks reference uniqueness, dependency links and per-wheel attribution, and compares divergence flags to the archived evaluation. The analysis reconstructs the platform comparison, proxy errors and duplicate counts, then compares `output/analysis.json` with the archived values.

| Measurement | Expected result |
| --- | ---: |
| Adopters with partial coverage | 34 / 48 |
| Multi-platform releases with divergent non-root dependencies | 19 / 47 |
| Releases with divergent archived API matches | 8 / 47 |
| Proxy reuse with dependency errors | 18 / 26 |
| Missed and extra dependencies | 334 and 350 |
| Missed and extra advisories | 58 and 25 |

For plots use Python 3.10, install `requirements-figures.txt` and run `python figures.py`. The scripts render eight plots from archived values and fixed table annotations in `output/figures/`. The exact manuscript layouts are preserved separately in `reference/`. Some typography, captions and layout details differ in regenerated plots.

## Optional original inputs

```sh
python3 retrieve.py
python3 replay.py --originals
```

Retrieval uses PyPI metadata and HTTP ranges. It checks wheel digests against registry metadata and hashes each extracted document. It depends on historical files still being available. The second command compares all 47 compact fused outputs with the original digests. Upstream documents may contain contributor details and build paths. Keep the recovered files local. For a new survey of current package versions, run `python3 survey.py`. Its results are separate from the frozen corpus.

## Optional five-pipeline evaluation

Use a Linux machine with Python 3.10, CPU affinity support, CycloneDX CLI 0.33.1, Syft 1.58.0 and OSV-Scanner 2.8.1 on PATH. Use the executable names `cyclonedx`, `syft` and `osv-scanner`. The schema downloader checks three pinned CycloneDX 1.5 schema digests.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python schemas.py
python evaluate.py
```

The evaluation compares separate indexed documents, flat merge, hierarchical merge, group-prefixed merge and WheelSBOM-Fuse. It uses archived API matches and makes new external OSV CLI queries for public component identifiers. Pass `--originals` to use the verified downloads. Public projections differ in byte size and may affect scanner behavior. Live advisory databases, CPU timings and upstream tools can also change. Use the archived results for the study values.

The full evaluation writes to `output/full-public/` or `output/full-original/` and refuses to overwrite an existing run. Keep generated directories separate from the curated release.
