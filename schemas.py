"""Fetch the three versioned schema documents and verify their original bytes."""

from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

base = "https://raw.githubusercontent.com/CycloneDX/specification/1.5/schema/"
expected = {
    "bom-1.5.schema.json": "067f7824b08653839ea050ae9e09ca48375eadc2652b0e2a299476e7db90335b",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "4f6e2b05c05d26a4f2dc5879fbc2fca94b0a28db46289d0c51345621b71cfbfc",
}
dest = Path(__file__).resolve().parent / "build" / "schemas"
dest.mkdir(parents=True, exist_ok=True)
for name, digest in expected.items():
    with urlopen(base + name, timeout=45) as response:
        raw = response.read()
    if sha256(raw).hexdigest() != digest:
        raise ValueError(name)
    (dest / name).write_bytes(raw)
    print("Verified", name)
