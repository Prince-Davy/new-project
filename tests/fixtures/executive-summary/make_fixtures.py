#!/usr/bin/env python3
"""Simulated executive-summary fixtures, derived deterministically from the real PetClinic scan.

Usage (from the repository root):  python3 tests/fixtures/executive-summary/make_fixtures.py [output-dir]
Without an argument the fixtures are written next to this script. Standard library only; no network.
The JSON content is reproducible (sorted keys, compact separators); tests/test_executive_summary_fixtures.py checks it
(gzip bytes depend on the local zlib build and are not compared).
"""
import gzip
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "petclinic-28ea39c" / "scan.json.gz"


def write(path, data):
    raw = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as gz:
        gz.write(raw)
    path.write_bytes(buf.getvalue())


def partial(scan):
    """25 of the 86 inventory entries, evenly spaced, set to OSV_REQUEST_FAILED; their advisories removed."""
    comps = scan["components"]
    n = len(comps)
    failed = sorted({i * n // 25 for i in range(25)})
    keys = {(comps[i]["group"] + ":" + comps[i]["name"], comps[i]["version"]) for i in failed}
    scan["vulnerabilities"] = [v for v in scan["vulnerabilities"] if (v["component"], v["version"]) not in keys]
    scan["vulnerabilityCount"] = len(scan["vulnerabilities"])
    scan["status"] = "PARTIAL"
    scan["riskScore"] = None
    scan["osvCoverage"] = {"available": True, "total": n, "queried": n - len(failed), "notQueried": len(failed)}
    scan["osvDiagnostics"] = {"available": True, "gaps": [
        {"index": i, "component": comps[i]["group"] + ":" + comps[i]["name"], "version": comps[i]["version"],
         "reason": "OSV_REQUEST_FAILED"} for i in failed]}
    scan["warnings"] = ["OSV query failed; results may be incomplete"] + scan["warnings"]
    scan["id"] = "simulated-partial-petclinic-28ea39c"
    scan["project"] = scan["project"] + " (simulated partial)"
    return scan


def main(out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    base = json.loads(gzip.decompress(SOURCE.read_bytes()))
    write(out_dir / "petclinic-partial-simulated.json.gz", partial(base))


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE)
