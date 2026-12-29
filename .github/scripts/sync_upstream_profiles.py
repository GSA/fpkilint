#!/usr/bin/env python3
"""Copy shared FPKI certificate profiles from GSA/fpkilint without touching fork-only PQC profiles."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

UPSTREAM = "https://github.com/GSA/fpkilint.git"
SHARED_DIRS = ("common-ssp", "fbca", "pivi")
FORK_ONLY_PREFIXES = ("common-pqc/", "fbca-pqc/")
CATALOG = Path("cpct/profiles/profiles.json")
PROFILE_ROOT = Path("cpct/fpkilint/profiles")


ROOT = Path(__file__).resolve().parents[2]


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def is_fork_only(version: dict) -> bool:
    templates = [item.get("template", "") for item in version.get("cert_types", [])]
    return bool(templates) and all(template.startswith(FORK_ONLY_PREFIXES) for template in templates)


def merge_catalog(ours: dict, upstream: dict) -> dict:
    merged = dict(ours)
    upstream_by_name = {doc["name"]: doc for doc in upstream["profiles"]}
    seen = set()
    profiles = []
    for doc in ours["profiles"]:
        name = doc["name"]
        seen.add(name)
        base = upstream_by_name.get(name)
        if base is None:
            profiles.append(doc)
            continue
        upstream_versions = base.get("versions", [])
        upstream_names = {version["version"] for version in upstream_versions}
        extra = [
            version
            for version in doc.get("versions", [])
            if is_fork_only(version) and version["version"] not in upstream_names
        ]
        profiles.append({**base, "versions": extra + upstream_versions})
    for doc in upstream["profiles"]:
        if doc["name"] not in seen:
            profiles.append(doc)
    merged["profiles"] = profiles
    return merged


def main() -> int:
    subprocess.check_call(["git", "fetch", "--no-tags", UPSTREAM, "dev"], cwd=ROOT)
    upstream_sha = git("rev-parse", "FETCH_HEAD")

    for name in SHARED_DIRS:
        destination = ROOT / PROFILE_ROOT / name
        if destination.exists():
            shutil.rmtree(destination)
        subprocess.check_call(
            ["git", "checkout", "FETCH_HEAD", "--", f"{PROFILE_ROOT}/{name}"],
            cwd=ROOT,
        )

    catalog_path = ROOT / CATALOG
    ours = json.loads(catalog_path.read_text())
    upstream = json.loads(git("show", f"{upstream_sha}:{CATALOG}"))
    merged = merge_catalog(ours, upstream)
    if merged != ours:
        catalog_path.write_text(json.dumps(merged, indent=2) + "\n")

    print(f"Synced shared profiles from GSA/fpkilint {upstream_sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
