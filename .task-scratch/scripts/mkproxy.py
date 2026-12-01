#!/usr/bin/env python3
"""Build a minimal file-based Go module proxy from the repro library dirs.

Layout produced under <proxy-root>:
  <module>/@v/list
  <module>/@v/<version>.info
  <module>/@v/<version>.mod
  <module>/@v/<version>.zip   (entries prefixed <module>@<version>/)

This is test-fixture tooling for the init-location provenance report.
"""
import json
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPRO = os.path.join(ROOT, "repro")
PROXY = os.path.join(ROOT, "proxy")

# (module path, version, source directory, optional go.mod override)
MODULES = [
    ("example.com/vulnlib", "v1.0.0", os.path.join(REPRO, "lib-vulnlib"), None),
    ("example.com/vulnchain", "v1.0.0", os.path.join(REPRO, "lib-vulnchain"), None),
    (
        "example.com/redirector",
        "v1.0.0",
        os.path.join(REPRO, "lib-redirector"),
        "module example.com/redirector\n\ngo 1.26.0\n\nrequire example.com/vulnchain v1.0.0\n",
    ),
]

INFO_TIME = "2026-11-01T00:00:00Z"


def build(modpath, version, srcdir, mod_override):
    vdir = os.path.join(PROXY, *modpath.split("/"), "@v")
    os.makedirs(vdir, exist_ok=True)

    with open(os.path.join(vdir, "list"), "w") as f:
        f.write(version + "\n")

    with open(os.path.join(vdir, version + ".info"), "w") as f:
        json.dump({"Version": version, "Time": INFO_TIME}, f)
        f.write("\n")

    if mod_override is not None:
        mod_bytes = mod_override.encode()
    else:
        with open(os.path.join(srcdir, "go.mod"), "rb") as f:
            mod_bytes = f.read()
    with open(os.path.join(vdir, version + ".mod"), "wb") as f:
        f.write(mod_bytes)

    zip_path = os.path.join(vdir, version + ".zip")
    prefix = f"{modpath}@{version}/"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, dirnames, filenames in os.walk(srcdir):
            # skip VCS/scratch junk if any
            dirnames[:] = [d for d in dirnames if d not in (".git",)]
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, srcdir).replace(os.sep, "/")
                if rel == "go.mod" and mod_override is not None:
                    continue  # replaced by the cleaned override written below
                arc = prefix + rel
                z.write(full, arc)
        if mod_override is not None:
            z.writestr(prefix + "go.mod", mod_bytes)

    print(f"built {modpath} {version} -> {zip_path}")


if __name__ == "__main__":
    for m in MODULES:
        build(*m)
    print("proxy root:", PROXY)
