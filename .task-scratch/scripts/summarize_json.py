#!/usr/bin/env python3 -I
"""Summarize govulncheck streaming JSON (concatenated pretty Message objects).

Usage: summarize_json.py <file.json>
Prints every Finding's trace frames with module/package/function/position.
"""
import json
import sys


def main(path):
    data = open(path, "r", encoding="utf-8").read()
    dec = json.JSONDecoder()
    i, n = 0, len(data)
    findings = 0
    while i < n:
        while i < n and data[i].isspace():
            i += 1
        if i >= n:
            break
        obj, j = dec.raw_decode(data, i)
        i = j
        f = obj.get("finding")
        if not f:
            continue
        findings += 1
        print(f"FINDING #{findings} osv={f.get('osv')} fixed={f.get('fixed_version')!r} "
              f"trace_frames={len(f.get('trace', []))}")
        for idx, fr in enumerate(f.get("trace", [])):
            pos = fr.get("position")
            pstr = ""
            if pos:
                pstr = f"{pos.get('filename')}:{pos.get('line')}:{pos.get('column')} (off={pos.get('offset')})"
            print(f"  [{idx}] mod={fr.get('module')!r} ver={fr.get('version')!r} "
                  f"pkg={fr.get('package')!r} fn={fr.get('function')!r} "
                  f"recv={fr.get('receiver')!r} pos={pstr}")
        print()


if __name__ == "__main__":
    main(sys.argv[1])
