#!/usr/bin/env python3 -I
"""Summarize govulncheck SARIF: result primary locations, stack frames, code flows."""
import json
import sys


def loc_str(loc):
    pl = loc.get("physicalLocation") or {}
    al = pl.get("artifactLocation") or {}
    r = pl.get("region") or {}
    msg = (loc.get("message") or {}).get("text", "")
    return (f"uri={al.get('uri')!r} base={al.get('uriBaseId')!r} "
            f"line={r.get('startLine')} col={r.get('startColumn')} msg={msg!r}")


def main(path):
    log = json.load(open(path, encoding="utf-8"))
    for run in log.get("runs", []):
        print("RUN driver:", run["tool"]["driver"].get("name"),
              run["tool"]["driver"].get("semanticVersion"))
        print("uriBaseIds defined on run:", run.get("uriBaseIds", "<none>"))
        for res in run.get("results", []):
            print("\n=== RESULT rule=", res.get("ruleId"), "level=", res.get("level"))
            print("  message:", res.get("message", {}).get("text"))
            for l in res.get("locations", []):
                print("  PRIMARY LOC:", loc_str(l))
            for st in res.get("stacks", []):
                print("  STACK:", st.get("message", {}).get("text"))
                for fr in st.get("frames", []):
                    print("    frame module=", fr.get("module"), "|", loc_str(fr.get("location", {})))
            for cf in res.get("codeFlows", []):
                print("  CODEFLOW:", cf.get("message", {}).get("text"))
                for tf in cf.get("threadFlows", []):
                    for tl in tf.get("locations", []):
                        print("    tfl module=", tl.get("module"), "|", loc_str(tl.get("location", {})))


if __name__ == "__main__":
    main(sys.argv[1])
