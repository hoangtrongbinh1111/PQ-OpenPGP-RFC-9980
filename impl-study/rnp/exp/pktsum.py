#!/usr/bin/env python3
"""One line per packet from `rnp --list-packets --json` (stdin). Prints subpacket types of signatures."""
import json, sys, datetime
d = json.load(sys.stdin)
def walk(pkts, ind="   "):
    for p in pkts:
        h = p.get("header", {}); t = h.get("tag"); s = h.get("tag.str", "")
        f = [f"tag={t}({s})"]
        for k in ("version", "type", "algorithm", "keyid"):
            if k in p:
                v = p[k]; f.append(f"{k}={v}" + (f"({p[k+'.str']})" if k + ".str" in p else ""))
        if "creation time" in p:
            f.append("created=" + datetime.datetime.fromtimestamp(p["creation time"], datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"))
        if "subpackets" in p:
            sp = []
            for q in p["subpackets"]:
                x = str(q["type"]) + ("!" if q.get("critical") else "") + ("" if q.get("hashed") else "u")
                if q["type"] == 35: x += "=IRF"
                sp.append(x)
            f.append("subpkts=[" + ",".join(sp) + "]")
            irf = [q for q in p["subpackets"] if q["type"] == 35]
            if irf: f.append("IRF=" + json.dumps(irf))
        for k in ("cipher", "aead algorithm", "symmetric algorithm"):
            if k in p: f.append(f"{k}={p[k]}")
        print(ind + " ".join(f))
        if "contents" in p and isinstance(p["contents"], list): walk(p["contents"], ind + "  ")
walk(d)
