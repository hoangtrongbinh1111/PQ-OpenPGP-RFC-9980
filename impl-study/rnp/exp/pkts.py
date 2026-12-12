#!/usr/bin/env python3
"""pkts.py FILE: top-level OpenPGP packets of an encrypted message (armored or binary): tag + version octet;
for PKESK also the key algorithm. Independent of any OpenPGP library (used to check SEIPD/PKESK versions)."""
import sys, base64
raw = open(sys.argv[1], "rb").read()
if raw.lstrip().startswith(b"-----BEGIN"):
    lines = raw.decode().splitlines(); i = next(k for k, l in enumerate(lines) if l.strip() == "") + 1
    raw = base64.b64decode("".join(l for l in lines[i:] if l and not l.startswith(("=", "-----"))))
i = 0; names = {1: "PKESK", 3: "SKESK", 18: "SEIPD", 20: "OCB-AEAD(LibrePGP)", 9: "SED"}
while i < len(raw):
    b = raw[i]
    if b & 0x40:
        tag = b & 0x3f; l1 = raw[i+1]
        if l1 < 192: hl, ln = 2, l1
        elif l1 < 224: hl, ln = 3, ((l1 - 192) << 8) + raw[i+2] + 192
        elif l1 == 255: hl, ln = 6, int.from_bytes(raw[i+2:i+6], "big")
        else: hl, ln = 2, len(raw) - i - 2          # partial body: rest of the file
    else:
        tag = (b >> 2) & 0xf; lt = b & 3
        if lt == 3: hl, ln = 1, len(raw) - i - 1
        else: hl = 1 + [1, 2, 4][lt]; ln = int.from_bytes(raw[i+1:i+hl], "big")
    body = raw[i+hl:i+hl+ln]; s = f"   [pkts] {names.get(tag, tag)} v{body[0]}"
    if tag == 1:
        if body[0] == 3: s += f" keyid={body[1:9].hex()} algo={body[9]}"
        elif body[0] == 6:
            n = body[1]; s += f" fpr={body[2:2+n].hex()} algo={body[2+n]}"
    if tag == 18 and body[0] == 2: s += f" cipher={body[1]} aead={body[2]}"
    print(s); i += hl + ln
