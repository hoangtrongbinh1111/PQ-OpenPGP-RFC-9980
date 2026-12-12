#!/usr/bin/env python3
"""strip.py IN OUT ALGO: drop every public-subkey packet (tag 14) of public-key algorithm ALGO and the
signatures that follow it. Pure packet filtering: no signature is forged or changed. Binary input."""
import sys
data = open(sys.argv[1], "rb").read(); algo = int(sys.argv[3]); out = bytearray(); i = 0; drop = False
while i < len(data):
    b = data[i]; assert b & 0x80
    if b & 0x40:                      # new format
        tag = b & 0x3f; l1 = data[i+1]
        if l1 < 192: hl, ln = 2, l1
        elif l1 < 224: hl, ln = 3, ((l1 - 192) << 8) + data[i+2] + 192
        elif l1 == 255: hl, ln = 6, int.from_bytes(data[i+2:i+6], "big")
        else: raise SystemExit("partial length not supported")
    else:                             # old format
        tag = (b >> 2) & 0xf; lt = b & 3; hl = 1 + [1, 2, 4][lt]; ln = int.from_bytes(data[i+1:i+hl], "big")
    pkt = data[i:i+hl+ln]; body = data[i+hl:i+hl+ln]
    if tag == 14: drop = (body[5 if body[0] == 4 else 5] == algo)   # v4: ver|time(4)|algo ; v6: ver|time(4)|algo|len(4)
    elif tag != 2: drop = False
    if not drop: out += pkt
    i += hl + ln
open(sys.argv[2], "wb").write(out)
