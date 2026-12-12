#!/usr/bin/env python3
"""Annotate every `open INV .` fragment of an IPSG proof score with `:id(NAME)`.

Usage: annotate.py <proof.cafe> <out.cafe> [name]
NAME defaults to the basename of <proof.cafe>.  CiMPG uses the id to collect
all fragments that belong to the proof of invariant NAME.
"""
import os, re, sys

src, dst = sys.argv[1], sys.argv[2]
name = sys.argv[3] if len(sys.argv) > 3 else os.path.basename(src)[:-5]
out, n = [], 0
for line in open(src):
    out.append(line)
    if re.match(r'^\s*open\s+INV\s*\.\s*$', line):
        out.append('  :id(%s)\n' % name)
        n += 1
open(dst, 'w').write(''.join(out))
print('%s: %d fragments annotated' % (name, n))
