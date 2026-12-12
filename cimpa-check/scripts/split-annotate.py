#!/usr/bin/env python3
"""Per-induction-case proof scores for CiMPG (experiment, Task 4).

Usage: split-annotate.py NAME CASE[,CASE...] TAG
Keeps only the fragments of model/proofs/NAME.cafe whose induction case is one
of CASE (transition name, or `init`), annotates them with :id(NAME) and writes
annotated/NAME-TAG.cafe.  Same selection as IPSG's `only` keyword."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipsg2cimpa as g
name, cases, tag = sys.argv[1], set(sys.argv[2].split(',')), sys.argv[3]
G = g.Gen(name)
text = open(os.path.join(g.M, 'proofs', name + '.cafe')).read()
out, n = [], 0
for f in re.findall(r'open INV \.(.*?)\nclose', text, re.S):
    if G.case_of(g.parse_fragment(f)[3]) in cases:
        out.append('open INV .\n  :id(%s)%s\nclose\n' % (name, f)); n += 1
open(os.path.join(g.W, 'annotated', '%s-%s.cafe' % (name, tag)), 'w').write('\n'.join(out))
print('%s-%s: %d fragments' % (name, tag, n))
