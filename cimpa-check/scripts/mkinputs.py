#!/usr/bin/env python3
"""Build the CiMPG and CiMPA input files for one IPSG-generated proof score.

Usage: mkinputs.py NAME [PART]
  model/inputs/input-NAME.cafe  gives the lemma signatures (`inv` lines);
  annotated/NAME[PART].cafe      is the annotated proof score (annotate.py).
Writes cimpg-inputs/NAME[PART].cafe and cimpa-inputs/NAME[PART].cafe.

Every lemma that the proof score uses (comment `use L as a lemma`) is given
to CiMPG as `:proven(L(...))`, i.e. it is TRUSTED here; it is proved in its
own file.  The invariant NAME itself is never declared proven: its other
instances are the induction hypothesis, which CiMPG/CiMPA handle.
"""
import os, re, sys

W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M = os.path.join(W, 'model')
name = sys.argv[1]
part = sys.argv[2] if len(sys.argv) > 2 else ''
tag = name + part

sig = {}
for m in re.finditer(r'^\s*(?:inv|generate)\s+(\w+)\((.*?)\)', open(os.path.join(M, 'inputs', 'input-%s.cafe' % name)).read(), re.M):
    sig[m.group(1)] = m.group(2)
proof = open(os.path.join(M, 'proofs', name + '.cafe')).read()
used = sorted(set(re.findall(r'use (\w+) as a lemma', proof)) - {name})
missing = [u for u in used if u not in sig]
if missing:
    sys.exit('%s: lemma signature(s) missing: %s' % (tag, missing))

head = 'load %s/pq.cafe .\nload %s/invariants.cafe .\n' % (M, M)
proven = ''.join(':proven(%s(%s))\n' % (u, sig[u]) for u in used)
cores = os.environ.get('CORES', '4')
open(os.path.join(W, 'cimpg-inputs', tag + '.cafe'), 'w').write(
    head + 'load %s/annotated/%s.cafe .\n\nset-cores %s .\n\n%s:infer-proof %s .\n\n'
    'set-output %s/generated/%s.cafe .\n:save-proof .\n'
    % (W, tag, cores, proven, name, W, tag))
open(os.path.join(W, 'cimpa-inputs', tag + '.cafe'), 'w').write(
    head + 'load %s/generated/%s.cafe .\n' % (W, tag))
print('%s: lemmas %s' % (tag, ' '.join(used) or '-'))
