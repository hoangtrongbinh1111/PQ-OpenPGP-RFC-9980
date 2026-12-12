#!/usr/bin/env python3
"""Merge results-{direct,cimpg,hand}.tsv into results.tsv (one line per proof)."""
import os
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def rd(f):
    p = os.path.join(W, f)
    return [l.rstrip('\n').split('\t') for l in open(p)] if os.path.exists(p) else []
sizes = {r[0]: r for r in rd('proof-sizes.tsv')}
d = {r[0]: r for r in rd('results-direct.tsv')}
c = {r[0]: r for r in rd('results-cimpg.tsv')}
h = {r[0]: r for r in rd('results-hand.tsv')}
hand = ['authHyb', 'authKEL', 'authKL', 'bind6', 'bindKEL', 'bindKEq', 'bindKML', 'dataL', 'hybSe',
        'inv10', 'keyCpre', 'keySe4', 'keySe4pin', 'keySe4pre', 'keySe6', 'locS', 'locSE', 'locSL', 'pinL']
out = ['proof\tkind\tfragments\tlargest_case\tcase_name\tcimpg_s\tcimpg_cimpa_s\tcimpg_status\tcimpg_goals'
       '\tdirect_cimpa_s\tdirect_status\tdirect_goals']
for n in [r[0] for r in rd('proof-sizes.tsv')]:
    s = sizes[n]
    cr = c.get(n, [n, '', '', '-', '-', 'not run', '-'])
    dr = d.get(n, [n, '', '', '-', '-', 'not run', '-'])
    out.append('\t'.join([n, 'IPSG', s[1], s[2], s[3], cr[3], cr[4], cr[5], cr[6] if len(cr) > 6 else '-',
                          dr[4], dr[5], dr[6] if len(dr) > 6 else '-']))
for n in hand:
    hr = h.get(n, [n, '-', 'not checked (list induction; CiMPA si not exhaustive for the loose element sorts, see README)', '-'])
    out.append('\t'.join([n, 'hand', '', '', '', '-', '-', '-', '-', hr[1], hr[2], hr[3]]))
open(os.path.join(W, 'results.tsv'), 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
