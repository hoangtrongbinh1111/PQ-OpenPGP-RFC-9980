#!/usr/bin/env python3
"""Per-proof statistics of an IPSG proof score.

Usage: analyze.py <proof.cafe> ...
Prints: name  fragments  largest-case  largest-case-transition  #cases
An induction case is identified by the transition applied in the conclusion
of the reduced formula, `inv(TRANS(s,...))`; the base case is `init`.
"""
import os, re, sys
from collections import Counter

def cases(path):
    text = open(path).read()
    frags = re.findall(r'open INV \.(.*?)\nclose', text, re.S)
    c = Counter()
    for f in frags:
        red = re.search(r'red (.*?) \.\s*$', f, re.S).group(1)
        concl = red.split(' implies ')[-1]
        m = re.search(r'\(\s*([A-Za-z0-9]+)\(s\b', concl)
        c[m.group(1) if m else 'init'] += 1
    return len(frags), c

if __name__ == '__main__':
    for p in sys.argv[1:]:
        n, c = cases(p)
        t, k = c.most_common(1)[0]
        print('%s\t%d\t%d\t%s\t%d' % (os.path.basename(p)[:-5], n, k, t, len(c)))
