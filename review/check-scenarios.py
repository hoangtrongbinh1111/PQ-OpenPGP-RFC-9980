#!/usr/bin/env python3
# Compare every `red` in a scenario file with the expected value written after "-- ".
# Usage: check-scenarios.py <scenario.cafe> <ipsg-log> [-v]
import re, sys
reds, cur = [], None
for line in open(sys.argv[1]):
    if cur is None and re.match(r'\s*red\s', line):
        cur = line.strip()
    elif cur is not None:
        cur += ' ' + line.strip()
    if cur is not None:
        m = re.search(r'\s\.\s*(?:--\s*([^\s:]+).*)?$', line.rstrip())
        if m:
            reds.append((cur[:90], m.group(1)))
            cur = None
res = re.findall(r'^Result: (.*?) :', open(sys.argv[2]).read(), re.M)
assert len(res) == len(reds), (len(res), len(reds))
bad = 0
for (r, exp), got in zip(reds, res):
    ok = exp is None or exp == got
    bad += not ok
    if not ok or '-v' in sys.argv:
        print(('ok  ' if ok else 'BAD ') + f'expected {exp} got {got}: {r}')
print(f'{len(reds) - bad}/{len(reds)} reductions as expected')
sys.exit(1 if bad else 0)
