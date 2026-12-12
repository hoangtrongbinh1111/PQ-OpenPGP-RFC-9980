# Round 6 audit: every equation that changes an observer under a guarded transition
# must be conditional on the transition's effective condition (c-<transition>).
# Usage: python3 review/audit-guards.py repo/rfc9980q/pq.cafe   (prints offending equations; exit 1 if any)
import re, sys
s = open(sys.argv[1]).read()
OBS = ['nw', 'time', 'usecret', 'leakscr', 'knl', 'sent', 'qday']
bad = []
for m in re.finditer(r'^\s*eq\s+(\w+)\((\w[\w-]*)\((S[^)]*)\)\)\s*=\s*(.*?)\s\.\s*$', s, re.M):
    o, t, args, rhs = m.groups()
    if o in OBS and rhs.strip() != f'{o}(S)' and ('c-' + t) in s:
        bad.append(f'{o}({t}(...)) = {rhs}')
print('\n'.join(bad) if bad else 'OK: every observer change under a guarded transition is conditional')
sys.exit(1 if bad else 0)
