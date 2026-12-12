# Per-invariant statistics for the paper table: open-close fragments, IPSG time, lemmas.
import os, re, sys, importlib.util
d = sys.argv[1]
spec = importlib.util.spec_from_file_location('gi', os.path.join(d, 'gen-inputs.py'))
src = open(os.path.join(d, 'gen-inputs.py')).read()
src = src[:src.index("os.makedirs(os.path.join(here, 'inputs')")]
ns = {'__file__': os.path.join(d, 'gen-inputs.py')}; exec(src, ns)
L = ns['LEMMAS']; MULTI = []  # round 6: no proof score uses the multi-lemma mode
rows = []; tot_f = tot_t = tot_r = 0
for f in sorted(os.listdir(os.path.join(d, 'proofs'))):
    n = f[:-5]; s = open(os.path.join(d, 'proofs', f)).read()
    frag = s.count('open INV')
    m = re.search(r'Time taken is (\d+)ms', s); t = int(m.group(1)) / 1000 if m else None
    chk = os.path.join(d, 'logs', f'check-{n}.log')
    red = open(chk).read().count('\nreduce') if os.path.exists(chk) else None
    fal = s.count('--> false')
    how = 'IPSG' + (' (multi-lemma)' if n in MULTI else '') if n in L else 'hand'
    rows.append((n, frag, t, ','.join(L.get(n, [])), how, fal))
    tot_f += frag; tot_t += t or 0
for r in rows:
    print(f"{r[0]:12s} frag={r[1]:4d} time={r[2] if r[2] is not None else '-':>8} false={r[5]} {r[4]:22s} lemmas={r[3]}")
print(f"TOTAL proofs={len(rows)} fragments={tot_f} ipsg_time={tot_t:.1f}s")
