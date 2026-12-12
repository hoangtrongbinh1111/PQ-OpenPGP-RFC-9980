import sys; sys.path.insert(0, sys.path[0])
import ipsg2cimpa as g
G = g.Gen(sys.argv[1]); orig = G.tree
def tree(leaves, mp, used):
    try: return orig(leaves, mp, used)
    except ValueError as e:
        if not getattr(G, 'shown', 0):
            G.shown = 1
            print(G.case_of(leaves[0][3]), 'used:', sorted(used))
            for l in leaves: print('  LEAF', [(k[:70], p) for k, p, _, _ in l[1] if k not in used]); print('     red', l[2], '=>', l[3][:80])
        raise
G.tree = tree
try: G.run(open(sys.path[0]+'/si-order.txt').read().split())
except Exception as e: print(e)
