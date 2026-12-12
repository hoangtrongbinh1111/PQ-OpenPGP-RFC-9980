#!/usr/bin/env python3
"""Translate an IPSG proof score directly into a CiMPA proof script.

Usage: ipsg2cimpa.py NAME [OUT]
  reads model/proofs/NAME.cafe, model/inputs/input-NAME.cafe, model/pq.cafe
  writes OUT (default direct/NAME.cafe): a CafeInMaude input that loads the
  model, declares the used lemmas with :proven, states the goal, and gives
  the whole proof (:ind, :apply(si), per case :apply(tc), case splits with
  :ctf, :imp with the instances of lemmas / induction hypothesis used by the
  proof score, :apply(rd)).

This is an alternative to CiMPG for proof scores whose induction cases are too
large for CiMPG's search.  The translator is NOT trusted: CiMPA re-checks the
script and prints `PROOF FINISHED!` only if every goal is discharged.

The case-split tree is rebuilt from the leaves (fragments): at a node with
leaves L we split on a literal that occurs, with both polarities, in every
leaf of L.  Positive branch first (CiMPA's order for :ctf).
"""
import os, re, sys

W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M = os.path.join(W, 'model')


def top_split(s, sep):
    """Split s at top-level (paren depth 0) occurrences of sep."""
    out, d, i, last = [], 0, 0, 0
    while i < len(s):
        c = s[i]
        if c == '(':
            d += 1
        elif c == ')':
            d -= 1
        elif d == 0 and s.startswith(sep, i):
            out.append(s[last:i]); i += len(sep); last = i; continue
        i += 1
    out.append(s[last:])
    return [x.strip() for x in out]


def strip_par(s):
    s = s.strip()
    while s.startswith('(') and s.endswith(')'):
        d = 0
        for i, c in enumerate(s):
            d += c == '('
            d -= c == ')'
            if d == 0 and i < len(s) - 1:
                return s
        s = s[1:-1].strip()
    return s


def parse_sig(text):
    """name(V1:S1,...) -> (name, [(V,S),...])"""
    m = re.match(r'\s*(\w+)\((.*)\)\s*$', text, re.S)
    return m.group(1), [tuple(a.split(':')) for a in top_split(m.group(2), ',')]


def transitions(pq):
    """constructor name -> argument sorts, from `op f : Sys ... -> Sys {constr}`"""
    tr = {}
    for m in re.finditer(r'op\s+(\S+)\s*:\s*([^\n]*?)->\s*Sys\s*\{constr\}', pq):
        tr[m.group(1)] = m.group(2).split()
    return tr


def cimpa_args(sorts, ind='S'):
    """CiMPA's names for the fresh constants of a constructor (buildArgs2)."""
    names = []
    for i, srt in enumerate(sorts):
        if i == 0 and srt == 'Sys':
            names.append('%s#Sys' % ind); continue
        c = '%s#%s' % (srt[0], srt)
        n = 0
        while c in names:
            c = '%s%d#%s' % (srt[0], n, srt); n += 1
        names.append(c)
    return names


def eqkey(l, r):
    """orientation-independent key of an equation"""
    return ' = '.join(sorted([l.strip(), r.strip()]))


def parse_fragment(f):
    consts = dict((n, s) for ns, s in re.findall(r'^\s*ops?\s+(.*?)\s*:\s*->\s*(\S+)\s*\.\s*$', f, re.M)
                  for n in [ns] if ' ' not in ns)
    for ns, s in re.findall(r'^\s*ops\s+(.*?)\s*:\s*->\s*(\S+)\s*\.\s*$', f, re.M):
        for n in ns.split():
            consts[n] = s
    lits = []          # (key, polarity, kind, text)
    for e in re.findall(r'^\s*eq\s+(.*?)\s*\.\s*$', f, re.M):
        lhs, rhs = top_split(e, ' = ')[0], ' = '.join(top_split(e, ' = ')[1:])
        if rhs in ('true', 'false'):
            inner = strip_par(lhs)
            parts = top_split(inner, ' = ')
            if len(parts) == 2:          # (L = R) = true/false
                lits.append((eqkey(*parts), rhs == 'true', 'term', inner))
            else:                        # T = true/false : term split
                lits.append((inner, rhs == 'true', 'term', inner))
        else:                            # L = R : positive equality split
            lits.append((eqkey(lhs, rhs), True, 'eq', '%s = %s' % (lhs, rhs)))
    red = re.search(r'^\s*red\s+(.*?)\s*\.\s*$', f, re.M | re.S).group(1)
    # red P1 implies (P2 implies ... C), each Pi a conjunction of instances
    prem, concl = [], strip_par(red)
    while True:
        parts = top_split(concl, ' implies ')
        if len(parts) == 1:
            break
        assert len(parts) == 2, red
        prem += top_split(strip_par(parts[0]), ' and ')
        concl = strip_par(parts[1])
    return consts, lits, prem, concl


INFIXES = ('||', '&')


def prefix(t):
    """Rewrite the infix operators _||_ and _&_ (and grouping parentheses) of a
    term into prefix form, e.g. (a || f(b) || c) -> _||_(a,_||_(f(b),c)):
    CiMPA's :imp substitution parser only accepts constants and prefix terms."""
    t = strip_par(t.strip())
    for op in INFIXES:
        parts = top_split(t, ' %s ' % op)
        if len(parts) > 1:
            out = prefix(parts[-1])
            for x in reversed(parts[:-1]):
                out = '_%s_(%s,%s)' % (op, prefix(x), out)
            return out
    m = re.match(r'^([^\s(]+)\((.*)\)$', t, re.S)
    if m:
        return '%s(%s)' % (m.group(1), ','.join(prefix(a) for a in top_split(m.group(2), ',')))
    return t


class Gen:
    def __init__(self, name):
        self.name = name
        inp = open(os.path.join(M, 'inputs', 'input-%s.cafe' % name)).read()
        self.sig = {}
        for m in re.finditer(r'^\s*(?:inv|generate)\s+(\w+\(.*?\))', inp, re.M):
            n, a = parse_sig(m.group(1))
            self.sig[n] = a
        self.tr = transitions(open(os.path.join(M, 'pq.cafe')).read())
        text = open(os.path.join(M, 'proofs', name + '.cafe')).read()
        self.frags = [parse_fragment(f) for f in re.findall(r'open INV \.(.*?)\nclose', text, re.S)]
        used = sorted(set(re.findall(r'use (\w+) as a lemma', text)) - {name})
        self.lemmas = used
        self.label = {l: 'proven-goal%d' % i for i, l in enumerate(used)}
        self.label[name] = name
        self.out = []
        self.ndef = 0

    def ren(self, t, mp):
        return re.sub(r'(?<![\w\-@#\\])([A-Za-z][\w]*)(?![\w\-@#(])',
                      lambda m: mp.get(m.group(1), m.group(1)), t)

    def case_of(self, concl):
        m = re.match(r'\s*\w+\((\w+)\(', concl)
        if m and m.group(1) in self.tr:
            return m.group(1)
        return 'init'

    def leaf(self, fr, mp):
        consts, lits, prem, concl = fr
        for p in prem:
            n, args = re.match(r'(\w+)\((.*)\)$', p.strip(), re.S).groups()
            args = top_split(args, ',')
            vs = self.sig[n]
            assert len(args) == len(vs), p
            label = self.label[n]
            sub = []
            for (v, srt), a in zip(vs, args):
                if srt == 'Sys':
                    assert a == 's', 'lemma %s not at state s' % p
                    continue
                sub.append('%s:%s <- %s' % (v, srt, prefix(self.ren(a, mp))))
            self.out.append('\t:imp [%s] by {%s ;}' % (label, ' ; '.join(sub)))
        self.out.append('\t:apply(rd)\n')

    def tree(self, leaves, mp, used):
        if len(leaves) == 1:
            rest = [l for l in leaves[0][1] if l[0] not in used]
            if rest:
                raise ValueError('leaf with unsplit literal(s): %s' % rest)
            return self.leaf(leaves[0], mp)
        key = None
        for k0, _, _, _ in leaves[0][1]:
            if k0 in used:
                continue
            pols = set()
            for fr in leaves:
                ps = [l[1] for l in fr[1] if l[0] == k0]
                if not ps:
                    break
                pols.add(ps[0])
            else:
                if pols == {True, False}:
                    key = k0
                    break
        if key is None:
            raise ValueError('no common split literal among %d leaves' % len(leaves))
        lits = [l for fr in leaves for l in fr[1] if l[0] == key]
        eqs = [l for l in lits if l[1] and l[2] == 'eq']
        self.ndef += 1
        d = 'csb%d' % self.ndef
        if eqs:   # positive branch is the rewrite rule L -> R used by IPSG
            self.out.append('\t:def %s = :ctf {eq %s .}' % (d, self.ren(eqs[0][3], mp)))
        else:
            self.out.append('\t:def %s = :ctf [%s .]' % (d, self.ren(lits[0][3], mp)))
        self.out.append('\t:apply(%s)\n' % d)
        pos = [fr for fr in leaves if any(l[0] == key and l[1] for l in fr[1])]
        neg = [fr for fr in leaves if any(l[0] == key and not l[1] for l in fr[1])]
        self.tree(pos, mp, used | {key})
        self.tree(neg, mp, used | {key})

    def run(self, order):
        gvars = self.sig[self.name]
        base = {}
        for v, srt in gvars:
            if srt != 'Sys':
                base[v.lower()] = '%s@%s' % (v, srt)
        base['s'] = 'S#Sys'
        cases = {}
        for fr in self.frags:
            cases.setdefault(self.case_of(fr[3]), []).append(fr)
        missing = set(cases) - set(order)
        assert not missing, missing
        o = []
        o.append('load %s/pq.cafe .\nload %s/invariants.cafe .\n' % (M, M))
        for l in self.lemmas:
            o.append(':proven(%s(%s))' % (l, ','.join('%s:%s' % vs for vs in self.sig[l])))
        o.append(':goal{\n  eq [%s :nonexec] : %s(%s) = true .\n}' %
                 (self.name, self.name, ','.join('%s:%s' % vs for vs in gvars)))
        o.append(':ind on (S:Sys)\n:apply(si)\n')
        self.out = o
        for c in order:
            if c not in cases:
                raise ValueError('no fragment for case %s' % c)
            self.out.append('-- case %s (%d fragments)\n:apply(tc)' % (c, len(cases[c])))
            mp = dict(base)
            if c != 'init':
                names = cimpa_args(self.tr[c])
                for i, n in enumerate(names[1:], 1):
                    mp['r%d' % i] = n
            self.tree(cases[c], mp, frozenset())
        return '\n'.join(self.out) + '\n'


if __name__ == '__main__':
    name = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(W, 'direct', name + '.cafe')
    order = open(os.path.join(W, 'scripts', 'si-order.txt')).read().split()
    g = Gen(name)
    s = g.run(order)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    open(out, 'w').write(s)
    print('%s: %d fragments, lemmas %s -> %s' % (name, len(g.frags), ' '.join(g.lemmas) or '-', out))
