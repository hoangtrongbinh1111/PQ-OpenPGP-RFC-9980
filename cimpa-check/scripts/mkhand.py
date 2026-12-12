#!/usr/bin/env python3
"""CiMPA proof scripts for the hand-written single-state proof scores.

Usage: mkhand.py NAME [OUT]      (default OUT = handwritten/NAME.cafe)

The proof score model/proofs/NAME.cafe reasons at one arbitrary state s:
    red (L1(..) and L2(..)) implies NAME(s,..) .      (possibly several
fragments that differ by a case split).  The CiMPA script
  * declares each used lemma Li as a labelled, NON-executable axiom of a module
    LEM-NAME (trusted here; Li is proved in its own file),
  * states NAME(S:Sys,..) = true as the goal, sets the variable for :ind (only
    so that CiMPA accepts :apply commands; no induction is applied),
  * applies the theorem of constants, rebuilds the case-split tree from the
    fragments (same algorithm as ipsg2cimpa.py, or an explicit SPLITS entry),
    and at every leaf instantiates the lemmas with :imp and reduces.
"""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipsg2cimpa as g

W, M = g.W, g.M



def opsorts():
    """op name -> argument sorts, from invariants.cafe"""
    t = open(os.path.join(M, 'invariants.cafe')).read()
    return {m.group(1): m.group(2).split()
            for m in re.finditer(r'^\s*op\s+(\w+)\s*:\s*([^\n]*?)->\s*Bool\s*$', t, re.M)}


def varnames(sorts):
    out, seen = [], {}
    for s in sorts:
        base = ''.join(c for c in s if c.isupper()) or s[0].upper()
        seen[base] = seen.get(base, 0) + 1
        out.append('%s%d' % (base, seen[base]))
    return out


class Hand(g.Gen):
    def __init__(self, name):
        self.name = name
        text = open(os.path.join(M, 'proofs', name + '.cafe')).read()
        self.frags = [g.parse_fragment(f) for f in re.findall(r'open INV \.(.*?)\nclose', text, re.S)]
        self.ops = opsorts()
        lem = []
        for fr in self.frags:
            for p in fr[2]:
                n = re.match(r'(\w+)\(', p).group(1)
                if n not in lem:
                    lem.append(n)
        self.lemmas = lem
        self.sig = {n: list(zip(varnames(self.ops[n]), self.ops[n])) for n in lem}
        self.label = {n: n for n in lem}
        self.ndef = 0

    def leaf(self, fr, mp):
        consts, lits, prem, concl = fr
        for p in prem:
            n, args = re.match(r'(\w+)\((.*)\)$', p.strip(), re.S).groups()
            args = g.top_split(args, ',')
            sub = ['%s:%s <- %s' % (v, s, self.ren(a, mp)) for (v, s), a in zip(self.sig[n], args)]
            self.out.append('\t:imp [%s] by {%s ;}' % (n, ' ; '.join(sub)))
        self.out.append('\t:apply(rd)\n')

    def run(self):
        consts, _, _, concl = self.frags[0]
        n, args = re.match(r'(\w+)\((.*)\)$', concl.strip(), re.S).groups()
        assert n == self.name, concl
        args = g.top_split(args, ',')
        gv = [(a.upper(), consts[a]) for a in args]
        mp = {a: '%s@%s' % (v, s) for a, (v, s) in zip(args, gv)}
        o = ['load %s/pq.cafe .\nload %s/invariants.cafe .\n' % (M, M),
             '-- lemmas, proved in their own files, trusted here as non-executable axioms',
             'mod LEM-%s {\n  pr(INV)' % self.name]
        for l in self.lemmas:
            o.append('  eq [%s :nonexec] : %s(%s) = true .' %
                     (l, l, ','.join('%s:%s' % vs for vs in self.sig[l])))
        o.append('}\n')
        o.append(':goal{\n  eq [%s :nonexec] : %s(%s) = true .\n}' %
                 (self.name, self.name, ','.join('%s:%s' % vs for vs in gv)))
        if self.name.startswith('keySe'):
            # structural induction on the public keys (single constructor keygen), see keyse()
            o.append(':ind on (PKM:MLK-PublicK)\n:apply(si)\n:ind on (PKE:ECDHK-PublicK)\n:apply(si)\n:apply(tc)\n')
            mp['pkm'] = 'mlk-keygen(M#MLK-SecretK)'
            mp['pke'] = 'ecdhk-keygen(E#ECDHK-SecretK)'
        else:
            o.append(':ind on (S:Sys)\n:apply(tc)\n')
        self.out = o
        if self.name.startswith('keySe'):
            self.keyse(mp)
        else:
            self.tree(self.frags, mp, frozenset())
        return '\n'.join(self.out) + '\n'

    def keyse(self, mp):
        """fragments: f1 [pkm,pke genuine], f2 [getSecret(pkm) /= PriK(b)],
        f3 [pkm genuine, getSecret(pke) /= PriK(b)].

        The proof score splits on `pk = keygen(PriK(b))` versus
        `getSecret(pk) /= PriK(b)`, exhaustive only through the axiom
        eq (PK = PK2) = (getSecret(PK) = getSecret(PK2)) of pq.cafe, which CiMPA
        cannot exploit (a :ctf on `pk = keygen(..)` leaves an inconsistent
        sub-branch it cannot close, and an auxiliary lemma
        (getSecret(pk) = SK) implies (pk = keygen(SK)) reduces to true by that
        same axiom without making pk rewrite to keygen(..)).  Instead the script
        applies CiMPA's structural induction to the two public keys: keygen is
        the only constructor of MLK-PublicK and of ECDHK-PublicK, so :apply(si)
        yields the single (non-recursive) case pkm = mlk-keygen(M#), pke =
        ecdhk-keygen(E#).  Then the split is on the secrets, M# = MLK-PriK(b)
        and E# = ECDHK-PriK(b) (:ctf, exhaustive by construction); the three
        resulting goals are exactly fragments f1, f3, f2."""
        f1, f2, f3 = self.frags
        r = lambda t: self.ren(t, mp)
        o = self.out
        o.append('\t:def csb1 = :ctf {eq M#MLK-SecretK = %s .}' % r('MLK-PriK(b)'))
        o.append('\t:apply(csb1)\n')
        o.append('\t:def csb2 = :ctf {eq E#ECDHK-SecretK = %s .}' % r('ECDHK-PriK(b)'))
        o.append('\t:apply(csb2)\n')
        o.append('\t-- pkm = mlk-keygen(MLK-PriK(b)), pke = ecdhk-keygen(ECDHK-PriK(b)): genuine subkey')
        self.leaf(f1, mp)
        o.append('\t-- pkm genuine, ecdhk-getSecret(pke) = E# /= ECDHK-PriK(b)')
        self.leaf(f3, mp)
        o.append('\t-- mlk-getSecret(pkm) = M# /= MLK-PriK(b)')
        self.leaf(f2, mp)

if __name__ == '__main__':
    name = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(W, 'handwritten', name + '.cafe')
    h = Hand(name)
    s = h.run()
    os.makedirs(os.path.dirname(out), exist_ok=True)
    open(out, 'w').write(s)
    print('%s: %d fragments, lemmas %s -> %s' % (name, len(h.frags), ' '.join(h.lemmas), out))
