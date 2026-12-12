#!/usr/bin/env python3
# Regenerates review/axiom-inventory.md from the CURRENT repo/rfc9980q/pq.cafe.
#   python3 review/axiom-inventory.py [path/to/pq.cafe] > review/axiom-inventory.md
# Every axiom is located by a verbatim pattern; each pattern must match exactly one
# eq/ceq statement inside its module, and every eq/ceq up to the end of module EVENT
# must be either an inventoried axiom or a listed definitional equation; otherwise the
# script aborts. To check the committed file: regenerate to a temporary file and diff.
import os, re, sys
PQ = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'repo', 'rfc9980q', 'pq.cafe')
src = open(PQ).read().splitlines()
def eqline(i):
    return re.match(r'^\s*c?eq\s', src[i]) is not None
mods = {}
cur = None
for i, l in enumerate(src, 1):
    m = re.match(r'^mod[!*]?\s+([A-Za-z-]+)', l)
    if m: cur = m.group(1); mods[cur] = [i, None]
    if l.startswith('}') and cur: mods[cur][1] = i; cur = None
def ws(s): return re.sub(r'\s+', ' ', s).strip()
def stmt(i):
    t = src[i - 1]; j = i
    while not re.search(r'\.\s*(--.*)?$', src[j - 1]) and j < len(src):
        j += 1; t += ' ' + src[j - 1]
    return ws(t)
def find(mod, pat):
    a, b = mods[mod]
    hits = [i for i in range(a, b + 1) if eqline(i - 1) and pat in stmt(i)]
    if len(hits) != 1:
        sys.exit(f'pattern {pat!r} in {mod}: {hits}')
    return hits[0]

rows = []   # (section, lines, eq-text, class, reading, flags)
def row(sec, mods_pats, eqtext, cls, reading, flag=''):
    lines = [find(m, p) for m, p in mods_pats]
    rows.append((sec, lines, eqtext, cls, reading, flag))

secK = 'KEM'
def kem(pm, pe, eqt, cls, rd, flag=''):
    row(secK, [('ML-KEM', pm), ('ECDH-KEM', pe)], eqt, cls, rd, flag)
kem("eq (PK' = PK2') = (mlk-getSecret(PK') = mlk-getSecret(PK2'))",
    "eq (PK' = PK2') = (ecdhk-getSecret(PK') = ecdhk-getSecret(PK2'))",
    "`(PK = PK2) = (getSecret(PK) = getSecret(PK2))`", 'F',
    "Public-key injectivity / no junk: with `getSecret(keygen(K)) = K` it gives `PK = keygen(getSecret(PK))` for every public key, and `keygen` injective. See the section *The public-key axiom* below.", 'NJ')
kem("ceq (mlk-decaps(C, K') = (K' & K2')) = false", "ceq (ecdhk-decaps(C, K') = (K' & K2')) = false",
    "`(decaps(C,K') = (K' & K2')) = false if K2' ≠ getSecret(C)`", 'I', "I-1: wrong-key decapsulation gives a value unrelated to every honest shared secret.")
kem("ceq (mlk-decaps(C, K') = (K2' & K3')) = false", "ceq (ecdhk-decaps(C, K') = (K2' & K3')) = false",
    "`(decaps(C,K') = (K2' & K3')) = false if K' ≠ K2'`", 'I', "I-2: a decapsulation result determines the decapsulation key.")
kem("eq ((K' & K2') = (K3' & K4'))", "eq ((K' & K2') = (K3' & K4'))",
    "`((K & K2) = (K3 & K4)) = (K = K3 and K2 = K4)`", 'F', "`_&_` is a constructor (injectivity).")
kem("eq (mlk-encapsK(PK',K') = mlk-encapsK(PK2',K2'))", "eq (ecdhk-encapsK(PK',K') = ecdhk-encapsK(PK2',K2'))",
    "`(encapsK(PK,K) = encapsK(PK2,K2)) = (PK = PK2 and K = K2)`", 'D', "Never fires: `encapsK` is rewritten to `getSecret(PK) & K` (l. 29/78) first. Would follow from the `_&_` row and the public-key axiom.")
kem("eq (mlk-encapsC(PK',K') = mlk-encapsC(PK2',K2'))", "eq (ecdhk-encapsC(PK',K') = ecdhk-encapsC(PK2',K2'))",
    "`(encapsC(PK,K) = encapsC(PK2,K2)) = (PK = PK2 and K = K2)`", 'F', "`encapsC` is a constructor (injectivity).")
kem("eq (mlk-decaps(C,K') = mlk-decaps(C2,K2'))", "eq (ecdhk-decaps(C,K') = ecdhk-decaps(C2,K2'))",
    "`(decaps(C,K') = decaps(C2,K2')) = (C = C2 and K' = K2')`", 'I', "I-3: irreducible (wrong-key or abstract) decapsulations are free values.")
kem("eq (mlk-decaps(C,K') = mlk-encapsK(PK',K2'))", "eq (ecdhk-decaps(C,K') = ecdhk-encapsK(PK',K2'))",
    "`(decaps(C,K') = encapsK(PK',K2')) = …`", 'D', "Never fires: `encapsK` is rewritten first.")

secS = 'SIG'
row(secS, [('ML-DSA', 'eq mldsa-public(mldsa-getPrivate(PK)) = PK'), ('Ed-DSA', 'eq eddsa-public(eddsa-getPrivate(PK)) = PK')],
    "`public(getPrivate(PK)) = PK`", 'F', "No junk for signature public keys: every public key is `public` of its private key (stated directly; cf. the KEM public-key axiom).", 'NJ')
row(secS, [('ML-DSA', 'eq (PK = PK2) = (mldsa-getPrivate(PK) = mldsa-getPrivate(PK2))'), ('Ed-DSA', 'eq (PK = PK2) = (eddsa-getPrivate(PK) = eddsa-getPrivate(PK2))')],
    "`(PK = PK2) = (getPrivate(PK) = getPrivate(PK2))`", 'F', "`public` is injective: distinct private keys have distinct public keys.", 'NJ')

secP = 'PRIN'
for k, kind, cls in [('MLDSA-PriK', 'Pri', 'F'), ('MLDSA-PubK', 'Pub', 'D'), ('EdDSA-PriK', 'Pri', 'F'), ('EdDSA-PubK', 'Pub', 'D'),
                     ('MLK-PubK', 'Pub', 'D'), ('MLK-PriK', 'Pri', 'F'), ('ECDHK-PubK', 'Pub', 'D'), ('ECDHK-PriK', 'Pri', 'F')]:
    rd = ("`%s : Prin -> …` is a constructor: each principal has its own key." % k) if cls == 'F' else \
         ("Never fires: `%s(B)` is rewritten to `keygen`/`public` of the private key (l. 159–162) first. Would follow from the private-key row and the public-key axiom." % k)
    row(secP, [('PRINCIPAL', 'eq (%s(A) = %s(B)) = (A = B)' % (k, k))], "`(%s(A) = %s(B)) = (A = B)`" % (k, k), cls, rd)
row(secP, [('PRINCIPAL', 'eq (pkNPair(MLK-LSK, N) = pkNPair(MLK-LSK2, N2))')], "`(pkNPair(L,N) = pkNPair(L2,N2)) = (L = L2 and N = N2)`", 'F', "`pkNPair` is a constructor.")
row(secP, [('PRINCIPAL', 'ceq (s(N) < N2) = false if not(N < N2)')], "`(s(N) < N2) = false if not(N < N2)`", 'A', "Peano: `s(N) < N2` implies `N < N2`.")
row(secP, [('PRINCIPAL', 'eq (N < N) = false')], "`(N < N) = false`", 'A', "Irreflexivity of `<`.")

secD = 'DATA'
row(secD, [('DATA', 'eq (errData = D1) = false')], "`(errData = D1) = false`", 'S', "`ErrData` and `Data` are disjoint subsorts of `Data&Err`.")
row(secD, [('DATA', 'eq (DE = (DE2 || DL2)) = false')], "`(DE = (DE2 || DL2)) = false`", 'F', "An atom is not a list of length ≥ 2 (`_||_` is an assoc constructor).")
row(secD, [('DATA', 'eq ((DE || DL) = (DE2 || DL2))')], "`((DE || DL) = (DE2 || DL2)) = (DE = DE2 and DL = DL2)`", 'F', "Freeness modulo associativity, head decomposition (`DE` is an atom).")
row(secD, [('DATA', 'eq ((DL || DE) = (DL2 || DE2))')], "`((DL || DE) = (DL2 || DE2)) = (DE = DE2 and DL = DL2)`", 'F', "Freeness modulo associativity, tail decomposition.")
row(secD, [('DATA', 'eq DE \\in (DL2 || DL3) = DE \\in DL2 or DE \\in DL3')], "`DE \\in (DL2 || DL3) = DE \\in DL2 or DE \\in DL3`", 'P', "Proved by structural induction on `DL2` from l. 257–259 in `proofs/dataL.cafe` (lemma L1).")
row(secD, [('DATA', 'ceq DL \\in (DL2 || DL3) = true if DL \\in DL3')], "`DL \\in (DL2 || DL3) = true if DL \\in DL3`", 'P', "Proved by structural induction on `DL` from l. 257–259 and L1 in `proofs/dataL.cafe` (lemma L2).")
row(secD, [('DATA', 'eq D1 \\in errData = false')], "`D1 \\in errData = false`", 'S', "Instance of l. 258 and l. 249: a `Data` term is never `errData`.")
sortvars = [('P', 'Prin'), ('LPK', 'PubKey'), ('EcdhkSecK', 'ECDHK-SecretK'), ('MlkSecK', 'MLK-SecretK'), ('MldsaPriK', 'MLDSA-PrivateK'),
            ('EddsaPriK', 'EdDSA-PrivateK'), ('EcdhkPubK', 'ECDHK-PublicK'), ('EcdhkSS', 'ECDHK-ShareS'), ('LSKT', 'MLK-PriKeyTime'),
            ('MlkPubK', 'MLK-PublicK'), ('MlkCi', 'MLK-Cipher'), ('EcdhkCi', 'ECDHK-Cipher'), ('MlkSS', 'MLK-ShareS'), ('RwM', 'RawMsg'),
            ('MldsaPubK', 'MLDSA-PublicK'), ('EddsaPubK', 'EdDSA-PublicK'), ('KD', 'KeyData')]
for v, s in sortvars:
    row(secD, [('DATA', 'ceq (%s = D1) = false if' % v)], "`(%s = D1) = false if D1 :is <other sort> …` (`%s`)" % (v, s), 'S',
        "Sort discipline: every sort in the condition is neither a subsort nor a supersort of `%s` (checked against l. 206–211), so the carriers are disjoint in the free model." % s)

secE = 'ENC'
E = 'ENCRYPTION'
def enc(p, eqt, cls, rd):
    row(secE, [(E, p)], eqt, cls, rd)
enc('eq (h(DL) = h(DL2)) = (DL = DL2)', '`(h(DL) = h(DL2)) = (DL = DL2)`', 'F', '`h` is a constructor (collision-free hash).')
enc('eq (kcombine(DL) = kcombine(DL2)) = (DL = DL2)', '`(kcombine(DL) = kcombine(DL2)) = (DL = DL2)`', 'F', '`kcombine` is a constructor (collision-free combiner).')
enc('eq (EdDSA-Sign(EdDSA-SK,D1) = EdDSA-Sign(EdDSA-SK2,D2))', '`(EdDSA-Sign(SK,D1) = EdDSA-Sign(SK2,D2)) = (SK = SK2 and D1 = D2)`', 'I', 'I-4: an Ed25519 signature determines its key and message.')
enc('eq (MLDSA-Sign(MLDSA-SK,D1) = MLDSA-Sign(MLDSA-SK2,D2))', '`(MLDSA-Sign(SK,D1) = MLDSA-Sign(SK2,D2)) = (SK = SK2 and D1 = D2)`', 'I', 'I-4: an ML-DSA signature determines its key and message.')
enc('eq (senc(KD,DL) = senc(KD2,DL2))', '`(senc(KD,DL) = senc(KD2,DL2)) = (KD = KD2 and DL = DL2)`', 'F', '`senc` is a constructor.')
enc('ceq (h(DL) = D2) = false if isBasicType(D2)', '`(h(DL) = D2) = false if isBasicType(D2)`', 'F', 'A hash is not an atom of a basic sort.')
enc('ceq (kcombine(DL) = D2) = false if isBasicType(D2) and not(D2 :is KeyData)', '`(kcombine(DL) = D2) = false if isBasicType(D2) and not(D2 :is KeyData)`', 'F', 'A combiner output is not a basic atom of another sort (`KeyData` excluded on purpose, see l. 376–377).')
enc('eq (kcombine(DL) = SKV) = false', '`(kcombine(DL) = SKV) = false`', 'S', '`KeyEncKey` and `SessionKey` are disjoint.')
enc('eq (SKV = kcombine(DL)) = false', '`(SKV = kcombine(DL)) = false`', 'S', 'Same, other orientation.')
enc('eq (KEKV = SKV) = false', '`(KEKV = SKV) = false`', 'S', '`KeyEncKey` and `SessionKey` are disjoint.')
enc('eq (SKV = KEKV) = false', '`(SKV = KEKV) = false`', 'S', 'Same, other orientation.')
enc('ceq (EdDSA-Sign(EdDSA-SK,D0) = D2) = false if isBasicType(D2)', '`(EdDSA-Sign(SK,D0) = D2) = false if isBasicType(D2)`', 'I', 'I-5: a signature is not a basic datum.')
enc('ceq (MLDSA-Sign(MLDSA-SK,D0) = D2) = false if isBasicType(D2)', '`(MLDSA-Sign(SK,D0) = D2) = false if isBasicType(D2)`', 'I', 'I-5: a signature is not a basic datum.')
enc('ceq (senc(KD,DL) = D2) = false if isBasicType(D2)', '`(senc(KD,DL) = D2) = false if isBasicType(D2)`', 'F', 'A ciphertext is not a basic atom.')
pairs = [('eq (h(DL) = EdDSA-Sign(EdDSA-SK,D1)) = false', 'I'), ('eq (h(DL) = kcombine(DL)) = false', 'F'), ('eq (h(DL) = MLDSA-Sign(MLDSA-SK,D2)) = false', 'I'),
         ('eq (h(DL) = senc(KD,DL)) = false', 'F'), ('eq (EdDSA-Sign(EdDSA-SK,D1) = MLDSA-Sign(MLDSA-SK,D2)) = false', 'I'),
         ('eq (EdDSA-Sign(EdDSA-SK,D1) = senc(KD,DL)) = false', 'I'), ('eq (EdDSA-Sign(EdDSA-SK,D1) = senc(KD,DL2)) = false', 'I'),
         ('eq (EdDSA-Sign(EdDSA-SK,D1) = kcombine(DL)) = false', 'I'), ('eq (MLDSA-Sign(MLDSA-SK,D2) = senc(KD,DL)) = false', 'I'),
         ('eq (MLDSA-Sign(MLDSA-SK,D2) = kcombine(DL)) = false', 'I'), ('eq (MLDSA-Sign(MLDSA-SK,D2) = EdDSA-Sign(EdDSA-SK,D1)) = false', 'I'),
         ('eq (MLDSA-Sign(MLDSA-SK,D2) = senc(KD,DL2)) = false', 'I'), ('eq (senc(KD,DL2) = EdDSA-Sign(EdDSA-SK,D1)) = false', 'I'),
         ('eq (senc(KD,DL2) = MLDSA-Sign(MLDSA-SK,D1)) = false', 'I'), ('eq (senc(KD,DL2) = h(DL)) = false', 'F'), ('eq (senc(KD,DL2) = kcombine(DL)) = false', 'F')]
for p, cls in pairs:
    t = p[3:]
    rd = 'I-6: no confusion between a signature and another construction.' if cls == 'I' else 'No confusion between two distinct constructors.'
    if 'h(DL) = kcombine(DL)' in p: rd += ' Redundant: covered by `(h(DL) = D2) = false if isBasicType(D2)` (`kcombine(…)` is `KeyData`, hence basic).'
    if 'h(DL) = senc(KD,DL)' in p: rd += ' Redundant: the other orientation `(senc(KD,DL2) = h(DL)) = false` is general.'
    if 'senc(KD,DL2)) = false' in p and 'Sign' in p and p.startswith('eq (EdDSA'): rd += ' Duplicate of the preceding row up to variable names.'
    if 'senc(KD,DL2)) = false' in p and p.startswith('eq (MLDSA'): rd += ' Duplicate of `(MLDSA-Sign(…) = senc(KD,DL)) = false` up to variable names.'
    enc(p, '`%s`' % t, cls, rd)

secM = 'MSG'
row(secM, [('MESSAGE', 'eq (msg(A\',A,B,D,N) = msg(A2\',A2,B2,D2,N2))')], "`(msg(A',A,B,D,N) = msg(A2',A2,B2,D2,N2)) = (…componentwise…)`", 'F', '`msg` is a constructor.')
evs = ['ev', 'accClassic', 'accComposite', 'accAt', 'accLegacy', 'accP', 'stored']
args = {'ev': '(A,B,M)', 'accClassic': '(A,B,PM,PE)', 'accComposite': '(A,B,PM,PE)', 'accAt': '(A,B,PM,PE,Q)', 'accLegacy': '(A,B,PE)', 'accP': '(A,B,PM,PE,Q)', 'stored': '(A,B,PM,PE,Q)'}
args2 = {'ev': '(A2,B2,M2)', 'accClassic': '(A2,B2,PM2,PE2)', 'accComposite': '(A2,B2,PM2,PE2)', 'accAt': '(A2,B2,PM2,PE2,Q2)', 'accLegacy': '(A2,B2,PE2)', 'accP': '(A2,B2,PM2,PE2,Q2)', 'stored': '(A2,B2,PM2,PE2,Q2)'}
evrows = []
for e in evs:
    mp = [('EVENT', 'eq (%s%s = %s%s)' % (e, args[e], f, args2[f])) for f in evs]
    row(secM, mp, "`%s%s = X(…)` for the 7 event constructors X: injectivity (X = `%s`) and 6 distinctness equations" % (e, args[e], e), 'F',
        '`%s` is a constructor; events of different kinds are distinct.' % e + (' Added in round 7 (R4).' if e == 'accP' else ' Added in round 9 (per-sender pinning).' if e == 'stored' else ''))

# ---------- definitional equations (current lines) ----------
defs = [
 ('ML-KEM', ["eq mlk-getSecret(mlk-keygen(K')) = K'", "eq mlk-getSecret(mlk-encapsC(PK', K2')) = K2'", "eq mlk-getPublic(mlk-encapsC(PK', K2')) = PK'"], 'projections'),
 ('ECDH-KEM', ["eq ecdhk-getSecret(ecdhk-keygen(K')) = K'", "eq ecdhk-getSecret(ecdhk-encapsC(PK', K2')) = K2'", "eq ecdhk-getPublic(ecdhk-encapsC(PK', K2')) = PK'"], 'projections'),
 ('ML-KEM', ["eq mlk-encapsK(PK',K') = (mlk-getSecret(PK') & K')", "ceq mlk-decaps(C, K') = (K' & mlk-getSecret(C)) if"], 'KEM correctness'),
 ('ECDH-KEM', ["eq ecdhk-encapsK(PK',K') = (ecdhk-getSecret(PK') & K')", "ceq ecdhk-decaps(C, K') = (K' & ecdhk-getSecret(C)) if"], 'KEM correctness'),
 ('ML-DSA', ['eq mldsa-getPrivate(mldsa-public(SK)) = SK'], 'projections'),
 ('Ed-DSA', ['eq eddsa-getPrivate(eddsa-public(SK)) = SK'], 'projections'),
 ('PRINCIPAL', ['eq ECDHK-PubK(B) =', 'eq MLK-PubK(B) =', 'eq MLDSA-PubK(B) =', 'eq EdDSA-PubK(B) ='], 'long-term public keys of a principal'),
 ('PRINCIPAL', ['eq MLK-PriK(pkNPair(MLK-LSK, N)) = MLK-LSK', 'eq time(pkNPair(MLK-LSK, N)) = N'], 'projections'),
 ('DATA', ['eq (DE || DL) \\in DL2 =', 'eq DE \\in DE2 = (DE = DE2)', 'eq DE \\in (DE2 || DL2) ='], 'membership `\\in` on lists'),
 ('DATA', ['eq isNotPriKeyTime(errData)', 'eq isNotPriKeyTime(D1)', 'eq isBasicType(errData)', 'eq isBasicType(D1)'], 'sort tests'),
 ('ENCRYPTION', ['eq sdec(KD, senc(KD,DL)) = DL', 'ceq sdec(KD, senc(KD2,DL)) = errData', 'ceq sdec(KD, D) = errData'], '`sdec` (used by no transition or property)'),
 ('ENCRYPTION', ['ceq isCipher(D) = false', 'eq isCipher(h(DL))', 'eq isCipher(kcombine(DL))', 'eq isCipher(EdDSA-Sign', 'eq isCipher(MLDSA-Sign', 'eq isCipher(senc'], '`isCipher`'),
 ('ENCRYPTION', ['eq EdDSA-Verify(', 'eq MLDSA-Verify('], 'signature verification'),
 ('SET', ['eq E1 \\in empty = false', 'eq E1 \\in E2 = (E1 = E2)', 'eq E1 \\in (E2 S)'], 'set membership'),
 ('BAG', ['eq E1 \\in void = false', 'eq E1 \\in E2 = (E1 = E2)', 'eq E1 \\in (E2,B)'], 'bag membership'),
 ('EVENT', ['eq EV \\in enil = false', 'eq EV \\in (EV2 ; EVS)'], 'event-log membership'),
]
deflines = []
defrows = []
for mod, pats, what in defs:
    ls = [find(mod, p) for p in pats]
    deflines += ls
    defrows.append((mod, what, ls))

# ---------- coverage check ----------
ax = [l for r in rows for l in r[1]]
assert len(ax) == len(set(ax)), 'duplicate axiom line'
assert not set(ax) & set(deflines)
last = mods['EVENT'][1]
alleq = [i for i in range(1, last + 1) if eqline(i - 1)]
missing = sorted(set(alleq) - set(ax) - set(deflines))
assert not missing, missing
nlate = sum(1 for i in range(last + 1, len(src) + 1) if eqline(i - 1))
from collections import Counter
cnt = Counter()
for r in rows: cnt[r[3]] += len(r[1])
assert len(ax) == 135 and dict(cnt) == {'F': 78, 'S': 23, 'I': 22, 'A': 2, 'P': 2, 'D': 8}, \
    ('the recount differs from the paper (135 = F 78 + S 23 + I 22 + A/P/D 12)', len(ax), dict(cnt))

HISTORY = r'''## History

Line numbers in this section are those of `pq.cafe` in the round concerned. They are **not** current.

| Round, date | Change | Axioms (F / S / I / A+P+D / !) |
|---|---|---|
| 5 | First inventory (reviewer A, A-M5): 112 non-definitional equations, one flagged "!" (old l. 256, see below). | 112 (54 / 23 / 22 / 12 / 1) |
| 6 (2026-10-28) | Old l. 256 `(DE \|\| DL) \in DE2 = false` deleted from `pq.cafe` (not confluent). The unconditional clock update of `fkMsg` made conditional on `c-fkMsg` (`review/audit-guards.py`). Re-run: 75 proof scores, 71 OK, the same 4 expected FAIL, 8,909 fragments, 181 scenarios (`review/round6-*.txt`). | 111 (54 / 23 / 22 / 12 / 0) |
| 7 (2026-10-29) | Event constructor `accP` (R4): event equations 25 → 36. `cutoff`, `cut`, `qBeforeCut`, `c-pin4` and frame equations are definitional. | 122 (65 / 23 / 22 / 12 / 0) |
| 9 (2026-10-30) | Event constructor `stored` (per-sender pinning): event equations 36 → 49. `store4`, `c-store4` and frame equations are definitional. Re-run: 79 proof scores, 75 OK, 4 expected FAIL, 11,191 fragments, 203 scenarios (`review/round9-*.txt`, `review/verify-all.log`). | 135 (78 / 23 / 22 / 12 / 0) |
| 10 (2026-10-30) | Corollary `keySe4pin` adds no axiom. The paper's appendix table `tab:ideal` was later removed; Section 3.2.2 points to this file. | 135 (78 / 23 / 22 / 12 / 0) |
| 10 cleanup (2026-11-02) | This file regenerated from the current `pq.cafe` by `review/axiom-inventory.py` after review R1 (M3) found the previous version stale (summary still 112 with the "!" row, round-5 line numbers, `accP`/`stored` only in notes, reference to the removed appendix). The deleted equation was still present in `proofs/dataL.cafe`; it was removed there too and `dataL` re-run: 6/6 reductions true (`repo/rfc9980q/logs/check-dataL.log`). | 135 (78 / 23 / 22 / 12 / 0) |

### The deleted equation (round-5 l. 256), kept as history

`eq (DE || DL) \in DE2 = false .` was **not confluent** with `eq (DE || DL) \in DL2 = (DE \in DL2 and DL \in DL2)` (now l. 257). For `x || x` and `x`, the first gives `(x || x) \in x = false`, the second gives `x \in x and x \in x = true`, so the equational theory proved `true = false` on such terms (probe: `red (x || x) \in x` gave `false`, while `red (x || x) \in (x || x)` and `red x \in x` gave `true`). The affected terms have a single element on the right of `\in` and copies of it on the left. No property or transition has that shape: knowledge is always `… \in knl(S)` with `knl(S)` a list, and lemma arguments are list constants of sort `DataL`.

**Check that no result depended on it (round 6).** `repo/rfc9980q` was copied without the equation to a scratch directory and `check-proofs.sh` re-run on all 75 proof scores then present. The summary was identical, line for line, to `logs/check.summary` of that round: 71 OK and the same 4 expected FAIL (`authSingle`, `bind4`, `G4q`, `keyCQ`), with the same reduction counts. The equation was then deleted from `pq.cafe`. The `dataL` proof never used it: its base and step cases use only the three defining equations of `\in` (now l. 257–259).'''

# ------------------------------------------------------------------ rendering
def fmt(ls, twin=False):
    if twin and len(ls) == 2: return '%d / %d' % tuple(ls)
    ls = sorted(ls); out = []; a = b = ls[0]
    for x in ls[1:] + [None]:
        if x is not None and x == b + 1: b = x; continue
        out.append(str(a) if a == b else '%d–%d' % (a, b))
        if x is not None: a = b = x
    return ', '.join(out)
def rng(m): return 'l. %d–%d' % tuple(mods[m])
P = print
P('# Axiom inventory of the paper model `repo/rfc9980q/pq.cafe`')
P()
P('Regenerated on 2026-11-02 from the current `pq.cafe` (%d lines) by `review/axiom-inventory.py`. ' % len(src) +
  'All line numbers refer to that file. The script locates every equation by its verbatim text, aborts if a pattern does not match exactly one statement, '
  'and checks that every `eq`/`ceq` up to the end of module `EVENT` is either listed below as an axiom or listed as definitional. '
  'Re-check: `python3 review/axiom-inventory.py > /tmp/inv.md && diff /tmp/inv.md review/axiom-inventory.md`.')
P()
P('This file is the authoritative list of the hand-written axioms that the paper (Section 3.2.2) counts. '
  'The list with its cryptographic readings replaces the appendix table of earlier paper versions. '
  'Earlier versions of this file are summarised under *History* at the end.')
P()
P('## Summary')
P()
mrow = [('ML-KEM + X25519-KEM', ['KEM'], '%s, %s' % (rng('ML-KEM'), rng('ECDH-KEM'))),
        ('ML-DSA + Ed25519', ['SIG'], '%s, %s' % (rng('ML-DSA'), rng('Ed-DSA'))),
        ('PRINCIPAL', ['PRIN'], rng('PRINCIPAL')), ('DATA', ['DATA'], rng('DATA')), ('ENCRYPTION', ['ENC'], rng('ENCRYPTION')),
        ('MESSAGE + EVENT', ['MSG'], '%s, %s' % (rng('MESSAGE'), rng('EVENT')))]
C = ['F', 'S', 'I', 'A', 'P', 'D']
P('| Module | Lines | Axioms | F | S | I | A | P | D |')
P('|---|---|---|---|---|---|---|---|---|')
tot = {c: 0 for c in C}
for name, secs, lr in mrow:
    c = {k: 0 for k in C}
    for r in rows:
        if r[0] in secs: c[r[3]] += len(r[1])
    for k in C: tot[k] += c[k]
    P('| %s | %s | %d | %s |' % (name, lr, sum(c.values()), ' | '.join(str(c[k]) if c[k] else '–' for k in C)))
P('| **Total** | | **%d** | **%s** |' % (sum(tot.values()), '** | **'.join(str(tot[k]) for k in C)))
P()
P('In the paper\'s four-way split: freeness of constructors **F = %d**, sort discipline **S = %d**, '
  'arithmetic, proved or never-firing equations **A + P + D = %d + %d + %d = %d**, and idealization axioms **I = %d**; total **%d**.'
  % (tot['F'], tot['S'], tot['A'], tot['P'], tot['D'], tot['A'] + tot['P'] + tot['D'], tot['I'], sum(tot.values())))
P('No equation in the current file is unjustified: the former "!" axiom (`(DE || DL) \\in DE2 = false`, not confluent) was deleted in round 6 '
  '(l. %d of `pq.cafe` is now a comment that records the deletion), and it has now also been deleted from `proofs/dataL.cafe` (see History).'
  % [i for i, l in enumerate(src, 1) if 'removed (round 6)' in l][0])
P()
P('Coverage: lines 1–%d of `pq.cafe` (modules `ML-KEM` … `EVENT`) contain %d `eq`/`ceq` statements: the %d axioms below and %d definitional equations '
  '(listed in *Definitional equations*). The %d `eq`/`ceq` statements of module `PQOPENPGP` (%s) are all definitional: each left-hand side is headed by an '
  'observer applied to `init` or to a transition, by a transition, by an effective condition `c-…`, or by an abbreviation (`KEK`, `KEKC`, `C0`–`C2`, `SIGN`, '
  '`msig`, `esig`, `bindE`/`bindM`/`bindC`, `\\in\'`, `timeLeak`, `isLongTerm`); none has the form `(t = u) = …`.'
  % (mods['EVENT'][1], len(alleq), len(ax), len(deflines), nlate, rng('PQOPENPGP')))
P()
P('## Classification codes')
P()
P('| Code | Meaning |')
P('|---|---|')
P('| **F** | **Freeness.** `t` and `u` are headed by declared constructors (`{constr}`). The equation is the no-confusion or injectivity law of the free (initial) term model, modulo the declared `assoc` attribute. |')
P('| **S** | **Sort discipline.** In the free model the carriers of distinct basic sorts that are not related by subsorting are disjoint. |')
P('| **I** | **Idealization.** The operator is *not* a constructor (`EdDSA-Sign`, `MLDSA-Sign`, `mlk-decaps`, `ecdhk-decaps`) but is treated as free. This is the symbolic (Dolev–Yao) perfect-cryptography assumption. It is stated, not proved. See *The 22 idealization axioms*. |')
P('| **A** | **Arithmetic.** A theorem of Peano arithmetic on `Nat`. |')
P('| **P** | **Proved.** An inductive consequence of the definitions, proved in `repo/rfc9980q/proofs/dataL.cafe`. |')
P('| **D** | **Never fires.** The left-hand side contains a defined symbol that is always rewritten first. Listed for completeness; it would be sound if it fired. |')
P('| NJ | Flag (not a class): a *no-junk* axiom on a key sort. See the next section. |')
P()
kl = [r for r in rows if r[0] == 'KEM' and r[5] == 'NJ'][0][1]
sl = [r for r in rows if r[0] == 'SIG']
P('## The public-key axiom (no junk on key sorts)')
P()
P('Lines %d (ML-KEM) and %d (X25519): `eq (PK\' = PK2\') = (getSecret(PK\') = getSecret(PK2\'))`. It is counted under F, because in the initial model every public key is a '
  'constructor term `keygen(K)` and the equation follows from freeness. Its role is larger than that of a freeness law:' % tuple(kl))
P()
P('- **It makes every public key `keygen` of its secret.** Instantiating `PK2\' := keygen(getSecret(PK\'))` and using `getSecret(keygen(K)) = K` (l. %d/%d) gives '
  '`PK\' = keygen(getSecret(PK\'))` for every public key `PK\'`, including the fresh constants `pkm : MLK-PublicK` and `pke : ECDHK-PublicK` of the hand-written proof scores, '
  'whose sorts are otherwise loose. Together with the same equation read left to right, `keygen` is injective. So, under the loose reading of the proof constants, it is a '
  '*no-junk* assumption, not a consequence of freeness.' % (find('ML-KEM', "eq mlk-getSecret(mlk-keygen(K')) = K'"), find('ECDH-KEM', "eq ecdhk-getSecret(ecdhk-keygen(K')) = K'")))
P('- **Used by the `keySe*` case splits.** The proof scores `proofs/keySe4.cafe`, `keySe4pre.cafe`, `keySe6.cafe` and `keySe4pin.cafe` split on (1) `pkm = keygen(MLK-PriK(b))` and '
  '`pke = keygen(ECDHK-PriK(b))`, (2) `getSecret(pkm) ≠ MLK-PriK(b)`, (3) `pkm` genuine and `getSecret(pke) ≠ ECDHK-PriK(b)`. The split is exhaustive only because of this axiom.')
P('- **Used by the CiMPA structural induction on key sorts.** The CiMPA scripts of the same four corollaries (`cimpa-check/handwritten/keySe*.cafe`) use '
  '`:ind on (PKM:MLK-PublicK)` and `:ind on (PKE:ECDHK-PublicK)`, which generate the single case `pkm = mlk-keygen(M#)`, `pke = ecdhk-keygen(E#)`. '
  'This is valid only if every public key is `keygen` of some secret key, which is what the axiom states (see `cimpa-check/README.md`, "Round 10").')
P('- **Cryptographic reading.** Every public key in the model was generated honestly from a secret key, and distinct secret keys have distinct public keys.')
P('- **Signature keys.** For ML-DSA and Ed25519 the no-junk part is stated directly by `public(getPrivate(PK)) = PK` (l. %s) and injectivity by '
  '`(PK = PK2) = (getPrivate(PK) = getPrivate(PK2))` (l. %s).' % (fmt(sl[0][1], True), fmt(sl[1][1], True)))
P()
P('## The 22 idealization axioms (class I) and their cryptographic reading')
P()
P('These are the trusted cryptographic assumptions of the model. Each equates or separates terms headed by a non-constructor operator, so each is an assumption, not a consequence of freeness.')
P()
groups = [('I-1', '`decaps` with a wrong key differs from every honest shared secret: `(decaps(C,K\') = (K\' & K2\')) = false if K2\' ≠ getSecret(C)`',
           'Implicit rejection for ML-KEM (a wrong key yields a pseudorandom value); for X25519, a wrong key gives an unrelated Diffie–Hellman value.'),
          ('I-2', 'A decapsulation result determines the decapsulation key: `(decaps(C,K\') = (K2\' & K3\')) = false if K\' ≠ K2\'`',
           'The shared secret is bound to the recipient key pair.'),
          ('I-3', 'Two irreducible decapsulations are equal only if ciphertexts and keys are equal: `(decaps(C,K\') = decaps(C2,K2\')) = (C = C2 and K\' = K2\')`',
           'Junk values (wrong-key or abstract decapsulations) are free: distinct inputs give unrelated values.'),
          ('I-4', '`EdDSA-Sign` and `MLDSA-Sign` are injective in key and message',
           'Strong unforgeability (no malleability) and exclusive ownership: a signature determines its key and message.'),
          ('I-5', 'A signature differs from every basic datum: `(X-Sign(SK,D) = D2) = false if isBasicType(D2)`',
           'Signatures are atoms of their own kind.'),
          ('I-6', 'A signature differs from every hash, combiner output, ciphertext and signature of the other scheme',
           'No confusion between a signature and any other construction.')]
P('| Group | Axiom | Lines | Number | Cryptographic reading |')
P('|---|---|---|---|---|')
gtot = 0
for g, ax_, rd in groups:
    ls = sorted(l for r in rows if r[3] == 'I' and r[4].startswith(g + ':') for l in r[1])
    gtot += len(ls)
    P('| %s | %s | %s | %d | %s |' % (g, ax_, ', '.join(map(str, ls)), len(ls), rd))
assert gtot == 22
P('| | **Total** | | **%d** | |' % gtot)
P()
P('Taken together, I-1 to I-3 say that decapsulation behaves like a perfect KEM, and I-4 to I-6 say that the two signature schemes behave like perfect, '
  'non-malleable, exclusively owned signatures whose outputs are distinct from all other terms. This is the Dolev–Yao reading of RFC 9980\'s composite KEM and composite signature.')
P()
P('## Axioms by module')
P()
P('One row per axiom; the ML-KEM/X25519 and ML-DSA/Ed25519 twins share a row, and each event constructor has one row for its seven equations. '
  '"#" is the number of equations in the row.')
titles = {'KEM': 'ML-KEM (%s) and X25519-KEM (%s)' % (rng('ML-KEM'), rng('ECDH-KEM')),
          'SIG': 'ML-DSA (%s) and Ed25519 (%s)' % (rng('ML-DSA'), rng('Ed-DSA')),
          'PRIN': 'PRINCIPAL (%s)' % rng('PRINCIPAL'), 'DATA': 'DATA (%s)' % rng('DATA'),
          'ENC': 'ENCRYPTION (%s)' % rng('ENCRYPTION'), 'MSG': 'MESSAGE (%s) and EVENT (%s)' % (rng('MESSAGE'), rng('EVENT'))}
for sec in ['KEM', 'SIG', 'PRIN', 'DATA', 'ENC', 'MSG']:
    P()
    P('### ' + titles[sec])
    P()
    if sec == 'KEM': P('Lines are given as ML-KEM / X25519.\n')
    if sec == 'SIG': P('Lines are given as ML-DSA / Ed25519.\n')
    P('| Lines | Equation | # | Class | Justification / reading |')
    P('|---|---|---|---|---|')
    for r in rows:
        if r[0] != sec: continue
        eqt = r[2].replace('||', '\\|\\|')
        rd = r[4].replace('||', '\\|\\|')
        cls = r[3] + (' (NJ)' if r[5] == 'NJ' else '')
        P('| %s | %s | %d | %s | %s |' % (fmt(r[1], sec in ('KEM', 'SIG')), eqt, len(r[1]), cls, rd))
P()
P('## Definitional equations (not counted)')
P()
P('These define non-constructor functions and never equate two terms that are distinct in the free term model.')
P()
P('| Module | What | Lines |')
P('|---|---|---|')
for mod, what, ls in defrows:
    P('| %s | %s | %s |' % (mod, what.replace('\\in', '\\in'), fmt(ls)))
P('| PQOPENPGP | observers, transitions, effective conditions, abbreviations | all %d `eq`/`ceq` in %s |' % (nlate, rng('PQOPENPGP')))
P()
P('Notes. KEM correctness (`encapsK`, and `decaps` with the matching key) is definitional. `sdec` is used by no transition or property; its wrong-key equation '
  '(result `errData`) is an authenticated-encryption idealisation without effect on any result. The two `DATA` membership lemmas (class P) are proved in '
  '`proofs/dataL.cafe` in a module `DATA-MEM` that contains only the defining equations of `\\in` listed above, so the proof is not circular.')
P()
P(HISTORY)
