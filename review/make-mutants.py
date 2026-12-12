# Mutation tests (seminar decision D4): each mutant weakens the paper model
# repo/rfc9980q on purpose. Running IPSG on a mutant must produce a false case
# for the property that depends on the removed feature (or, for E2, we record
# honestly that the symbolic model cannot see the difference).
import os, re, shutil, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = os.path.join(ROOT, 'repo', 'rfc9980q')  # paper model
OUT = os.path.join(ROOT, 'repo', 'mutants')

KEK = "kcombine(mlk-encapsK(Mlk-PK,Mlk-SK2) || ecdhk-encapsK(Ecdhk-PK,Ecdhk-SK2) || ecdhk-encapsC(Ecdhk-PK,Ecdhk-SK2) || Ecdhk-PK)"

MUTANTS = {
    # E1: the KEK does not hash the ML-KEM shared secret
    'M1-noMLKss': ('pq.cafe', KEK,
        "kcombine(ecdhk-encapsK(Ecdhk-PK,Ecdhk-SK2) || ecdhk-encapsC(Ecdhk-PK,Ecdhk-SK2) || Ecdhk-PK)"),
    # E1': the KEK does not hash the ECDH shared secret
    'M2-noECDHss': ('pq.cafe', KEK,
        "kcombine(mlk-encapsK(Mlk-PK,Mlk-SK2) || ecdhk-encapsC(Ecdhk-PK,Ecdhk-SK2) || Ecdhk-PK)"),
    # E2: the KEK does not hash ecdhCipherText || ecdhPublicKey
    'M3-noECDHctpk': ('pq.cafe', KEK,
        "kcombine(mlk-encapsK(Mlk-PK,Mlk-SK2) || ecdhk-encapsK(Ecdhk-PK,Ecdhk-SK2))"),
    # E12b: the intruder may "randomly pick" an honest long-term ML-KEM key
    'M4-noLongTermGuard': ('pq.cafe',
        "eq c-intruRandMLKEMSecret(S,Mlk-SK) = not(Mlk-SK \\in usecret(S)) and not isLongTerm(Mlk-SK) .",
        "eq c-intruRandMLKEMSecret(S,Mlk-SK) = not(Mlk-SK \\in usecret(S)) ."),
    # E12b / E11: honest ML-KEM randomness need not be fresh w.r.t. intruder knowledge
    'M5-noFreshML': ('pq.cafe',
        "not(Ecdhk-SK2 \\in knl(S)) and not(Mlk-SK2 \\in knl(S)) and",
        "not(Ecdhk-SK2 \\in knl(S)) and"),
    # T5: no Intended Recipient Fingerprint (signatures over h(M) only)
    'M6-noIRF': ('pq.cafe', None, None),
    # T7 (quantum-time model rfc9980q): Ed25519 may be broken before Q-day
    'M7-noQdayGuard': ('pq.cafe',
        "eq c-intruBreakEdDSA(S,A) = \n    (qday(S) and EdDSA-PubK(A) \\in knl(S)) .",
        "eq c-intruBreakEdDSA(S,A) = \n    (EdDSA-PubK(A) \\in knl(S)) ."),
    # T8/T9 countermeasure (rfc9980q): the classical-only send ignores the PQ-only policy
    'M8-noPolicy': ('pq.cafe',
        "not isLongTerm(Ecdhk-SK2) and bindC(B,Ecdhk-PK) \\in knl(S) and not pqOnly(A)) .",
        "not isLongTerm(Ecdhk-SK2) and bindC(B,Ecdhk-PK) \\in knl(S)) ."),
    # T7 (rfc9980q): X25519 (long-term and ephemeral) may be broken before Q-day.
    # Targets qX and hence keyCpre (P13). Several (old, new) pairs are allowed.
    'M9-noQdayGuardX': ('pq.cafe', [
        ("eq c-intruBreakECDH(S,A) = \n    (qday(S) and ECDHK-PubK(A) \\in knl(S)) .",
         "eq c-intruBreakECDH(S,A) = \n    (ECDHK-PubK(A) \\in knl(S)) ."),
        ("eq c-intruBreakECDHEph(S,Ecdhk-Ci) = (qday(S) and Ecdhk-Ci \\in knl(S)) .",
         "eq c-intruBreakECDHEph(S,Ecdhk-Ci) = (Ecdhk-Ci \\in knl(S)) ."),
        ], None),
}
# mutants of the quantum-time model
QMODEL = {'M7-noQdayGuard', 'M8-noPolicy', 'M9-noQdayGuardX'}
BASEQ = os.path.join(ROOT, 'repo', 'rfc9980q')

def build(name):
    d = os.path.join(OUT, name)
    if os.path.isdir(d):
        shutil.rmtree(d)
    os.makedirs(os.path.join(d, 'proofs')); os.makedirs(os.path.join(d, 'logs'))
    for f in ['pq.cafe', 'invariants.cafe', 'gen-inputs.py', 'run-all.sh', 'check-proofs.sh']:
        shutil.copy(os.path.join(BASEQ if name in QMODEL else BASE, f), d)
    src_dir = BASEQ if name in QMODEL else BASE
    if os.path.exists(os.path.join(src_dir, 'complete-pinR4.py')):
        shutil.copy(os.path.join(src_dir, 'complete-pinR4.py'), d)
        os.makedirs(os.path.join(d, 'ipsg-raw'), exist_ok=True)
    f, old, new = MUTANTS[name]
    p = os.path.join(d, f); s = open(p).read()
    if name == 'M6-noIRF':
        assert s.count('h(B || M)') == 4
        s = s.replace('h(B || M)', 'h(M)')
    else:
        for o, n in (old if isinstance(old, list) else [(old, new)]):
            assert s.count(o) == 1, (name, s.count(o))
            s = s.replace(o, n)
    open(p, 'w').write(s)
    for sh in ['run-all.sh', 'check-proofs.sh']:
        q = os.path.join(d, sh)
        txt = open(q).read().replace('../../review/', '../../../review/')
        open(q, 'w').write(txt)
    os.system(f'cd {d} && python3 gen-inputs.py > /dev/null')
    print('built', d)

for n in (sys.argv[1:] or MUTANTS):
    build(n)
