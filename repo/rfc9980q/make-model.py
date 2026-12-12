# Builds pq.cafe of the quantum-time model (rfc9980q) from ../rfc9980/pq.cafe.
# Additions (see README.md):
#   * qday observer + qdayArrive transition; quantum breaks of X25519/Ed25519 only after Q-day (T7)
#   * sendC: classical-only PKESK (X25519) to a subkey bound by EdDSA (legacy recipient or
#     a certificate whose PQ subkey was stripped, T8)
#   * sendMix: one message to a PQ recipient B (v6) and a classical recipient C (T9)
#   * pqOnly(A): sender policy that refuses classical-only PKESKs (countermeasure)
#   * events accAt (v4 subkey accepted, with the value of qday at that time) and accLegacy (classical PKESK)
import os, re
here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(here, '..', 'rfc9980', 'pq.cafe')).read()

def sub1(old, new, s):
    assert s.count(old) == 1, (s.count(old), old[:80])
    return s.replace(old, new)

# ---------------- events ----------------
EV = [('ev', 'Prin Prin RawMsg', ['A', 'B', 'M'], ['A2', 'B2', 'M2']),
      ('accClassic', 'Prin Prin MLK-PublicK ECDHK-PublicK', ['A', 'B', 'PM', 'PE'], ['A2', 'B2', 'PM2', 'PE2']),
      ('accComposite', 'Prin Prin MLK-PublicK ECDHK-PublicK', ['A', 'B', 'PM', 'PE'], ['A2', 'B2', 'PM2', 'PE2']),
      ('accAt', 'Prin Prin MLK-PublicK ECDHK-PublicK Bool', ['A', 'B', 'PM', 'PE', 'Q'], ['A2', 'B2', 'PM2', 'PE2', 'Q2']),
      ('accLegacy', 'Prin Prin ECDHK-PublicK', ['A', 'B', 'PE'], ['A2', 'B2', 'PE2']),
      ('accP', 'Prin Prin MLK-PublicK ECDHK-PublicK Bool', ['A', 'B', 'PM', 'PE', 'Q'], ['A2', 'B2', 'PM2', 'PE2', 'Q2']),
      ('stored', 'Prin Prin MLK-PublicK ECDHK-PublicK Bool', ['A', 'B', 'PM', 'PE', 'Q'], ['A2', 'B2', 'PM2', 'PE2', 'Q2'])]
eqs = []
for n1, _, a1, _ in EV:
    for n2, _, _, a2 in EV:
        if n1 == n2:
            body = ' and '.join(f'{x} = {y}' for x, y in zip(a1, a2))
            eqs.append(f'  eq ({n1}({",".join(a1)}) = {n2}({",".join(a2)})) = ({body}) .')
        else:
            eqs.append(f'  eq ({n1}({",".join(a1)}) = {n2}({",".join(a2)})) = false .')
start = src.index('  eq (ev(A,B,M) = ev(A2,B2,M2))')
end = src.index('  eq EV \\in enil = false .')
src = src[:start] + '\n'.join(eqs) + '\n' + src[end:]
src = sub1('  op accComposite : Prin Prin MLK-PublicK ECDHK-PublicK -> Event {constr}\n',
           '  op accComposite : Prin Prin MLK-PublicK ECDHK-PublicK -> Event {constr}\n'
           '  -- accAt(A,B,PKM,PKE,Q): A accepted (PKM,PKE) from a v4 certificate when qday was Q\n'
           '  -- (accepted before Q-day: Q = false)\n'
           '  op accAt : Prin Prin MLK-PublicK ECDHK-PublicK Bool -> Event {constr}\n'
           '  vars Q Q2 : Bool\n'
           '  -- accLegacy(A,B,PKE): A protected a session key for B with a classical-only\n'
           '  -- (X25519) PKESK to the subkey PKE\n'
           '  op accLegacy : Prin Prin ECDHK-PublicK -> Event {constr}\n'
           '  -- accP(A,B,PKM,PKE,X): A used the v4 subkey (PKM,PKE) of B when cut(_,A) was X\n'
           '  -- (X = false: before the cut-off date D_A of A)\n'
           '  op accP : Prin Prin MLK-PublicK ECDHK-PublicK Bool -> Event {constr}\n'
           '  -- stored(A,B,PKM,PKE,X): A stored the v4 subkey (PKM,PKE) of B when cut(_,A) was X\n'
           '  op stored : Prin Prin MLK-PublicK ECDHK-PublicK Bool -> Event {constr}\n', src)

# ---------------- signature of the system ----------------
src = sub1('  op send6 : Sys Prin Prin RawMsg SessionKey ECDHK-SecretK MLK-SecretK MLK-PublicK ECDHK-PublicK -> Sys {constr}\n',
           '  op send6 : Sys Prin Prin RawMsg SessionKey ECDHK-SecretK MLK-SecretK MLK-PublicK ECDHK-PublicK -> Sys {constr}\n'
           '  -- T8: classical-only PKESK (X25519, RFC 9580 algorithm 25) to a subkey bound by EdDSA\n'
           '  op sendC : Sys Prin Prin RawMsg SessionKey ECDHK-SecretK ECDHK-PublicK -> Sys {constr}\n'
           '  -- T9: one message to a PQ recipient B (v6 certificate) and a classical recipient C\n'
           '  op sendMix : Sys Prin Prin Prin RawMsg SessionKey ECDHK-SecretK MLK-SecretK MLK-PublicK ECDHK-PublicK ECDHK-SecretK ECDHK-PublicK -> Sys {constr}\n'
           '  -- T7: a cryptographically relevant quantum computer becomes available (Q-day)\n'
           '  op qdayArrive : Sys -> Sys {constr}\n', src)
src = sub1('  op sent : Sys -> EventS\n',
           '  op sent : Sys -> EventS\n'
           '  -- T7: has Q-day passed?\n'
           '  op qday : Sys -> Bool\n'
           '  -- countermeasure: sender policy that never produces a classical-only PKESK\n'
           '  op pqOnly : Prin -> Bool\n', src)
src = sub1('  eq sent(init) = enil .\n', '  eq sent(init) = enil .\n  eq qday(init) = false .\n', src)

# ---------------- send4 logs accEarly before Q-day ----------------
old = ('  ceq sent(send4(S,A,B,M,K,Ecdhk-SK2,Mlk-SK2,Mlk-PK,Ecdhk-PK)) = (accClassic(A,B,Mlk-PK,Ecdhk-PK) ; ev(A,B,M) ; sent(S)) '
       'if c-send4(S,B,Ecdhk-SK2,Mlk-SK2,K,Mlk-PK,Ecdhk-PK) .\n')
new = ('  ceq sent(send4(S,A,B,M,K,Ecdhk-SK2,Mlk-SK2,Mlk-PK,Ecdhk-PK)) = (accAt(A,B,Mlk-PK,Ecdhk-PK,qday(S)) ; accClassic(A,B,Mlk-PK,Ecdhk-PK) ; ev(A,B,M) ; sent(S)) '
       'if c-send4(S,B,Ecdhk-SK2,Mlk-SK2,K,Mlk-PK,Ecdhk-PK) .\n')
src = sub1(old, new, src)

# ---------------- new transitions ----------------
NEW = r'''
  -- ======================= T8: classical-only PKESK =======================
  -- RFC 9580 X25519 PKESK: ephemeral || AES-KW(HKDF(ephemeral || recipient key || shared secret), K)
  op KEKC : ECDHK-PublicK ECDHK-SecretK -> KeyEncKey .
  eq KEKC(Ecdhk-PK,Ecdhk-SK2) = kcombine(ecdhk-encapsK(Ecdhk-PK,Ecdhk-SK2) || ecdhk-encapsC(Ecdhk-PK,Ecdhk-SK2) || Ecdhk-PK) .
  op C0 : ECDHK-PublicK ECDHK-SecretK SessionKey -> Data .
  eq C0(Ecdhk-PK,Ecdhk-SK2,K) = (ecdhk-encapsC(Ecdhk-PK,Ecdhk-SK2) || senc(KEKC(Ecdhk-PK,Ecdhk-SK2),K)) .
  -- EdDSA binding of a classical encryption subkey
  op bindC : Prin ECDHK-PublicK -> Data
  eq bindC(B,Ecdhk-PK) = EdDSA-Sign(EdDSA-PriK(B),h(B || Ecdhk-PK)) .

  op c-sendC : Sys Prin Prin ECDHK-SecretK SessionKey ECDHK-PublicK -> Bool .
  eq c-sendC(S,A,B,Ecdhk-SK2,K,Ecdhk-PK) =
    (not(Ecdhk-SK2 \in usecret(S)) and not(K \in usecret(S)) and not(Ecdhk-SK2 \in knl(S)) and
     not isLongTerm(Ecdhk-SK2) and bindC(B,Ecdhk-PK) \in knl(S) and not pqOnly(A)) .
  ceq nw(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = (msg(A,A,B, C0(Ecdhk-PK,Ecdhk-SK2,K) || C2(A,B,M,K), time(S)) , nw(S)) if c-sendC(S,A,B,Ecdhk-SK2,K,Ecdhk-PK) .
  ceq usecret(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = (K Ecdhk-SK2 usecret(S)) if c-sendC(S,A,B,Ecdhk-SK2,K,Ecdhk-PK) .
  ceq time(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = s(time(S)) if c-sendC(S,A,B,Ecdhk-SK2,K,Ecdhk-PK) .
  eq leakscr(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = leakscr(S) .
  eq qday(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = qday(S) .
  ceq sent(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = (accLegacy(A,B,Ecdhk-PK) ; ev(A,B,M) ; sent(S)) if c-sendC(S,A,B,Ecdhk-SK2,K,Ecdhk-PK) .
  ceq knl(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = (C0(Ecdhk-PK,Ecdhk-SK2,K) || C2(A,B,M,K) || knl(S)) if c-sendC(S,A,B,Ecdhk-SK2,K,Ecdhk-PK) .
  ceq sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK) = S if not c-sendC(S,A,B,Ecdhk-SK2,K,Ecdhk-PK) .

  -- ======================= T9: mixed recipients =======================
  -- one session key K, a hybrid PKESK for B (subkey accepted from a v6 certificate)
  -- and a classical PKESK for C (subkey PKC bound by EdDSA)
  op c-sendMix : Sys Prin Prin Prin ECDHK-SecretK MLK-SecretK SessionKey MLK-PublicK ECDHK-PublicK ECDHK-SecretK ECDHK-PublicK -> Bool .
  eq c-sendMix(S,A,B,B2,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) =
    (c-send6(S,B,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK) and
     not(Ecdhk-SK2 \in usecret(S)) and not(Ecdhk-SK2 \in knl(S)) and not isLongTerm(Ecdhk-SK2) and
     not(Ecdhk-SK2 = Ecdhk-SK) and bindC(B2,Ecdhk-PK2) \in knl(S) and not pqOnly(A)) .
  ceq nw(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) =
      (msg(A,A,B, C1(Mlk-PK,Ecdhk-PK,Mlk-SK2,Ecdhk-SK,K) || C0(Ecdhk-PK2,Ecdhk-SK2,K) || C2(A,B,M,K), time(S)) , nw(S))
    if c-sendMix(S,A,B,B2,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) .
  ceq usecret(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) = (K Ecdhk-SK Mlk-SK2 Ecdhk-SK2 usecret(S))
    if c-sendMix(S,A,B,B2,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) .
  ceq time(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) = s(time(S))
    if c-sendMix(S,A,B,B2,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) .
  eq leakscr(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) = leakscr(S) .
  eq qday(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) = qday(S) .
  ceq sent(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) =
      (accComposite(A,B,Mlk-PK,Ecdhk-PK) ; accLegacy(A,B2,Ecdhk-PK2) ; ev(A,B,M) ; sent(S))
    if c-sendMix(S,A,B,B2,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) .
  ceq knl(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) =
      (C1(Mlk-PK,Ecdhk-PK,Mlk-SK2,Ecdhk-SK,K) || C0(Ecdhk-PK2,Ecdhk-SK2,K) || C2(A,B,M,K) || knl(S))
    if c-sendMix(S,A,B,B2,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) .
  ceq sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) = S
    if not c-sendMix(S,A,B,B2,Ecdhk-SK,Mlk-SK2,K,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2) .

  -- ======================= T7: Q-day =======================
  eq nw(qdayArrive(S)) = nw(S) .
  eq usecret(qdayArrive(S)) = usecret(S) .
  eq time(qdayArrive(S)) = time(S) .
  eq leakscr(qdayArrive(S)) = leakscr(S) .
  eq knl(qdayArrive(S)) = knl(S) .
  eq sent(qdayArrive(S)) = sent(S) .
  eq qday(qdayArrive(S)) = true .

'''
anchor = '  -- intruder capabilities\n'
src = sub1(anchor, NEW + anchor, src)

# ---------------- quantum breaks only after Q-day ----------------
src = sub1('  eq c-intruBreakECDH(S,A) = \n    (ECDHK-PubK(A) \\in knl(S)) .',
           '  eq c-intruBreakECDH(S,A) = \n    (qday(S) and ECDHK-PubK(A) \\in knl(S)) .', src)
src = sub1('  eq c-intruBreakEdDSA(S,A) = \n    (EdDSA-PubK(A) \\in knl(S)) .',
           '  eq c-intruBreakEdDSA(S,A) = \n    (qday(S) and EdDSA-PubK(A) \\in knl(S)) .', src)
src = sub1('  eq c-intruBreakECDHEph(S,Ecdhk-Ci) = Ecdhk-Ci \\in knl(S) .',
           '  eq c-intruBreakECDHEph(S,Ecdhk-Ci) = (qday(S) and Ecdhk-Ci \\in knl(S)) .', src)

# ---------------- certificate also carries the classical-subkey binding ----------------
src = sub1('     bindE(B,MLK-PubK(B),ECDHK-PubK(B)) || bindM(B,MLK-PubK(B),ECDHK-PubK(B)) || knl(S)) .',
           '     bindE(B,MLK-PubK(B),ECDHK-PubK(B)) || bindM(B,MLK-PubK(B),ECDHK-PubK(B)) ||\n'
           '     bindC(B,ECDHK-PubK(B)) || knl(S)) .', src)

# ---------------- qday unchanged by every other transition ----------------
qeqs = []
for m in re.finditer(r'  eq sent\((\w+\(S(?:,[^)]*)?\))\) = sent\(S\) \.\n', src):
    qeqs.append(f'  eq qday({m.group(1)}) = qday(S) .')
qeqs.append('  eq qday(send4(S,A,B,M,K,Ecdhk-SK2,Mlk-SK2,Mlk-PK,Ecdhk-PK)) = qday(S) .')
qeqs.append('  eq qday(send6(S,A,B,M,K,Ecdhk-SK2,Mlk-SK2,Mlk-PK,Ecdhk-PK)) = qday(S) .')
qeqs = [q for q in qeqs if 'qdayArrive' not in q]
last = src.rindex('}')
src = src[:last] + '  -- qday is changed only by qdayArrive\n' + '\n'.join(qeqs) + '\n' + src[last:]
print(len(qeqs), 'qday frame equations')
# ---------------- R4: per-sender pinning with a cut-off date D_A ----------------
#   cutoff(S,A): the cut-off date D_A of sender A passes (observable by A)
#   cut(S,A): has D_A passed?   qBeforeCut(S,A): did Q-day arrive before D_A?
#   store4(S,A,B,PKM,PKE): A stores the v4 subkey (PKM,PKE) of B on first seeing its binding,
#     recording stored(A,B,PKM,PKE,cut(S,A))
#   pin4(A): after D_A, A uses only v4 subkeys that it stored before D_A
src = sub1('  op qdayArrive : Sys -> Sys {constr}\n',
           '  op qdayArrive : Sys -> Sys {constr}\n'
           '  -- R4: the cut-off date D_A of sender A passes\n'
           '  op cutoff : Sys Prin -> Sys {constr}\n'
           '  -- R4: A stores the v4 subkey (PKM,PKE) of B when it first sees its binding\n'
           '  op store4 : Sys Prin Prin MLK-PublicK ECDHK-PublicK -> Sys {constr}\n', src)
src = sub1('  op pqOnly : Prin -> Bool\n',
           '  op pqOnly : Prin -> Bool\n'
           '  -- R4: has the cut-off date D_A of A passed? did Q-day arrive before D_A?\n'
           '  op cut : Sys Prin -> Bool\n'
           '  op qBeforeCut : Sys Prin -> Bool\n'
           '  -- R4: sender policy that pins v4 subkeys after D_A\n'
           '  op pin4 : Prin -> Bool\n', src)
src = sub1('  vars A B A2 B2 : Prin\n  vars N N2 : Nat\n', '  vars A B A2 B2 : Prin\n  var AC : Prin\n  vars N N2 : Nat\n', src)
src = sub1('  eq qday(init) = false .\n', '  eq qday(init) = false .\n  eq cut(init,AC) = false .\n  eq qBeforeCut(init,AC) = false .\n', src)
G = 'c-send4(S,B,Ecdhk-SK2,Mlk-SK2,K,Mlk-PK,Ecdhk-PK)'
GP = '(c-send4(S,B,Ecdhk-SK2,Mlk-SK2,K,Mlk-PK,Ecdhk-PK) and c-pin4(S,A,B,Mlk-PK,Ecdhk-PK))'
lines = src.split('\n'); n = 0
for i, l in enumerate(lines):
    if 'send4(S,A,B,M,K,Ecdhk-SK2,Mlk-SK2,Mlk-PK,Ecdhk-PK)' in l and l.lstrip().startswith('ceq'):
        assert G in l, l
        lines[i] = l.replace('if not ' + G, 'if not ' + GP).replace('if ' + G, 'if ' + GP); n += 1
src = '\n'.join(lines)
print(n, 'send4 equations now guarded by c-pin4')
src = sub1('(accAt(A,B,Mlk-PK,Ecdhk-PK,qday(S)) ; accClassic(A,B,Mlk-PK,Ecdhk-PK) ; ev(A,B,M) ; sent(S))',
           '(accP(A,B,Mlk-PK,Ecdhk-PK,cut(S,A)) ; accAt(A,B,Mlk-PK,Ecdhk-PK,qday(S)) ; accClassic(A,B,Mlk-PK,Ecdhk-PK) ; ev(A,B,M) ; sent(S))', src)
PIN = """
  -- ================ R4: per-sender pinning with a cut-off date D_A ================
  op c-pin4 : Sys Prin Prin MLK-PublicK ECDHK-PublicK -> Bool .
  eq c-pin4(S,A,B,Mlk-PK,Ecdhk-PK) = (not pin4(A) or not cut(S,A) or stored(A,B,Mlk-PK,Ecdhk-PK,false) \\in sent(S)) .
  -- cutoff(S,A): only cut(_,A) changes
  eq nw(cutoff(S,A)) = nw(S) .
  eq usecret(cutoff(S,A)) = usecret(S) .
  eq time(cutoff(S,A)) = time(S) .
  eq leakscr(cutoff(S,A)) = leakscr(S) .
  eq knl(cutoff(S,A)) = knl(S) .
  eq sent(cutoff(S,A)) = sent(S) .
  eq qday(cutoff(S,A)) = qday(S) .
  eq cut(cutoff(S,A),AC) = (A = AC or cut(S,AC)) .
  eq qBeforeCut(cutoff(S,A),AC) = qBeforeCut(S,AC) .
  -- qdayArrive: Q-day arrives before D_AC iff D_AC has not passed
  eq cut(qdayArrive(S),AC) = cut(S,AC) .
  eq qBeforeCut(qdayArrive(S),AC) = (qBeforeCut(S,AC) or not cut(S,AC)) .
  -- store4: A stores the v4 subkey of B if its EdDSA binding is known (seen)
  op c-store4 : Sys Prin MLK-PublicK ECDHK-PublicK -> Bool .
  eq c-store4(S,B,Mlk-PK,Ecdhk-PK) = bindE(B,Mlk-PK,Ecdhk-PK) \\in knl(S) .
  ceq sent(store4(S,A,B,Mlk-PK,Ecdhk-PK)) = (stored(A,B,Mlk-PK,Ecdhk-PK,cut(S,A)) ; sent(S)) if c-store4(S,B,Mlk-PK,Ecdhk-PK) .
  ceq store4(S,A,B,Mlk-PK,Ecdhk-PK) = S if not c-store4(S,B,Mlk-PK,Ecdhk-PK) .
  eq nw(store4(S,A,B,Mlk-PK,Ecdhk-PK)) = nw(S) .
  eq usecret(store4(S,A,B,Mlk-PK,Ecdhk-PK)) = usecret(S) .
  eq time(store4(S,A,B,Mlk-PK,Ecdhk-PK)) = time(S) .
  eq leakscr(store4(S,A,B,Mlk-PK,Ecdhk-PK)) = leakscr(S) .
  eq knl(store4(S,A,B,Mlk-PK,Ecdhk-PK)) = knl(S) .
  eq qday(store4(S,A,B,Mlk-PK,Ecdhk-PK)) = qday(S) .
  eq cut(store4(S,A,B,Mlk-PK,Ecdhk-PK),AC) = cut(S,AC) .
  eq qBeforeCut(store4(S,A,B,Mlk-PK,Ecdhk-PK),AC) = qBeforeCut(S,AC) .

"""
anchor = '  -- intruder capabilities\n'
src = sub1(anchor, PIN + anchor, src)
ceqs = []
for q in qeqs + ['  eq qday(sendC(S,A,B,M,K,Ecdhk-SK2,Ecdhk-PK)) = qday(S) .',
                 '  eq qday(sendMix(S,A,B,B2,M,K,Ecdhk-SK,Mlk-SK2,Mlk-PK,Ecdhk-PK,Ecdhk-SK2,Ecdhk-PK2)) = qday(S) .']:
    lhs, rhs = q.split(' = ')
    for o in ('cut', 'qBeforeCut'):
        l2 = lhs.replace('eq qday(', 'eq ' + o + '(')
        l2 = l2[:-1] + ',AC)'
        ceqs.append(l2 + ' = ' + o + '(S,AC) .')
last = src.rindex('}')
src = src[:last] + '  -- cut and qBeforeCut are changed only by cutoff and qdayArrive\n' + '\n'.join(ceqs) + '\n' + src[last:]
print(len(ceqs), 'cut/qBeforeCut frame equations')
open(os.path.join(here, 'pq.cafe'), 'w').write(src)
