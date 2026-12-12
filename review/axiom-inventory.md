# Axiom inventory of the paper model `repo/rfc9980q/pq.cafe`

Regenerated on 2026-11-02 from the current `pq.cafe` (1383 lines) by `review/axiom-inventory.py`. All line numbers refer to that file. The script locates every equation by its verbatim text, aborts if a pattern does not match exactly one statement, and checks that every `eq`/`ceq` up to the end of module `EVENT` is either listed below as an axiom or listed as definitional. Re-check: `python3 review/axiom-inventory.py > /tmp/inv.md && diff /tmp/inv.md review/axiom-inventory.md`.

This file is the authoritative list of the hand-written axioms that the paper (Section 3.2.2) counts. The list with its cryptographic readings replaces the appendix table of earlier paper versions. Earlier versions of this file are summarised under *History* at the end.

## Summary

| Module | Lines | Axioms | F | S | I | A | P | D |
|---|---|---|---|---|---|---|---|---|
| ML-KEM + X25519-KEM | l. 1–48, l. 50–97 | 16 | 6 | – | 6 | – | – | 4 |
| ML-DSA + Ed25519 | l. 107–120, l. 122–135 | 4 | 4 | – | – | – | – | – |
| PRINCIPAL | l. 138–191 | 11 | 5 | – | – | 2 | – | 4 |
| DATA | l. 196–311 | 24 | 3 | 19 | – | – | 2 | – |
| ENCRYPTION | l. 314–417 | 30 | 10 | 4 | 16 | – | – | – |
| MESSAGE + EVENT | l. 419–430, l. 467–549 | 50 | 50 | – | – | – | – | – |
| **Total** | | **135** | **78** | **23** | **22** | **2** | **2** | **8** |

In the paper's four-way split: freeness of constructors **F = 78**, sort discipline **S = 23**, arithmetic, proved or never-firing equations **A + P + D = 2 + 2 + 8 = 12**, and idealization axioms **I = 22**; total **135**.
No equation in the current file is unjustified: the former "!" axiom (`(DE || DL) \in DE2 = false`, not confluent) was deleted in round 6 (l. 256 of `pq.cafe` is now a comment that records the deletion), and it has now also been deleted from `proofs/dataL.cafe` (see History).

Coverage: lines 1–549 of `pq.cafe` (modules `ML-KEM` … `EVENT`) contain 179 `eq`/`ceq` statements: the 135 axioms below and 44 definitional equations (listed in *Definitional equations*). The 442 `eq`/`ceq` statements of module `PQOPENPGP` (l. 552–1383) are all definitional: each left-hand side is headed by an observer applied to `init` or to a transition, by a transition, by an effective condition `c-…`, or by an abbreviation (`KEK`, `KEKC`, `C0`–`C2`, `SIGN`, `msig`, `esig`, `bindE`/`bindM`/`bindC`, `\in'`, `timeLeak`, `isLongTerm`); none has the form `(t = u) = …`.

## Classification codes

| Code | Meaning |
|---|---|
| **F** | **Freeness.** `t` and `u` are headed by declared constructors (`{constr}`). The equation is the no-confusion or injectivity law of the free (initial) term model, modulo the declared `assoc` attribute. |
| **S** | **Sort discipline.** In the free model the carriers of distinct basic sorts that are not related by subsorting are disjoint. |
| **I** | **Idealization.** The operator is *not* a constructor (`EdDSA-Sign`, `MLDSA-Sign`, `mlk-decaps`, `ecdhk-decaps`) but is treated as free. This is the symbolic (Dolev–Yao) perfect-cryptography assumption. It is stated, not proved. See *The 22 idealization axioms*. |
| **A** | **Arithmetic.** A theorem of Peano arithmetic on `Nat`. |
| **P** | **Proved.** An inductive consequence of the definitions, proved in `repo/rfc9980q/proofs/dataL.cafe`. |
| **D** | **Never fires.** The left-hand side contains a defined symbol that is always rewritten first. Listed for completeness; it would be sound if it fired. |
| NJ | Flag (not a class): a *no-junk* axiom on a key sort. See the next section. |

## The public-key axiom (no junk on key sorts)

Lines 28 (ML-KEM) and 77 (X25519): `eq (PK' = PK2') = (getSecret(PK') = getSecret(PK2'))`. It is counted under F, because in the initial model every public key is a constructor term `keygen(K)` and the equation follows from freeness. Its role is larger than that of a freeness law:

- **It makes every public key `keygen` of its secret.** Instantiating `PK2' := keygen(getSecret(PK'))` and using `getSecret(keygen(K)) = K` (l. 25/74) gives `PK' = keygen(getSecret(PK'))` for every public key `PK'`, including the fresh constants `pkm : MLK-PublicK` and `pke : ECDHK-PublicK` of the hand-written proof scores, whose sorts are otherwise loose. Together with the same equation read left to right, `keygen` is injective. So, under the loose reading of the proof constants, it is a *no-junk* assumption, not a consequence of freeness.
- **Used by the `keySe*` case splits.** The proof scores `proofs/keySe4.cafe`, `keySe4pre.cafe`, `keySe6.cafe` and `keySe4pin.cafe` split on (1) `pkm = keygen(MLK-PriK(b))` and `pke = keygen(ECDHK-PriK(b))`, (2) `getSecret(pkm) ≠ MLK-PriK(b)`, (3) `pkm` genuine and `getSecret(pke) ≠ ECDHK-PriK(b)`. The split is exhaustive only because of this axiom.
- **Used by the CiMPA structural induction on key sorts.** The CiMPA scripts of the same four corollaries (`cimpa-check/handwritten/keySe*.cafe`) use `:ind on (PKM:MLK-PublicK)` and `:ind on (PKE:ECDHK-PublicK)`, which generate the single case `pkm = mlk-keygen(M#)`, `pke = ecdhk-keygen(E#)`. This is valid only if every public key is `keygen` of some secret key, which is what the axiom states (see `cimpa-check/README.md`, "Round 10").
- **Cryptographic reading.** Every public key in the model was generated honestly from a secret key, and distinct secret keys have distinct public keys.
- **Signature keys.** For ML-DSA and Ed25519 the no-junk part is stated directly by `public(getPrivate(PK)) = PK` (l. 116 / 131) and injectivity by `(PK = PK2) = (getPrivate(PK) = getPrivate(PK2))` (l. 119 / 134).

## The 22 idealization axioms (class I) and their cryptographic reading

These are the trusted cryptographic assumptions of the model. Each equates or separates terms headed by a non-constructor operator, so each is an assumption, not a consequence of freeness.

| Group | Axiom | Lines | Number | Cryptographic reading |
|---|---|---|---|---|
| I-1 | `decaps` with a wrong key differs from every honest shared secret: `(decaps(C,K') = (K' & K2')) = false if K2' ≠ getSecret(C)` | 35, 84 | 2 | Implicit rejection for ML-KEM (a wrong key yields a pseudorandom value); for X25519, a wrong key gives an unrelated Diffie–Hellman value. |
| I-2 | A decapsulation result determines the decapsulation key: `(decaps(C,K') = (K2' & K3')) = false if K' ≠ K2'` | 36, 85 | 2 | The shared secret is bound to the recipient key pair. |
| I-3 | Two irreducible decapsulations are equal only if ciphertexts and keys are equal: `(decaps(C,K') = decaps(C2,K2')) = (C = C2 and K' = K2')` | 44, 93 | 2 | Junk values (wrong-key or abstract decapsulations) are free: distinct inputs give unrelated values. |
| I-4 | `EdDSA-Sign` and `MLDSA-Sign` are injective in key and message | 370, 371 | 2 | Strong unforgeability (no malleability) and exclusive ownership: a signature determines its key and message. |
| I-5 | A signature differs from every basic datum: `(X-Sign(SK,D) = D2) = false if isBasicType(D2)` | 384, 385 | 2 | Signatures are atoms of their own kind. |
| I-6 | A signature differs from every hash, combiner output, ciphertext and signature of the other scheme | 388, 390, 394, 395, 396, 397, 400, 401, 402, 403, 406, 407 | 12 | No confusion between a signature and any other construction. |
| | **Total** | | **22** | |

Taken together, I-1 to I-3 say that decapsulation behaves like a perfect KEM, and I-4 to I-6 say that the two signature schemes behave like perfect, non-malleable, exclusively owned signatures whose outputs are distinct from all other terms. This is the Dolev–Yao reading of RFC 9980's composite KEM and composite signature.

## Axioms by module

One row per axiom; the ML-KEM/X25519 and ML-DSA/Ed25519 twins share a row, and each event constructor has one row for its seven equations. "#" is the number of equations in the row.

### ML-KEM (l. 1–48) and X25519-KEM (l. 50–97)

Lines are given as ML-KEM / X25519.

| Lines | Equation | # | Class | Justification / reading |
|---|---|---|---|---|
| 28 / 77 | `(PK = PK2) = (getSecret(PK) = getSecret(PK2))` | 2 | F (NJ) | Public-key injectivity / no junk: with `getSecret(keygen(K)) = K` it gives `PK = keygen(getSecret(PK))` for every public key, and `keygen` injective. See the section *The public-key axiom* below. |
| 35 / 84 | `(decaps(C,K') = (K' & K2')) = false if K2' ≠ getSecret(C)` | 2 | I | I-1: wrong-key decapsulation gives a value unrelated to every honest shared secret. |
| 36 / 85 | `(decaps(C,K') = (K2' & K3')) = false if K' ≠ K2'` | 2 | I | I-2: a decapsulation result determines the decapsulation key. |
| 38 / 87 | `((K & K2) = (K3 & K4)) = (K = K3 and K2 = K4)` | 2 | F | `_&_` is a constructor (injectivity). |
| 40 / 89 | `(encapsK(PK,K) = encapsK(PK2,K2)) = (PK = PK2 and K = K2)` | 2 | D | Never fires: `encapsK` is rewritten to `getSecret(PK) & K` (l. 29/78) first. Would follow from the `_&_` row and the public-key axiom. |
| 42 / 91 | `(encapsC(PK,K) = encapsC(PK2,K2)) = (PK = PK2 and K = K2)` | 2 | F | `encapsC` is a constructor (injectivity). |
| 44 / 93 | `(decaps(C,K') = decaps(C2,K2')) = (C = C2 and K' = K2')` | 2 | I | I-3: irreducible (wrong-key or abstract) decapsulations are free values. |
| 46 / 95 | `(decaps(C,K') = encapsK(PK',K2')) = …` | 2 | D | Never fires: `encapsK` is rewritten first. |

### ML-DSA (l. 107–120) and Ed25519 (l. 122–135)

Lines are given as ML-DSA / Ed25519.

| Lines | Equation | # | Class | Justification / reading |
|---|---|---|---|---|
| 116 / 131 | `public(getPrivate(PK)) = PK` | 2 | F (NJ) | No junk for signature public keys: every public key is `public` of its private key (stated directly; cf. the KEM public-key axiom). |
| 119 / 134 | `(PK = PK2) = (getPrivate(PK) = getPrivate(PK2))` | 2 | F (NJ) | `public` is injective: distinct private keys have distinct public keys. |

### PRINCIPAL (l. 138–191)

| Lines | Equation | # | Class | Justification / reading |
|---|---|---|---|---|
| 165 | `(MLDSA-PriK(A) = MLDSA-PriK(B)) = (A = B)` | 1 | F | `MLDSA-PriK : Prin -> …` is a constructor: each principal has its own key. |
| 166 | `(MLDSA-PubK(A) = MLDSA-PubK(B)) = (A = B)` | 1 | D | Never fires: `MLDSA-PubK(B)` is rewritten to `keygen`/`public` of the private key (l. 159–162) first. Would follow from the private-key row and the public-key axiom. |
| 167 | `(EdDSA-PriK(A) = EdDSA-PriK(B)) = (A = B)` | 1 | F | `EdDSA-PriK : Prin -> …` is a constructor: each principal has its own key. |
| 168 | `(EdDSA-PubK(A) = EdDSA-PubK(B)) = (A = B)` | 1 | D | Never fires: `EdDSA-PubK(B)` is rewritten to `keygen`/`public` of the private key (l. 159–162) first. Would follow from the private-key row and the public-key axiom. |
| 169 | `(MLK-PubK(A) = MLK-PubK(B)) = (A = B)` | 1 | D | Never fires: `MLK-PubK(B)` is rewritten to `keygen`/`public` of the private key (l. 159–162) first. Would follow from the private-key row and the public-key axiom. |
| 170 | `(MLK-PriK(A) = MLK-PriK(B)) = (A = B)` | 1 | F | `MLK-PriK : Prin -> …` is a constructor: each principal has its own key. |
| 171 | `(ECDHK-PubK(A) = ECDHK-PubK(B)) = (A = B)` | 1 | D | Never fires: `ECDHK-PubK(B)` is rewritten to `keygen`/`public` of the private key (l. 159–162) first. Would follow from the private-key row and the public-key axiom. |
| 172 | `(ECDHK-PriK(A) = ECDHK-PriK(B)) = (A = B)` | 1 | F | `ECDHK-PriK : Prin -> …` is a constructor: each principal has its own key. |
| 186 | `(pkNPair(L,N) = pkNPair(L2,N2)) = (L = L2 and N = N2)` | 1 | F | `pkNPair` is a constructor. |
| 189 | `(s(N) < N2) = false if not(N < N2)` | 1 | A | Peano: `s(N) < N2` implies `N < N2`. |
| 190 | `(N < N) = false` | 1 | A | Irreflexivity of `<`. |

### DATA (l. 196–311)

| Lines | Equation | # | Class | Justification / reading |
|---|---|---|---|---|
| 249 | `(errData = D1) = false` | 1 | S | `ErrData` and `Data` are disjoint subsorts of `Data&Err`. |
| 250 | `(DE = (DE2 \|\| DL2)) = false` | 1 | F | An atom is not a list of length ≥ 2 (`_\|\|_` is an assoc constructor). |
| 251 | `((DE \|\| DL) = (DE2 \|\| DL2)) = (DE = DE2 and DL = DL2)` | 1 | F | Freeness modulo associativity, head decomposition (`DE` is an atom). |
| 253 | `((DL \|\| DE) = (DL2 \|\| DE2)) = (DE = DE2 and DL = DL2)` | 1 | F | Freeness modulo associativity, tail decomposition. |
| 262 | `DE \in (DL2 \|\| DL3) = DE \in DL2 or DE \in DL3` | 1 | P | Proved by structural induction on `DL2` from l. 257–259 in `proofs/dataL.cafe` (lemma L1). |
| 263 | `DL \in (DL2 \|\| DL3) = true if DL \in DL3` | 1 | P | Proved by structural induction on `DL` from l. 257–259 and L1 in `proofs/dataL.cafe` (lemma L2). |
| 265 | `D1 \in errData = false` | 1 | S | Instance of l. 258 and l. 249: a `Data` term is never `errData`. |
| 276 | `(P = D1) = false if D1 :is <other sort> …` (`Prin`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `Prin` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 280 | `(LPK = D1) = false if D1 :is <other sort> …` (`PubKey`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `PubKey` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 282 | `(EcdhkSecK = D1) = false if D1 :is <other sort> …` (`ECDHK-SecretK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `ECDHK-SecretK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 284 | `(MlkSecK = D1) = false if D1 :is <other sort> …` (`MLK-SecretK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `MLK-SecretK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 286 | `(MldsaPriK = D1) = false if D1 :is <other sort> …` (`MLDSA-PrivateK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `MLDSA-PrivateK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 288 | `(EddsaPriK = D1) = false if D1 :is <other sort> …` (`EdDSA-PrivateK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `EdDSA-PrivateK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 290 | `(EcdhkPubK = D1) = false if D1 :is <other sort> …` (`ECDHK-PublicK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `ECDHK-PublicK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 292 | `(EcdhkSS = D1) = false if D1 :is <other sort> …` (`ECDHK-ShareS`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `ECDHK-ShareS` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 294 | `(LSKT = D1) = false if D1 :is <other sort> …` (`MLK-PriKeyTime`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `MLK-PriKeyTime` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 296 | `(MlkPubK = D1) = false if D1 :is <other sort> …` (`MLK-PublicK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `MLK-PublicK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 298 | `(MlkCi = D1) = false if D1 :is <other sort> …` (`MLK-Cipher`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `MLK-Cipher` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 300 | `(EcdhkCi = D1) = false if D1 :is <other sort> …` (`ECDHK-Cipher`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `ECDHK-Cipher` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 302 | `(MlkSS = D1) = false if D1 :is <other sort> …` (`MLK-ShareS`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `MLK-ShareS` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 304 | `(RwM = D1) = false if D1 :is <other sort> …` (`RawMsg`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `RawMsg` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 306 | `(MldsaPubK = D1) = false if D1 :is <other sort> …` (`MLDSA-PublicK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `MLDSA-PublicK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 308 | `(EddsaPubK = D1) = false if D1 :is <other sort> …` (`EdDSA-PublicK`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `EdDSA-PublicK` (checked against l. 206–211), so the carriers are disjoint in the free model. |
| 310 | `(KD = D1) = false if D1 :is <other sort> …` (`KeyData`) | 1 | S | Sort discipline: every sort in the condition is neither a subsort nor a supersort of `KeyData` (checked against l. 206–211), so the carriers are disjoint in the free model. |

### ENCRYPTION (l. 314–417)

| Lines | Equation | # | Class | Justification / reading |
|---|---|---|---|---|
| 368 | `(h(DL) = h(DL2)) = (DL = DL2)` | 1 | F | `h` is a constructor (collision-free hash). |
| 369 | `(kcombine(DL) = kcombine(DL2)) = (DL = DL2)` | 1 | F | `kcombine` is a constructor (collision-free combiner). |
| 370 | `(EdDSA-Sign(SK,D1) = EdDSA-Sign(SK2,D2)) = (SK = SK2 and D1 = D2)` | 1 | I | I-4: an Ed25519 signature determines its key and message. |
| 371 | `(MLDSA-Sign(SK,D1) = MLDSA-Sign(SK2,D2)) = (SK = SK2 and D1 = D2)` | 1 | I | I-4: an ML-DSA signature determines its key and message. |
| 372 | `(senc(KD,DL) = senc(KD2,DL2)) = (KD = KD2 and DL = DL2)` | 1 | F | `senc` is a constructor. |
| 375 | `(h(DL) = D2) = false if isBasicType(D2)` | 1 | F | A hash is not an atom of a basic sort. |
| 378 | `(kcombine(DL) = D2) = false if isBasicType(D2) and not(D2 :is KeyData)` | 1 | F | A combiner output is not a basic atom of another sort (`KeyData` excluded on purpose, see l. 376–377). |
| 379 | `(kcombine(DL) = SKV) = false` | 1 | S | `KeyEncKey` and `SessionKey` are disjoint. |
| 380 | `(SKV = kcombine(DL)) = false` | 1 | S | Same, other orientation. |
| 382 | `(KEKV = SKV) = false` | 1 | S | `KeyEncKey` and `SessionKey` are disjoint. |
| 383 | `(SKV = KEKV) = false` | 1 | S | Same, other orientation. |
| 384 | `(EdDSA-Sign(SK,D0) = D2) = false if isBasicType(D2)` | 1 | I | I-5: a signature is not a basic datum. |
| 385 | `(MLDSA-Sign(SK,D0) = D2) = false if isBasicType(D2)` | 1 | I | I-5: a signature is not a basic datum. |
| 386 | `(senc(KD,DL) = D2) = false if isBasicType(D2)` | 1 | F | A ciphertext is not a basic atom. |
| 388 | `(h(DL) = EdDSA-Sign(EdDSA-SK,D1)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 389 | `(h(DL) = kcombine(DL)) = false` | 1 | F | No confusion between two distinct constructors. Redundant: covered by `(h(DL) = D2) = false if isBasicType(D2)` (`kcombine(…)` is `KeyData`, hence basic). |
| 390 | `(h(DL) = MLDSA-Sign(MLDSA-SK,D2)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 391 | `(h(DL) = senc(KD,DL)) = false` | 1 | F | No confusion between two distinct constructors. Redundant: the other orientation `(senc(KD,DL2) = h(DL)) = false` is general. |
| 394 | `(EdDSA-Sign(EdDSA-SK,D1) = MLDSA-Sign(MLDSA-SK,D2)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 395 | `(EdDSA-Sign(EdDSA-SK,D1) = senc(KD,DL)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 396 | `(EdDSA-Sign(EdDSA-SK,D1) = senc(KD,DL2)) = false` | 1 | I | I-6: no confusion between a signature and another construction. Duplicate of the preceding row up to variable names. |
| 397 | `(EdDSA-Sign(EdDSA-SK,D1) = kcombine(DL)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 400 | `(MLDSA-Sign(MLDSA-SK,D2) = senc(KD,DL)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 401 | `(MLDSA-Sign(MLDSA-SK,D2) = kcombine(DL)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 402 | `(MLDSA-Sign(MLDSA-SK,D2) = EdDSA-Sign(EdDSA-SK,D1)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 403 | `(MLDSA-Sign(MLDSA-SK,D2) = senc(KD,DL2)) = false` | 1 | I | I-6: no confusion between a signature and another construction. Duplicate of `(MLDSA-Sign(…) = senc(KD,DL)) = false` up to variable names. |
| 406 | `(senc(KD,DL2) = EdDSA-Sign(EdDSA-SK,D1)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 407 | `(senc(KD,DL2) = MLDSA-Sign(MLDSA-SK,D1)) = false` | 1 | I | I-6: no confusion between a signature and another construction. |
| 408 | `(senc(KD,DL2) = h(DL)) = false` | 1 | F | No confusion between two distinct constructors. |
| 409 | `(senc(KD,DL2) = kcombine(DL)) = false` | 1 | F | No confusion between two distinct constructors. |

### MESSAGE (l. 419–430) and EVENT (l. 467–549)

| Lines | Equation | # | Class | Justification / reading |
|---|---|---|---|---|
| 428 | `(msg(A',A,B,D,N) = msg(A2',A2,B2,D2,N2)) = (…componentwise…)` | 1 | F | `msg` is a constructor. |
| 498–504 | `ev(A,B,M) = X(…)` for the 7 event constructors X: injectivity (X = `ev`) and 6 distinctness equations | 7 | F | `ev` is a constructor; events of different kinds are distinct. |
| 505–511 | `accClassic(A,B,PM,PE) = X(…)` for the 7 event constructors X: injectivity (X = `accClassic`) and 6 distinctness equations | 7 | F | `accClassic` is a constructor; events of different kinds are distinct. |
| 512–518 | `accComposite(A,B,PM,PE) = X(…)` for the 7 event constructors X: injectivity (X = `accComposite`) and 6 distinctness equations | 7 | F | `accComposite` is a constructor; events of different kinds are distinct. |
| 519–525 | `accAt(A,B,PM,PE,Q) = X(…)` for the 7 event constructors X: injectivity (X = `accAt`) and 6 distinctness equations | 7 | F | `accAt` is a constructor; events of different kinds are distinct. |
| 526–532 | `accLegacy(A,B,PE) = X(…)` for the 7 event constructors X: injectivity (X = `accLegacy`) and 6 distinctness equations | 7 | F | `accLegacy` is a constructor; events of different kinds are distinct. |
| 533–539 | `accP(A,B,PM,PE,Q) = X(…)` for the 7 event constructors X: injectivity (X = `accP`) and 6 distinctness equations | 7 | F | `accP` is a constructor; events of different kinds are distinct. Added in round 7 (R4). |
| 540–546 | `stored(A,B,PM,PE,Q) = X(…)` for the 7 event constructors X: injectivity (X = `stored`) and 6 distinctness equations | 7 | F | `stored` is a constructor; events of different kinds are distinct. Added in round 9 (per-sender pinning). |

## Definitional equations (not counted)

These define non-constructor functions and never equate two terms that are distinct in the free term model.

| Module | What | Lines |
|---|---|---|
| ML-KEM | projections | 25–27 |
| ECDH-KEM | projections | 74–76 |
| ML-KEM | KEM correctness | 29, 33 |
| ECDH-KEM | KEM correctness | 78, 82 |
| ML-DSA | projections | 117 |
| Ed-DSA | projections | 132 |
| PRINCIPAL | long-term public keys of a principal | 159–162 |
| PRINCIPAL | projections | 181, 183 |
| DATA | membership `\in` on lists | 257–259 |
| DATA | sort tests | 270–271, 273–274 |
| ENCRYPTION | `sdec` (used by no transition or property) | 350–352 |
| ENCRYPTION | `isCipher` | 356–361 |
| ENCRYPTION | signature verification | 363, 365 |
| SET | set membership | 439–441 |
| BAG | bag membership | 451–453 |
| EVENT | event-log membership | 547–548 |
| PQOPENPGP | observers, transitions, effective conditions, abbreviations | all 442 `eq`/`ceq` in l. 552–1383 |

Notes. KEM correctness (`encapsK`, and `decaps` with the matching key) is definitional. `sdec` is used by no transition or property; its wrong-key equation (result `errData`) is an authenticated-encryption idealisation without effect on any result. The two `DATA` membership lemmas (class P) are proved in `proofs/dataL.cafe` in a module `DATA-MEM` that contains only the defining equations of `\in` listed above, so the proof is not circular.

## History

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

**Check that no result depended on it (round 6).** `repo/rfc9980q` was copied without the equation to a scratch directory and `check-proofs.sh` re-run on all 75 proof scores then present. The summary was identical, line for line, to `logs/check.summary` of that round: 71 OK and the same 4 expected FAIL (`authSingle`, `bind4`, `G4q`, `keyCQ`), with the same reduction counts. The equation was then deleted from `pq.cafe`. The `dataL` proof never used it: its base and step cases use only the three defining equations of `\in` (now l. 257–259).
