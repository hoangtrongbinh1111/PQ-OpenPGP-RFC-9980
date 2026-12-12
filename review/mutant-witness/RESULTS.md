# Mutant witness traces (reviewer A, A-M4)

An IPSG false case only shows that an induction step was not discharged. For the four
mutants below we also give a **concrete trace in the mutant** in which the targeted
**main** property evaluates to `false`. Each step's guard `c-<transition>` is reduced to
`true`, so the trace is executable rather than just a term that was built.

Run (from the project root):

```sh
python3 review/make-mutants.py M9-noQdayGuardX        # M1, M2, M7 already exist
for m in M1-noMLKss:M1 M2-noECDHss:M2 M7-noQdayGuard:M7 M9-noQdayGuardX:M9; do
  review/run-ipsg.sh repo/mutants/${m%%:*} review/mutant-witness/${m##*:}-witness.cafe > review/mutant-witness/${m##*:}-witness.log
  python3 review/check-scenarios.py review/mutant-witness/${m##*:}-witness.cafe review/mutant-witness/${m##*:}-witness.log
done
```

| Mutant | Change | Witness trace | Targeted main property | Result in mutant | Same file on the paper model (control) |
|---|---|---|---|---|---|
| M1-noMLKss | KEK omits the ML-KEM share | `s1` (honest v6 send) → `qdayArrive` → `intruBreakECDH(b)` → `intruECDHKDecaps` → `intruPrimCrypto1(dl1)` → `intruDecryptCrypto` | `keySe2` (P1) | **false**: `k` known while `mlkOK(b,ml)` holds. `hybSe` is also false. 11/11 as expected | KEK ≠ `kcombine(dl1)`, decryption guard false, `keySe2` true |
| M2-noECDHss | KEK omits the X25519 share | `s1` → `intruBreakMLKEM(b)` (T2, before Q-day) → `intruMLKDecaps3` → `intruPrimCrypto1(dl2)` → `intruDecryptCrypto` | `keySeE` (P2) | **false**: `k` known before Q-day while `ecdhOK(b,e)` holds. `hybSe` is also false. 12/12 | decryption guard false, `keySeE` true |
| M7-noQdayGuard | Ed25519 breakable before Q-day | attack A2 without `qdayArrive`: `intruBreakEdDSA(b)` → `intruPrimCrypto2` → `intruSign1` (forged binding of the intruder's subkey) → `send4` | `G4pre` | **false**: `accAt(a,b,PK_intru,false)` is in `sent` with `qday = false`. `bindKEq` and `qE` are also false. 12/12 | `intruBreakEdDSA` guard false, `G4pre` true |
| M9-noQdayGuardX (new) | X25519 (long-term and ephemeral) breakable before Q-day | `sendC` (classical PKESK) → `intruBreakECDH(b)` without Q-day → `intruECDHKDecaps` → `intruPrimCrypto1(dlc)` → `intruDecryptCrypto` | `keyCpre` (P13) | **false**: `k3` known while `not qday`. `qX` is false and `keyC` is true. 12/12 | `intruBreakECDH` guard false, `keyCpre` true |

Logs:
- mutant runs: `*-witness.log`;
- controls on the paper model: `*-witness-on-base.log`. Here the targeted property reduces to `true` and the attack steps are disabled. The `check-scenarios.py` "BAD" lines are expected: the annotations describe the mutant.

## Notes

- The hand-written corollary scores (`keySe2` via `locS`, `G4pre` via `bindKEq`, `keyCpre` via `keyC`+`qX`) still pass in the mutants, because their lemmas are assumed. The witness traces show that the main property itself is violated. The IPSG false cases (`kek`/`kekH` in M1, `kekE`/`kekEH` in M2, `qE` in M7, `qX` in M9) locate the lemma that breaks.
- **M9 IPSG run** (all invariants except `keyMixQ`, default mode, current lemma lists including the combined lemmas `authKL` …): new false cases appear only in `qX` (2 cases, at `intruBreakECDH` and `intruBreakECDHEph`). The other false cases are the paper model's known counterexamples: `authSingle` 1, `bind4` 4, `G4q` 2, `keyCQ` 1. See `repo/mutants/RESULTS.txt` and `repo/mutants/M9-noQdayGuardX/logs/`.
- M9 is built by `review/make-mutants.py M9-noQdayGuardX`. `make-mutants.py` now accepts a list of `(old, new)` replacements per mutant. M1–M8 were not rebuilt or re-run.
