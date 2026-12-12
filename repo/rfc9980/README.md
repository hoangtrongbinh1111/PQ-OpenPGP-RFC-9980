# Paper model: post-quantum OpenPGP (RFC 9980) with certificate-based sending

This directory holds the model used in the Computers & Security manuscript in `../../paper/`. It is `../v3` plus four changes:

- **No implicit trust.** The honest sender no longer trusts the recipient's keys implicitly. `send4` accepts a subkey `(PKM, PKE)` for `B` only if `bindE(B,PKM,PKE)`, the EdDSA binding by B's primary key, is known. `send6` additionally requires `bindM`, the ML-DSA binding. Acceptance is logged in `sent` as `accClassic` / `accComposite`.
- **Parametric KEK and PKESK.** The KEK and PKESK take the accepted subkey as a parameter: `KEK(PKM,PKE,RM,RE)` and `C1(PKM,PKE,RM,RE,K)`.
- **No unsound `sdec` equation.** The unused, unsound `sdec` equation is removed.
- **New properties:**
  - `G6`, `G4`: an accepted subkey is genuine.
  - `G4q`: the v4 counterexample.
  - `keySe6`, `keySe4`: end-to-end secrecy.
  - `authSingle`: the counterexample for a single-component verifier.

## Results

Run `./check-proofs.sh` to reproduce them. The script uses the default IPSG, requires every `red` to return true, and rejects any case left without a verdict.

- **Proved:** 50 of 53 proof scores (5,566 open-close fragments).
- **Counterexamples, expected to FAIL:**
  - `G4q`: subkey substitution on v4 certificates under T1.
  - `authSingle`: an EdDSA-only verifier can be forged.
  - `bind4`: the knowledge-level version of `G4q`.

Supporting checks:
- `../../review/scenarios-rfc9980.cafe`: 48 reductions for non-vacuity of every main property (N1–N4), T3/T4 coverage, tightness (TI-1, TI-2) and attacks A1–A3. Every result matches the expected value.
- `../../review/scenarios-fwd.cafe`: forwarding (A4). `auth2` is true here and false in `../mutants/M6-noIRF`.
- Mutation tests: `../../review/make-mutants.py`, with results in `../mutants/RESULTS.txt`.

## Hand-written proof scores

| File | What it proves |
|---|---|
| `inv10` | List induction |
| `locS`, `locSE` | `loc` + `kekH` / `kekEH`; two-case split on `kd = KEK` |
| `hybSe` | `keySe2` ∧ `keySeE` |
| `authHyb` | `auth2` ∧ `authE` |
| `bind6` | `bindKE` ∧ `bindKM` |
| `keySe6`, `keySe4` | `G6` / `G4` ∧ `hybSe`; three-case split on whether the accepted subkey is genuine |

Each of these combines invariants at the same state, so it needs no induction.

## Reproduce

```sh
python3 gen-inputs.py && ./run-all.sh      # IPSG, about 4 min on 20 cores (authC/authCE/bindCE/bindCM use tools/IPSG-tool-d1)
./check-proofs.sh                          # independent re-check, about 5 min
../../review/verify-all.sh                 # everything, incl. older models and mutation tests
```

Note: CafeInMaude did not terminate when parsing `ops ev4 ev6 : ...`. Use one `op` per line for operator names that contain digits.
