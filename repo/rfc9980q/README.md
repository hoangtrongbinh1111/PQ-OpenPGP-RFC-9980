# Paper model: post-quantum OpenPGP (RFC 9980) under a time-aware quantum attacker

This directory holds the model used in the Computers & Security manuscript (`../../paper/`). It is `../rfc9980` (certificate-based sending) plus the following.

`pq.cafe` is **generated**: run `python3 make-model.py`, which reads `../rfc9980/pq.cafe`.

| Addition | Threat | What it is |
|---|---|---|
| `qday` observer, `qdayArrive` transition | T7 | Breaking X25519/Ed25519 (`intruBreakECDH`, `intruBreakECDHEph`, `intruBreakEdDSA`) is possible only after Q-day. Recorded traffic stays in `knl`, so harvest-now-decrypt-later is ordinary reachability. |
| event `accAt(A,B,PKM,PKE,Q)` | T7 | A v4 acceptance together with the value of `qday` at that moment. |
| `sendC`, event `accLegacy` | T8 | Classical-only PKESK (X25519) to a subkey bound by Ed25519. This models a legacy recipient, or a certificate whose PQ subkey was stripped. |
| `sendMix` | T9 | One message, with a hybrid PKESK for B (v6) and a classical PKESK for C. |
| `pqOnly(A)` | countermeasure | A free predicate. `sendC` and `sendMix` require `not pqOnly(A)`. |

## New properties (`invariants.cafe`)

| Kind | Name | What it says |
|---|---|---|
| proved | `qE`, `qX` (with `ul`) | Honest Ed25519 / X25519 keys are lost only after Q-day. |
| proved | `G4pre` (with the combined lemma `bindKEq`) | A v4 subkey accepted before Q-day is genuine. There is no premise on Ed25519. |
| proved | `keySe4pre` (hand-written) | Messages to such a subkey stay secret for ever if one KEM side is intact. |
| proved | `keyC` (chain `usL`, `eeL`, `kekC`, `sssL`, `kekL`, `locL`, `locSL`) | A classical PKESK is secure while X25519 is intact. |
| proved | `keyCpre` (hand-written) | A classical PKESK is secure until Q-day. |
| proved | `pol` | A PQ-only sender never produces a classical PKESK. |
| counterexample | `keyCQ` | HNDL on a classical or stripped PKESK (attack A5). |
| counterexample | `keyMixQ` | Weakest link among recipients (attack A6). |

## Hand-written proof scores

All of them reason at a single arbitrary state:

`inv10`, `dataL`, `locS`, `locSE`, `locSL`, `hybSe`, `authHyb`, `bind6`, `bindKEq`, `pinL`, `keySe6`, `keySe4`, `keySe4pre`, `keySe4pin`, `keyCpre`, `authKL`, `authKEL`, `bindKEL`, `bindKML` (19).

## Reproduce

```sh
python3 make-model.py && python3 gen-inputs.py
./run-all.sh                 # IPSG, default mode for every invariant
./check-proofs.sh            # replay of all leaf reductions with the default IPSG
../../review/run-ipsg.sh . ../../review/scenarios-q.cafe > logs/check-scenarios-q.log && python3 ../../review/check-scenarios.py ../../review/scenarios-q.cafe logs/check-scenarios-q.log
```

## Results

See `RESULTS.md`.
