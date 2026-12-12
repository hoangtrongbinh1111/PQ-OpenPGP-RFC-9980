# PQ-OpenPGP-RFC-9980

Code to rerun the analysis of RFC 9980 (post-quantum OpenPGP): the CafeOBJ model with its proof scores, and the implementation tests.

## Layout

| Folder | Content |
| --- | --- |
| `repo/rfc9980q` | Model with Q-day, `pq.cafe`, `invariants.cafe`, IPSG inputs (`inputs/`), proof scores (`proofs/`), `run-all.sh`, `check-proofs.sh`. |
| `repo/rfc9980` | Model with certificates and subkey bindings. |
| `review` | Scenario reductions, mutants, axiom inventory, `verify-all.sh`. |
| `cimpa-check` | Scripts that re-check the proof scores with CiMPA. |
| `impl-study` | Test harnesses for go-crypto, GopenPGP, OpenPGP.js, Sequoia, GnuPG and RNP (`*/run.sh`, Docker), `irf/`, `keydist/` (local key-distribution tests) and `pinning/` (go-crypto policy wrapper with its tests). |
| `tools` | `setup.sh` fetches IPSG and CafeInMaude. |

## Replay the proof scores

1. Install Maude 3.5.1 as `tools/maude/maude`.
2. Run `tools/setup.sh`.
3. Run:

```bash
ulimit -s unlimited
tools/maude/maude -allow-files tools/IPSG-tool/cafeinmaude3/cafeInMaude.maude
CafeInMaude> load repo/rfc9980q/pq.cafe .
CafeInMaude> load repo/rfc9980q/invariants.cafe .
CafeInMaude> load repo/rfc9980q/proofs/G4pre.cafe .
```

Every reduction returns `Result: true : Bool`. Use absolute paths if a file is not found.
`repo/rfc9980q/run-all.sh` regenerates the proof scores with IPSG.

## Run the implementation tests

Each `impl-study/*/run.sh` builds one tool in Docker and runs its tests locally.
The pinning wrapper is in `impl-study/pinning` (`run.sh`, `run-e2e.sh`). Go 1.22 or later is needed.
All tests run on the local machine, and nothing is sent to public key servers.
