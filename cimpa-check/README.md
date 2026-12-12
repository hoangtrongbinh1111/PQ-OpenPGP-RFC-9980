# Re-checking the proof scores with CiMPA

This directory re-checks the CafeOBJ proof scores of the model
`repo/rfc9980q` with the proof assistant **CiMPA** of CafeInMaude 3.  It
follows Tran & Ogata (C&S 123, 2022, Sect. 2.3 and 6; artifacts in
`github.com/duongtd23/IPSG-TLS`, `TLS/proof-scripts`).  A proof score is a
set of `open ... red ... close` fragments; nothing in it states that the case
splits are exhaustive or that the induction covers every transition.  A
CiMPA proof script does: CiMPA itself applies structural induction
(`:apply(si)`), the theorem of constants (`:apply(tc)`), case splits
(`:ctf`), lemma/induction-hypothesis instances (`:imp`) and reduction
(`:apply(rd)`), and prints `PROOF FINISHED!` only when every generated goal
is discharged.

Results: `results.tsv` (summary), `results-direct.tsv`, `results-cimpg.tsv`,
`results-hand.tsv` (raw; columns: proof, fragments, largest induction case,
CiMPG s, CiMPA s, status, goals discharged, goals not discharged, command
errors), logs in `logs/` (continuation lines of pretty-printed goals are
dropped; they reach several GB).

Summary (snapshot of round 9):

* **IPSG-generated proof scores: 57/57 PROVED by CiMPA** through the direct
  translation (10 503 goals, `PROOF FINISHED!`, nothing left).  The four
  counterexample scores (`authSingle`, `bind4`, `G4q`, `keyCQ`) are not
  proofs and are not checked.
* The same scores through **CiMPG** (Tran & Ogata's route), run in
  increasing order of the largest induction case: the 27 scores whose
  largest case has 24 fragments were run (CiMPG 900-1100 s with
  `set-cores 4`, 1700-4600 s with `set-cores 1`, then CiMPA 320-470 s on an
  otherwise idle machine): 26 PROVED, i.e. every script CiMPG produced was
  accepted by CiMPA; for `keyC` CiMPG hit the 5400 s limit with
  `set-cores 1` (`results-cimpg.tsv`; the `set-cores` used is in
  `cimpg-inputs/NAME.cafe`).
  CiMPG is too slow for the larger cases (below), so the remaining 30
  scores were checked through route 2 only.
* Wall-clock times are from a 20-core machine shared with other jobs (load
  between 6 and 75); e.g. the direct check of `us` took 3009 s at load ~70
  and `qE` (same size) 383 s at low load.
* **Hand-written single-state proofs: 17/19 PROVED** (round 10), including
  the new pinning-sender secrecy corollary `keySe4pin` and `keySe4`,
  `keySe4pre`, `keySe6`, whose two open goals of round 9 are closed by a
  structural induction on the public-key sorts (see "Round 10" below);
  `inv10`, `dataL` (list induction) are not checked by CiMPA, for the reason
  given under Known gaps.

## Snapshot

`model/` is a copy of `repo/rfc9980q/{pq.cafe,invariants.cafe,proofs,inputs}`
taken after the round-9 IPSG rerun (`model/SNAPSHOT-DATE`,
`model/MANIFEST.md5`).  Everything here runs on that copy.

## Three ways to obtain a CiMPA script

1. **CiMPG** (the route of Tran & Ogata).  `scripts/annotate.py` adds
   `:id(NAME)` to every fragment; `scripts/mkinputs.py` writes
   `cimpg-inputs/NAME.cafe` (load model + annotated score, `set-cores 4`,
   one `:proven(L(...))` per lemma the score uses, `:infer-proof NAME .`,
   `set-output generated/NAME.cafe .`, `:save-proof .`) and
   `cimpa-inputs/NAME.cafe` (load model + generated script).
2. **Direct translation** `scripts/ipsg2cimpa.py NAME` → `direct/NAME.cafe`.
   CiMPG searches for the proof; IPSG already knows it.  The translator
   rebuilds the case-split tree from the fragments (at each node, split on a
   literal that every remaining fragment contains with both polarities;
   `:ctf {eq L = R .}` when IPSG used the equation as a rewrite rule,
   `:ctf [t .]` otherwise), names the constants as CiMPA does (`S#Sys`,
   `P#Prin`, `P0#Prin`, ... for transition arguments, `A@Prin`, ... after
   `tc`), visits the induction cases in CiMPA's order (`scripts/si-order.txt`,
   alphabetical), and at each leaf emits one `:imp` per lemma / induction
   hypothesis instance in the fragment's premise, then `:apply(rd)`.
   **The translator is not trusted**: a wrong script is rejected by CiMPA
   (see the negative controls below).
3. **Hand-written single-state proofs** (`scripts/mkhand.py NAME` →
   `handwritten/NAME.cafe`).  These proof scores (`hybSe`, `bindKEq`, `pinL`,
   `locS`, `keySe4`, ...) reason at one arbitrary state, so CiMPG cannot
   handle them.  The script puts the used lemmas into a module `LEM-NAME`
   as labelled `:nonexec` axioms (so they are only usable through `:imp`),
   states the goal, sets `:ind on (S:Sys)` (CiMPA's `:apply` requires an
   induction variable to be set; no induction is applied), applies `tc`,
   the case split(s) and `:imp`, and reduces.
   For `keySe4`, `keySe4pre`, `keySe6`, `keySe4pin` the script instead sets
   `:ind on` the two public keys and applies `si` (see "Round 10").

## Why CiMPG does not scale here, and what was tried

CiMPG (`set-cores N`) runs one task per induction case (38 transitions +
`init`) in parallel; inside a case it searches the case-split tree
sequentially.  Its time is therefore dominated by the largest case
(`analyze.py`, column 3), and more cores do not help beyond that case:

| run | cores | largest case | CiMPG time |
|---|---|---|---|
| `qbc`, full score (previous attempt, idle machine) | 4 | 24 | 898 s |
| `qbc`, full score (this run, machine load ~70 on 20 cores) | 4 | 24 | 2823 s |
| `qbc`, only `init` + `send4` fragments (`split-annotate.py`) | 1 | 24 | 861 s |
| `qE`, full score (idle) | 4 | 24 | 1023 s |
| `pinR4`, only `init` + `send4` | 1 | 50 | not finished in 9000 s |
| `pinR4`, `keySe2`, full score (previous attempt) | 4 | 51 / 83 | not finished in 3 h |

Splitting by induction case (`scripts/split-annotate.py NAME init,CASE TAG`,
the same selection as IPSG's `only` keyword) *does* work with CiMPG: the
generated script contains the proof for the selected case and `cimpg-fail`
for the others (`generated/qbc-init-send4.cafe`), so per-case scripts could be
assembled into one script by their `:sel(k)` blocks.  But it does not remove
the bottleneck, which is the search inside the largest case (24 fragments:
~15 min; 50 fragments: > 2.5 h).  (Without the `init` fragment CiMPG cannot
infer the goal and stops: `logs/cimpg-pinR4-send4.log`.)

What works is not to search at all: `ipsg2cimpa.py` reads the case-split
tree off the IPSG score (route 2).  CiMPA then checks `pinR4` (largest case
50) in 1878 s and `keySe2`/`keySeE` (88) in about 3000-6000 s on the loaded
machine, `G4pre`/`G6` in about 10 min each.

## Trust

* `:proven` lemmas (and the `LEM-*` axioms) are **trusted**; each is proved
  in its own file.  Cross-file dependencies (e.g. `authC` uses `authKL`, which
  uses `authK`, which uses `authC`) are sound only with the usual argument
  that the invariants are proved by simultaneous induction / the dependency
  graph of lemmas used at the *successor* state is acyclic; CiMPA does not
  check this global argument.
* Lemmas are used at the current state `s` (`S#Sys`), as the IPSG scores do;
  `ipsg2cimpa.py` aborts if a lemma were applied to another state, and
  CiMPA's `:proven` itself only provides the lemma at `S#Sys`.  In the
  hand-written (single-state) scripts the `LEM-*` axioms are universally
  quantified; every `:imp` instantiates them at the goal's own state
  `S@Sys`, so what is checked is `L1(s) and L2(s) implies G(s)` for an
  arbitrary `s`.
* CiMPA's `:imp ... by {...}` substitution parser accepts only constants and
  prefix terms, so `ipsg2cimpa.py` writes instances such as
  `(d1 || sig || m)` as `_||_(d1,_||_(sig,m))`.
* Trusted code: Maude 3.5.1, CafeInMaude 3 / CiMPA (`tools/IPSG-tool/cafeinmaude3`),
  and the model.  Not trusted: IPSG, CiMPG, `ipsg2cimpa.py`, `mkhand.py`.

## Round 10: the keySe* gap closed, keySe4pin

**The gap.** The proof scores of `keySe4`, `keySe4pre`, `keySe6` (and the new
`keySe4pin`) split on `pk = keygen(PriK(b))` versus `getSecret(pk) /= PriK(b)`,
which is exhaustive only through the axiom
`eq (PK = PK2) = (getSecret(PK) = getSecret(PK2))` of `pq.cafe`.  Round 9 left
the inconsistent sub-branch (`pk /= keygen(PriK(b))` but
`getSecret(pk) = PriK(b)`) open, twice per proof.

**What did not work** (`exp/v6/`, `exp/v6-kg-keySe4.log`, `exp/kg-attempt/`):
the reviewer's auxiliary lemma `kgM(PK,SK) = (mlk-getSecret(PK) = SK) implies
(PK = mlk-keygen(SK))` (and `kgE`), proved by reduction in CafeInMaude and
CiMPA, then `:imp`-ed in the inconsistent branch.  CiMPA rewrites
`PK = keygen(SK)` with the `pq.cafe` axiom before the branch hypothesis
`(PK = keygen(..)) = false`, so the instance reduces to `true` and the branch
stays open (4 open goals per proof).  Splitting first on `getSecret(pk) =
PriK(b)` has the same problem: the positive branch never rewrites the constant
`pk` to `keygen(PriK(b))`, so `msg(..C1(pk,..)..) \in nw(s)` (from `hmsgC`) and
`msg(..C1(keygen(PriK(b)),..)..) \in nw(s)` (from `hybSe`'s `hmsg`) do not meet.
The lemmas were removed again; nothing is left of them in the model.

**What works** (`scripts/mkhand.py`, `keyse()`): structural induction on the two
public keys, `:ind on (PKM:MLK-PublicK)` `:apply(si)` `:ind on
(PKE:ECDHK-PublicK)` `:apply(si)`.  `mlk-keygen` / `ecdhk-keygen` are the only
constructors of these sorts, so CiMPA generates exactly one (non-recursive)
case, `pkm = mlk-keygen(M#)`, `pke = ecdhk-keygen(E#)`, with `M#`, `E#`
arbitrary secret keys.  (This is the case analysis the `pq.cafe` axiom already
implies: it proves `PK = keygen(getSecret(PK))`.)  After `tc`, the script splits
on `M# = MLK-PriK(B@)` and, in the positive branch, `E# = ECDHK-PriK(B@)`
(`:ctf {eq ..}`, exhaustive by construction); the three goals are exactly the
three proof-score fragments, each closed by the same two `:imp` and `rd`.  No
axiom and no new lemma is used.  Result: `keySe4`, `keySe4pre`, `keySe6`,
`keySe4pin` **PROVED** (3 goals each, `PROOF FINISHED!`, nothing postponed,
about 105 s each at load ~40).

**keySe4pin** (new, `repo/rfc9980q/invariants.cafe`, `proofs/keySe4pin.cafe`):
secrecy for messages of a pinning sender, P15 (`pinR4`) + P3 (`hybSe`), with no
premise on B's EdDSA key.  Proof score: 3/3 reductions true in CafeInMaude
(the same three-fragment split as `keySe4`); CiMPA hand route PROVED.
`model/` was brought in sync with `repo/rfc9980q` (`invariants.cafe`,
`proofs/keySe4pin.cafe`; `MANIFEST.md5` regenerated).

## Negative controls (`controls/`)

* `authKL-no-inv10.cafe`: the hand script of `authKL` without the `:imp` of
  lemma `inv10` -> `The goal was not discharged` (CiMPA does not accept a
  proof that skips a needed lemma).
* `qbc-no-IH.cafe`: the direct script of `qbc` without any use of the
  induction hypothesis -> first case not discharged, later commands fail.
* `keySe4pin-no-pinR4.cafe`: the hand script of `keySe4pin` without the `:imp`
  of `pinR4` -> 2 of 3 goals not discharged (`logs/control-keySe4pin-no-pinR4.log`).

## Known gaps

* (closed in round 10) `keySe4`, `keySe4pre`, `keySe6`: see "Round 10".
* `inv10`, `dataL` (hand-written): structural induction on lists built with
  the associative constructor `_||_`; the proof scores use the scheme "every
  `DataL` is `DE` or `DE || DL'`".  CiMPA was probed (`exp/probe-inv10.cafe`,
  `.log`): `:ind on (DL:DataL)` `:apply(si)` generates 20 cases, one per
  declared constructor of `DataL` and its subsorts (`ECDHK-PriK(P#)`,
  `mlk-keygen(M#)`, `senc(K#,D#)`, `h(DL#)`, `intru`, `errData`, ...) plus
  `DL# || D#`.  This case set is **not exhaustive for the model**: the element
  sorts are loose (`RawMsg`, `SessionKey` have no constructors, `Prin`
  has only `intru`, and the fresh secrets `ml`, `e`, ... are not of the form
  `MLK-PriK(P)`), so honest principals, messages, session keys and ephemeral
  secrets have no case.  A CiMPA "proof" by `si` would thus establish
  `inv10` only for constructor-generated lists, which is not the claim.  The
  sequence case splits of CiMPA (`:cvs`, `:cevs`, ...) give the right case
  shape but no induction hypothesis.  In addition, in the `DL1 || DL2` case
  `(DL1 || DL2) \in DL3` does not reduce (the defining equations of `_\in_`
  decompose only `DE || DL`), so an extra list lemma, itself needing induction,
  would be required.  For `dataL` (module `DATA-MEM`, where `Data` has no
  constructors at all) `si` would give only `errData` and `DL1 || DL2`.
  These two pure list lemmas therefore remain checked only as proof scores
  (`repo/rfc9980q/proofs/inv10.cafe`, `dataL.cafe`).
* Process note: modifying `scripts/run-one.sh` while batches were running
  (`sh` reads scripts incrementally) made some old runs re-execute a line;
  those runs were detached and their results recorded with
  `scripts/finish-orphan.sh`.

## Commands

```sh
cd cimpa-check
python3 scripts/analyze.py model/proofs/*.cafe     # fragments, largest induction case
scripts/batch.sh direct 3 10800                     # all IPSG proofs, direct route, 3 jobs
scripts/batch.sh cimpg 1 5400 qbc qE                # CiMPG route (4 cores per job)
scripts/run-hand.sh hybSe                           # hand-written single-state proof
scripts/cafe.sh <file.cafe>                         # any CafeInMaude input
python3 scripts/check-log.py logs/direct-cimpa-qbc.log
```

`scripts/cafe.sh` runs `ulimit -s unlimited; cd tools/IPSG-tool;
printf 'load <file> .\nq\n' | maude -no-banner -allow-files ipsg.maude`.
A run is PROVED iff the log contains `PROOF FINISHED!`, no
`The goal was not discharged`, and no command error.

## In the published artifact

- `model/` holds only `MANIFEST.md5` and `SNAPSHOT-DATE`. The snapshot is identical to `../repo/rfc9980q`. Recreate it with
  `cp -r ../repo/rfc9980q/{pq.cafe,invariants.cafe,proofs,inputs} model/ && (cd model && md5sum -c MANIFEST.md5)`.
- The logs are in `logs.tar.xz` (`tar -xJf logs.tar.xz`).
- The input files contain the authors' absolute paths (`/home/fitmta/binhht/PQOpenPGP/cimpa-check`). Replace them with the path of your checkout, e.g. `grep -rl /home/fitmta/binhht/PQOpenPGP/cimpa-check . | xargs sed -i "s#/home/fitmta/binhht/PQOpenPGP/cimpa-check#$PWD#g"`.
