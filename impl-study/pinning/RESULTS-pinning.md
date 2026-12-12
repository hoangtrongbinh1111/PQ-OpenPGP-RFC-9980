# Sender policies R2, R3, R4 on go-crypto: implementation and re-run of E2, E2', E3a, E3b, E4

Package `pqopenpgp/pinning` (this directory) is a wrapper around ProtonMail go-crypto's
v2 API. **No fork and no patch**: go-crypto v1.5.2 is used unmodified from the module cache.

## Versions and commands

- go-crypto v1.5.2 (engine of GopenPGP v3.5.2), circl v1.6.3; Go 1.23.12 (`golang:1.23` docker image).
- Offline: `docker run --network none`, `GOPROXY=off`, module cache `../gopenpgp/gocache`.
- One command: `./run.sh` runs `go vet`, `go test -v ./...` and `go run ./cmd/experiments -n 1000`;
  the output is in `run-output.txt`.
- Host: Intel Core i9-9820X @ 3.30 GHz, Linux 6.8.

## Design

| File | Role | Lines (total / code) |
|---|---|---|
| `store.go` | pin store: JSON + HMAC | 205 / 152 |
| `policy.go` | policy, key selection, `Encrypt` wrapper | 245 / 191 |
| **package total** | | **450 / 343** |
| `pinning_test.go` | 8 Go tests | 174 / 153 |
| `internal/exp/exp.go` | experiment material and cases (shared by tests and cmd) | 244 / 194 |
| `cmd/experiments/main.go` | off/on table, ablation, overhead | 185 / 166 |

"Code" excludes blank and comment-only lines.

**Store** (`store.go`). JSON file keyed by primary fingerprint (hex). Each record holds the encryption
subkey fingerprint, algorithm, `pq`, `binding` (`classical` or `composite`) and `stored_at`, the
sender's **local** time of first validation (model: `store4`, `stored(A,B,PKM,PKE,cut)`). The time is
written once and never refreshed; the creation time in the key is not used. Integrity:
`mac = HMAC-SHA256(secret, json(body))`, where the secret is 32 random bytes in a separate file (mode
0600) created on first use; `OpenStore` returns `ErrStoreTampered` if the MAC does not verify.
Writes are atomic (temp file + rename, mode 0600).

**Policy** (`policy.go`). `Policy{Cutoff (D_A), Pin, PQOnly, PreferPQ, DetectDowngrade, CheckMixed, ConfirmMixed, Now}`.
For each recipient, `Select`:
1. lists the encryption subkeys that go-crypto itself accepts at the sender's time (it calls
   `Entity.EncryptionKeyWithError` on a one-subkey copy, so binding signature, flags, expiry and
   revocation are go-crypto's checks). A binding is `composite` if the selected binding signature is
   ML-DSA+EdDSA or SLH-DSA. go-crypto verifies both components of a composite signature
   (`mldsa_eddsa.Verify`), so this is the "require both binding signatures" check;
2. records every such subkey in the store (`store4`);
3. **R4 pin**: once `now >= D_A`, a *classically bound* PQ subkey is usable only if the store
   recorded it before `D_A` (`c-pin4`). Composite-bound subkeys are not pinned. **R2 pqOnly** drops
   classical subkeys;
4. chooses one subkey. With **PreferPQ** (R2, no silent fallback), a usable PQ subkey always wins,
   composite-bound first, then the newest binding;
5. **downgrade detection (A5)** refuses if the choice is classical while the store holds a PQ subkey
   for this primary.

Across recipients, **R3** returns `ErrMixed` if PQ and classical recipients are mixed, unless
`ConfirmMixed` is set. `Encrypt` then calls `openpgp.Encrypt` with each recipient restricted to its
chosen subkey (a shallow `Entity` copy with one subkey). New records are saved before encryption.
With the zero `Policy`, `Encrypt` is `openpgp.Encrypt` unchanged (tested).

## Material and timeline

- E2/E2': exported go-crypto packets in `../sequoia/e2-export/` (`bob-genuine.pub.asc`,
  `forged-update.pub.asc`, `bob.sec.asc`, `attacker.sec.asc`; Bob's subkey `E38387DDA784B9FD`, forged
  subkey `95CC8097ECCAF370`). E2' merges the update by appending the subkeys, as in the earlier
  harness and in sq/gpg/RNP.
- E2-bd (new): `attacker.sec.asc` holds Bob's primary secret. With it, the harness binds a fresh
  ID-35 subkey whose creation and binding time claim 2025-12-01, before `D_A`.
- E3a-v4/E3b-v4: `mig-v4.pub.asc` and `mig-v4-renewed.pub.asc` (X25519 `A7AB1E863D259472`, ID-35
  `BE563978CCEE9243`). E3b strips the ID-35 subkey.
- E3a-v6, E3b-v6 and E4 use v6 ML-DSA-65+Ed25519 certificates. They are generated in each run as in
  `gocrypto-e23/main.go`, because they were never exported, so their key IDs change between runs.
- Sender clock: genuine certificates imported 2026-01-02T12:00Z, **D_A = 2026-01-03T12:00Z**, and the
  forged or stripped material arrives and the message is sent 2026-01-04T00:00Z. "On" means
  Pin + PreferPQ + DetectDowngrade + CheckMixed; PQOnly appears in the ablation.

## Results (observed, `run-output.txt`)

| Exp. | Situation | Policy off (go-crypto default) | Policy on |
|---|---|---|---|
| E2 | forged Ed25519-bound subkey, no stored cert | PKESK 35 to forged `95CC…F370`; **attacker decrypts**, Bob fails | **refused** `ErrNotPinned` (R4) |
| E2-bd | E2, forged subkey backdated to 2025-12-01 | PKESK 35 to forged subkey; **attacker decrypts** | **refused** `ErrNotPinned` (local clock, not key time) |
| E2-ctrl | *genuine* classically bound cert, first contact after D_A | PKESK 35 to Bob; Bob decrypts | **refused** `ErrNotPinned` (cost of R4: needs a composite-bound cert) |
| E2' | forged update merged into stored genuine cert | PKESK 35 to forged subkey; **attacker decrypts**, Bob fails | PKESK 35 **only to Bob's pinned `E383…B9FD`**; Bob decrypts, attacker fails |
| E2'-bd | backdated forged update merged | PKESK 35 to Bob (the older binding loses in go-crypto) | PKESK 35 to Bob; forged subkey listed as not pinned |
| E3a-v6 | v6 composite: ID-35 + newer X25519 | PKESK 25 (classical) | **PKESK 35** |
| E3a-v4 | v4 migration cert, X25519 binding renewed | PKESK 25 to `A7AB…9472` | **PKESK 35** to `BE56…9243` |
| E3b-v6 | v6 composite cert, ID-35 stripped | PKESK 25, silent | **refused** `ErrDowngrade` |
| E3b-v4 | v4 migration cert, ID-35 stripped | PKESK 25, silent | **refused** `ErrDowngrade` |
| E4 | PQ recipient (v6) + classical (v4) | PKESK 35 + PKESK 25, no warning | **refused** `ErrMixed` (R3); with `ConfirmMixed`: 35 + 25 |

The "off" column matches the earlier go-crypto results in `../RESULTS.md` and `../gocrypto-e23/run-output.txt`
(E2, E2' to the attacker; E3a and E3b classical; E4 accepted). E2-bd, E2-ctrl and E2'-bd are new.

**Ablation (one rule alone).** Only **pin** stops E2, E2-bd and E2' (preferPQ, pqOnly, downgrade and
mixed all still encrypt to the forged PQ subkey). preferPQ and pqOnly fix E3a. pqOnly (`ErrNoPQ`) or
downgrade (`ErrDowngrade`) stops E3b. pqOnly or mixed stops E4. pqOnly refuses every classical
recipient, while mixed only asks. Downgrade alone also refuses E3a: without preferPQ, selection
would pick the classical subkey of a contact with a PQ subkey on record, so it fails closed.

## Overhead (observed; n = 1000 interleaved runs, 1 KiB message, medians)

| Recipient | Cert handling | off | on | diff |
|---|---|---|---|---|
| v4 Bob (ID-35, pinned) | parsed once (go-crypto caches signature validity) | 75 µs | 76 µs | +1 µs (+1.8 %) |
| v6 Dave (X25519 + ID-35) | parsed once | 75 µs | 76 µs | +2 µs (+2.4 %) |
| v4 Bob | parsed and verified in every run | 223 µs | 225 µs | +2 µs (+0.9 %) |
| v6 Dave | parsed and verified in every run | 433 µs | 438 µs | +5 µs (+1.1 %) |

The selection alone takes a median of 1 µs on a cached cert. The "fresh" medians, 139 µs and
352 µs, include parsing and verifying the cert, which plain encryption does anyway. The candidate
listing reuses go-crypto's cached signature validity, so it does not verify twice. In-memory store,
no disk write per message. Earlier runs differed by about 1 µs. Off, on and diff are each
rounded from the unrounded medians, so a row can show 75→76 µs with a +2 µs diff. Timings exclude
the one-time save of a first sighting.

**Store size**: 84 B for a v4 contact with one subkey and 285 B for a v6 contact with two subkeys
(v6 fingerprints are 64 hex characters), on top of a 100 B empty store with its MAC. The overall
range is 84 to 285 B per contact. A store with 1000 v4 contacts is 185,099 B (185 B per contact
including JSON keys). `OpenStore` (parse + HMAC verify) takes a median of 3.7 ms.

**LOC**: package 450 lines (343 code), plus tests 174 and harness 429.

## Tests (`go test`, all pass)

- `TestPolicyOffReproducesBaseline`: the earlier results with the policy off.
- `TestPolicyOn`: every on-cell of the table, including `ConfirmMixed`.
- `TestPQOnly`: pqOnly fixes E3a, refuses E3b and E4, and does **not** stop E2'.
- `TestBeforeCutoffNoPinEffect`: before D_A, `c-pin4` holds and a new subkey is usable.
- `TestStoredAtIsFirstSighting`: `stored_at` is never refreshed by later sightings.
- `TestCompositeBindingRecorded`: v6 ML-DSA+Ed25519 bindings are classified composite.
- `TestStoreHMAC`: reload works, and moving `stored_at` back a year gives `ErrStoreTampered`.
- `TestZeroPolicyPassThrough`: the zero policy equals plain go-crypto.

## Limitations

- **First contact after D_A**: a genuine classically bound certificate is refused (E2-ctrl). This is
  the intended cost of R4. Such contacts need a composite-bound (v6 ML-DSA) certificate, and a
  genuine primary key is still assumed (harder to obtain for new contacts after Q-day).
- **Clock and store trust**: the guarantee (P15) needs D_A < Q-day *and* a trusted local clock
  and store. A sender whose clock is set back can record a forged subkey with `stored_at < D_A`.
  The HMAC only detects edits by parties that cannot read the secret file. Malware running as the
  user, rollback to an older valid store, and a stolen secret are not covered. The store does not
  bind itself to a monotonic counter.
- **Pinning is per subkey**: Bob's legitimate rotation to a new classically bound PQ subkey after D_A
  is refused. A rotated subkey must come with a composite-bound certificate.
- **Revocation**: revoking a subkey is go-crypto's check, so a revoked pinned subkey is no longer a
  candidate. The store does not delete records, and revocation was not part of the experiments.
- **Downgrade detection** keys on "any PQ subkey on record" for this primary. A PQ subkey first
  seen after D_A (unpinned, possibly forged) also triggers it, which can only refuse more.
- **E3a/E3b/E4 v6 certs** are regenerated per run (not the earlier run's exact packets). Only the key
  IDs differ. **E2'-bd** shows that backdating alone does not fool go-crypto's default, because the
  older binding loses. The row is included to show that the store ignores key times.
- Only go-crypto is wrapped. The decision logic is library independent, but no sq, GnuPG or RNP
  integration was done. Hidden recipients, signing keys, Autocrypt and key-server flows are not covered.
- Overhead numbers come from one machine with medians of 1000 runs. They exclude the store `Save`
  on first sighting, which happens once per new subkey.

## End-to-end run (run-e2e.sh, output in run-e2e-output.txt)

A local WKD host (nginx, private CA, internal docker network) serves the certificates. The
sender fetches them over HTTPS (`cmd/e2e`), refreshes its stored certificate (append-only merge,
or replace when its cache is lost), and encrypts with the policy off and on. The store is a disk
store for the timings and a memory store for the outcomes. Nothing leaves the machine.

| Flow | Policy off | Policy on |
|---|---|---|
| F1 known contact, WKD serves forged update, merge | attacker decrypts | pinned subkey only, Bob decrypts |
| F1-bd same, backdated forged subkey | go-crypto picks the newer genuine subkey | pinned subkey, Bob decrypts |
| F2 stripped cert, merge-only refresh | PQ subkey kept | PQ subkey kept |
| F3 stripped cert, cache lost (replace), v4 and v6 | classical only | ErrDowngrade |
| F4 new contact after D_A, WKD serves forged cert | attacker decrypts | ErrNotPinned |
| F4-ctrl new contact after D_A, genuine classically bound cert | Bob decrypts | ErrNotPinned |
| F5 PQ + classical recipient | no warning | ErrMixed, encrypts after confirmation |
| F6 known contact adds a genuine ID-35 subkey after D_A | new subkey, Bob decrypts | pinned subkey, Bob decrypts |

Timings (n = 300 after 20 warm-ups, 1 KiB message, median [p5-p95], order alternated):
HTTPS fetch 0.20 [0.17-0.45] ms. Parse 34.1 [31.6-51.0] us. Open the disk store (HMAC) 60.6
[56.4-78.3] us. Encrypt with a cached certificate: off 96.2 [87.2-141.0], on 99.2 [90.6-135.1] us,
paired difference median +1.7 us. Encrypt with the certificate parsed in every run: off 227.4
[220.6-326.0], on 230.4 [223.1-343.5] us, paired difference median +3.7 us. First sighting of a
new contact with the save to disk: 310.4 [301.8-435.2] us. The paired differences are 1.8% and
1.6% of the off medians. Earlier absolute values vary by a few microseconds between runs.
