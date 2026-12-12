# E8 — Third-party key distribution and trust (OBSERVED, all local)

Experiment on how PQ (RFC 9980, composite ID 35 = ML-KEM-768+X25519) certificates and the
A2/A5 attacks fare across real key-distribution channels: a keyserver (HKP), WKD, and
third-party (web-of-trust / ownertrust) authentication. This closes the "Not done: a local
Hagrid/keyserver round-trip" item in `../RESULTS.md` (~line 444).

**STRICT RULE honoured: everything ran on localhost / private docker networks. Nothing was
uploaded to any public keyserver, WKD host, or external service.** (Public docker images and the
Hagrid source were pulled; no key material left the host.)

Date: 2026-11-21.

## Versions (exact)

| Component | Version |
|---|---|
| Hockeypuck | 2.2.3, `ghcr.io/hockeypuck/hockeypuck@sha256:03cc2d6e54dc41dbcccf3c910cca30a612b3b5f1ef51d30be743bf0a60df3683` (uses a `golang.org/x/crypto/openpgp` fork) |
| PostgreSQL (HKP backend) | 16.15 (image `postgres:16`) |
| WKD web server | nginx 1.29.3 (`nginx:alpine`), TLS 1.x with a private CA generated here |
| sq (Sequoia) | sq 1.5.0 / sequoia-openpgp 2.4.1 / OpenSSL back-end (image `pqopenpgp-seq-runtime`) |
| GnuPG | gpg (GnuPG) 2.5.24 / libgcrypt 1.12.4 (image `pqopenpgp-gnupg-runtime`); **`--allow-9980` required for ID 35**; **no `dirmngr` built** |
| Hagrid (keys.openpgp.org) | built from source v2.1.0 (`hagridctl`, rustc 1.91.1), sequoia-openpgp **2.0.0**, Sqlite backend — **parses ID 35** (see K1/K2 Hagrid note) |
| Docker | 27.2.1 |

Test material (from `../sequoia/e2-export/`, produced by go-crypto in E2/E2'):
- `bob-genuine.pub.asc` — Bob, **v4** Ed25519 primary `A744…00AF` + ID-35 subkey `47F5…B9FD` (keyid `E38387DDA784B9FD`), UID `Bob <bob@example.org>`.
- `forged-update.pub.asc` — same primary/UID, attacker's ID-35 subkey `019D…F370` (keyid `95CC8097ECCAF370`) bound by Bob's Ed25519 primary (A2).
- `mig-v4.pub.asc` — v4 migration cert: X25519 subkey **+** ID-35 subkey.
- `bob.sec.asc`, `attacker.sec.asc` — secret keys for the two ID-35 subkeys.

## Results table

Cells are short observed outcomes. "ID 35" = the ML-KEM-768+X25519 composite subkey.

| | **Hockeypuck 2.2.3** (HKP server) | **WKD** (nginx HTTPS, local) | **sq 1.5.0** (client) | **gpg 2.5.24** (client) |
|---|---|---|---|---|
| **K1** serve genuine PQ cert | **Hockeypuck: accepts upload, strips ID 35.** `/pks/add`→HTTP 200 `inserted`; served cert has primary+UID only; mig-v4 keeps X25519 but **loses ID 35**. Logs: `unsupported feature: public key type: 35` / `signature out of context`. **Hagrid: accepts and stores ID 35** (sequoia 2.0.0 parses it) — full+published cert keep the subkey | serves raw bytes → **ID 35 preserved** | — | — |
| **K2** merge forged subkey (no verification) | **Hockeypuck: forged update ignored** (`"ignored"`): after both ID-35 subkeys are stripped, the "update" equals the stored cert, so nothing merges — *blocked only incidentally (parser), not by any check*. **Hagrid: forged subkey is merged with no verification** — after importing genuine then forged, both ID-35 subkeys (genuine `E38387DDA784B9FD` + attacker `95CC8097ECCAF370`) appear in the stored **full AND published (served) cert**; `cert_identifiers` indexes both; Hagrid's e-mail check only governs which UIDs publish | domain operator just drops the file in place → **no verification at all**; forged cert served verbatim | — | — |
| **K3** client network refresh | — | — | fetch via `hkp://` → **gets stripped cert (no ID 35)**, store unauthenticated; via WKD → **gets full/forged cert incl. ID 35** | **infeasible: no `dirmngr`** in the 2.5.24 build → `error … No dirmngr` for both `--recv-keys` and `--locate-external-keys wkd`. (Same merge/selection code path shown via `--import` in `../RESULTS.md` G5/G7e) |
| **K4** stripping (A5) | **Hockeypuck is a de-facto PQ stripper**: first-contact clients get a classical-only cert | a stripped file can be served to first-contact clients | **refresh is merge-only (union)**: a client already holding the full cert *keeps* ID 35 after refreshing from the stripping server (`"1 certificate unchanged"`) | (merge-only by OpenPGP semantics; network path n/a, see K3) |
| **K5** WKD fetch over HTTPS | — | works **only because the private CA was installed** in the client store (WebPKI dependence) | `sq network wkd search bob@example.org` → fetches **forged** cert (both ID-35 subkeys), encrypt emits **2 ML-KEM PKESKs**, **attacker decrypts `secret-msg`** (so does Bob) | infeasible (no dirmngr) |
| **K6** third-party trust covers subkeys? | — | — | Carol (`sq pki vouch add` + `sq pki link authorize --depth 1`) authenticates Bob's UID `[✓]`; **after merging the forged subkey the UID still `[✓]`**, encrypt to `--for-email` emits PKESKs to **both** subkeys, **attacker decrypts**. Trust is per-UID, not per-subkey | Carol `--quick-lsign-key` + ownertrust `6` (full) → Bob UID validity `f`; **after merge the forged subkey `95CC…F370` is also validity `f`**; gpg selects it as the (newest) encryption subkey. Trust does not gate subkey bindings |

## What this shows

1. **Hockeypuck cannot distribute RFC 9980 PQ keys at all.** Its OpenPGP parser does not know
   public-key type 35, so it silently drops ID-35 subkeys on ingest (`unsupported feature: public
   key type: 35`) and serves a classical-only certificate. This has two consequences:
   - *(blocks the A2 merge here, incidentally)* the forged ID-35 update cannot be merged, because
     once both ID-35 subkeys are stripped the update is byte-identical to the stored cert and is
     `ignored` — not because any binding was verified.
   - *(amounts to automatic A5 stripping)* every first-contact client fetching Bob from Hockeypuck
     receives a cert with **no PQ subkey** and silently falls back to classical.

2. **No distribution channel verifies subkey bindings.** A keyserver that *does* parse ID 35 merges
   the forged subkey with no check — shown live on **Hagrid** (sequoia-openpgp 2.0.0), which stores
   the attacker's ID-35 subkey in the very cert it serves. The subkey carries a self-signature by
   Bob's primary, and after Q-day the attacker owns that primary (A2). WKD, also demonstrated
   end-to-end here, has *no* verification step whatsoever — it is
   just an HTTPS file the domain operator controls — so the forged cert is fetched, merged, and
   **both the attacker and Bob decrypt** the message. HKP/WKD security therefore reduces to
   (a) whoever controls the domain's TLS certificate (WebPKI — the fetch worked only after the
   private CA was trusted) and (b) the strength of the primary key's signature, which is exactly the
   assumption A2 breaks.

3. **Refresh is merge-only (union), which bounds A5.** A client that already stores the full PQ cert
   keeps the ID-35 subkey even when it refreshes from a server serving a stripped copy. Stripping at
   the keyserver/WKD host therefore only harms *first contact*; it cannot remove a PQ subkey a peer
   already has. (OpenPGP merge is additive; `sq` confirmed "unchanged" with the subkey retained.)

4. **Third-party trust does not cover subkey bindings.** Both the Sequoia web of trust
   (`sq pki vouch`/`link`) and GnuPG's ownertrust + key-signing authenticate the *UID↔primary*
   binding only. Subkeys are bound by the primary's own self-signature, so a forged ID-35 subkey
   inherits the UID's authenticated/valid status automatically. In both tools the cert stays
   authenticated/`full` after the forged subkey is merged and the forged subkey is used for
   encryption. Note additionally that a post-Q-day attacker who broke Bob's primary could equally
   forge the certifier's Ed25519 certification itself — third-party trust rests on the same
   classical signatures A2 breaks.

## Observed vs. not tested

**Observed (ran here):** K1 (Hockeypuck ingest + serve over HKP; Hagrid built from source stores ID
35), K2 (Hockeypuck ignore-after-strip; **Hagrid merges the forged subkey, no verification**),
K3 (sq HKP + WKD fetch/merge), K4 (Hockeypuck stripping + sq merge-only refresh), K5 (sq WKD fetch
of forged cert over local HTTPS, encrypt, attacker decrypt), K6 (sq and gpg third-party trust +
forged-subkey merge).

**Not tested / infeasible (with reason):**
- **gpg over the network (K3, K5):** the GnuPG 2.5.24 build in this study has **no `dirmngr`**
  (`build.sh` uses `--disable-ldap` and does not build dirmngr), so `--recv-keys`,
  `--refresh-keys`, and `--locate-external-keys`/`--auto-key-locate wkd` all fail with
  `No dirmngr`. The *merge and subkey-selection* behaviour over an import is already recorded in
  `../RESULTS.md` (G5, G7e) and is the same code gpg runs on a fetched key; only the transport was
  not exercised.
- **Hagrid full web server + HKP/VKS network round-trip:** only `hagridctl` (the DB ingest path,
  same `merge()` code as the web upload) was run, not the Rocket web front-end or an over-the-wire
  HKP/VKS fetch. The merge/verification behaviour (K1/K2) is what this exercises and is observed.
- **gpg WKD decryption of the forged message:** not run; even if fetched, go-crypto's v4 ID-35
  packets trigger the known gpg interop bug (v6 PKESK algo 0) documented in `../RESULTS.md` X, so
  only selection/validity would be observable, which K6 already shows.

## Hagrid note (keys.openpgp.org software) — OBSERVED (built and run)

Hagrid v2.1.0 was built from source (`build-hagrid.sh`: rustc 1.91.1, `cargo build --release -p
hagridctl`; needs `libsqlite3-dev`) and run via its `hagridctl import` tool against a fresh Sqlite
DB (`run-hagrid-test.sh`). Hagrid is Sequoia-based (`sequoia-openpgp 2.0.0`), so unlike Hockeypuck it
**does** parse ID-35 keys.

Observed: importing `bob-genuine` then `forged-update` leaves Bob's cert with **both ID-35 subkeys**
(genuine `E38387DDA784B9FD`/`47F5…B9FD` + attacker `95CC8097ECCAF370`/`019D…F370`) in **both** the
`full` column and the `published` column (the copy served to clients), and `cert_identifiers` indexes
both subkey key-IDs; `bob@example.org` is published. So **Hagrid merges the attacker's forged ID-35
subkey into Bob's certificate with no verification of the subkey binding.**

This matches the source trust model in `database/src/lib.rs::merge`:
- the uploaded cert is combined with the stored one via `Cert::merge_public` — an **additive union**
  with no per-subkey verification;
- e-mail verification only governs which **UIDs** become *published* (`tpk_filter_alive_emails`
  keeps only verified-e-mail UIDs); **all subkeys are retained** regardless.

The subkey binding is a self-signature by Bob's primary, which a post-Q-day attacker controls (A2);
Hagrid's "verification" never touches subkey bindings.

Two incidental implementation notes from the run: (i) `hagridctl` imports keys with
`sequoia_openpgp::PacketParser` and only flushes a cert when the *next* primary-key packet appears,
so the **last cert in a keyring file is silently dropped** — the test used a concatenated binary
keyring `genuine ‖ forged ‖ dummy` so both real certs flush; (ii) `hagridctl` auto-publishes e-mails
(the web upload flow would instead require an e-mail-verification click, which only affects UID
publication, not the subkey merge above).

## Reproduce

Scripts in this directory (each is self-contained; needs docker, the `pqopenpgp-seq-runtime` /
`pqopenpgp-gnupg-runtime` images and the sq binary from `../sequoia`, and the certs in
`../sequoia/e2-export`):
- `run-k1-k4-hockeypuck.sh` — Postgres + Hockeypuck, uploads, HKP serve/refresh, merge-only check.
- `run-k5-wkd.sh` — builds the forged WKD, serves it over local HTTPS (nginx + private CA in `tls/`),
  sq fetch + encrypt + attacker decrypt.
- `run-k6-trust.sh` — sq `pki vouch`/`link` and gpg `lsign`/ownertrust, then forged-subkey merge.
- `build-hagrid.sh` — builds `hagridctl` (rustc 1.91.1; needs `libsqlite3-dev`); source in `hagrid-src/`.
- `run-hagrid-test.sh` — imports genuine+forged into a Hagrid Sqlite DB and inspects stored certs.

Private CA / TLS cert for WKD were made with:
```
openssl req -x509 -newkey rsa:2048 -nodes -keyout tls/ca.key -out tls/ca.crt -subj "/CN=keydist-local-CA" -days 3650
openssl req -newkey rsa:2048 -nodes -keyout tls/srv.key -out tls/srv.csr -subj "/CN=openpgpkey.example.org"
openssl x509 -req -in tls/srv.csr -CA tls/ca.crt -CAkey tls/ca.key -CAcreateserial -out tls/srv.crt -days 3650 \
  -extfile tls/san.ext   # subjectAltName=DNS:openpgpkey.example.org,DNS:example.org
```
Config: `hockeypuck/etc/hockeypuck.conf` (postgres-jsonb backend), `tls/nginx.conf` (HTTPS WKD).
Evidence: `fetched/` (stripped certs from HKP), `evidence-hockeypuck-warnings.log`.
