#!/usr/bin/env bash
# IRF (RFC 9580 sec. 5.2.3.36) / surreptitious-forwarding (A4) test across the PQ-capable engines. One command.
# Needs the artefacts of the earlier rounds: ../sequoia/sq/bin/sq (sequoia/run.sh), ../gnupg25/prefix (gnupg25/run.sh),
# ../rnp/prefix (rnp/run.sh), ../openpgpjs/pqc-src/dist (openpgpjs/run.sh), ../gopenpgp/gocache (gopenpgp/run.sh).
# Exchange directory: ./x (keys, inner signed messages "<kind>_<signer>.inner", forwarded messages x/fwd/).
#   kind: irf   = A signed-and-encrypted to B, B removed only the outer encryption layer (signature unchanged)
#         noirf = A's sign-only message (no encryption)
#         eng   = engine's own sign+encrypt to B, unwrapped by B (IRF present or not, as the engine emits it)
# Forwarder tooling (the attacker B may use any tool): go-crypto packet API (irf/go, "forward" mode) for C-sq/C-rnp,
# gpg --no-literal for C-gpg (go-crypto is not used on gpg's v5 subkeys), openpgp.js Message.encrypt for C-js.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"; S="$D/.."
rm -rf "$D/x"; mkdir -p "$D/x/fwd" "$D/x/sec"; chmod -R 777 "$D/x"
SQ=(docker run --rm -v "$S/sequoia/sq/bin":/sqbin:ro -v "$D/steps":/steps:ro -v "$D/x":/x pqopenpgp-seq-runtime bash /steps/sq.sh)
RNP=(docker run --rm -v "$S/rnp":/w:ro -v "$D/steps":/steps:ro -v "$D/x":/x pqopenpgp-rnp-build bash /steps/rnp.sh)
GPG=(docker run --rm -v "$S/gnupg25":/work:ro -v "$D/steps":/steps:ro -v "$D/x":/x pqopenpgp-gnupg-runtime bash /steps/gpg.sh)
echo "######## 1. signers: keys, (a) default IRF emission, inner messages"
"${SQ[@]}" keys; "${RNP[@]}" keys; "${SQ[@]}" unwrap-rnp; "${GPG[@]}" keys; "$D/go/run-go.sh" export
echo; echo "######## 2. go-crypto v1.5.2: native A->B->C test, then foreign inner messages read by go-crypto"
"$D/go/run-go.sh"
echo; echo "######## 3. forwarding of every inner message to every receiver C"
"$D/go/run-go.sh" forward; "${GPG[@]}" rewrap
echo; echo "######## 4. receivers verify"
"${SQ[@]}" verify; "${RNP[@]}" verify; "${GPG[@]}" verify
echo; echo "######## 5. OpenPGP.js pqc branch (native test + classical-signer inner messages from sq and go-crypto)"
docker run --rm -v "$S/openpgpjs/pqc-src":/src:ro -v "$D/steps/openpgpjs-irf.mjs":/work/h.mjs:ro -v "$D/x":/x:ro -w /work node:22 node /work/h.mjs
