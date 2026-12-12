#!/bin/sh
# Fetch the tools used in the paper into cs2026/tools/.
#  - IPSG (https://github.com/duongtd23/IPSG-tool), commit 7881ed8, with CafeInMaude inside.
#  - IPSG-tool-d1: the same commit with multi-lemma search on (depthTryUseLm = 1),
#    used only by review/multilemma-bug/ and the historical runs in verify-all.sh.
#  - Maude 3.5.1: download from https://github.com/maude-lang/Maude/releases (tag Maude3.5.1)
#    and put the executable at tools/maude/maude (with its prelude files next to it).
set -e
cd "$(dirname "$0")"
[ -d IPSG-tool ] || { git clone https://github.com/duongtd23/IPSG-tool.git IPSG-tool && git -C IPSG-tool checkout 7881ed8; }
[ -d IPSG-tool-d1 ] || { cp -r IPSG-tool IPSG-tool-d1 && sed -i 's/eq depthTryUseLm = 0 \./eq depthTryUseLm = 1 ./' IPSG-tool-d1/ipsg_utils.maude; }
[ -x maude/maude ] || echo "Now install Maude 3.5.1 as tools/maude/maude (see the comment above)."
