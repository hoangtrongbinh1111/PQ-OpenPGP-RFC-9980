#!/bin/sh
# Usage: queue.sh MODE JOBS TIMEOUT QUEUEFILE  -- like batch.sh, but takes the
# proof order from QUEUEFILE (whitespace separated); run-one.sh skips done ones.
W=$(cd "$(dirname "$0")/.." && pwd); cd "$W"
tr ' ' '\n' < "$4" | grep . | xargs -P $2 -I{} scripts/run-one.sh $1 {} $3
