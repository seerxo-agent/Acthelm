#!/bin/bash
set -euo pipefail

test "$(cat /proc/1/comm)" = systemd

OUT="$1"
BASE="$2"
SHA="$3"
IMAGE="$4"

DIR="$(mktemp -d /var/lib/acthelm-cutover-rehearsal-XXXXXX)"

install -m 0600 "$OUT/fixture.pack" "$DIR/fixture.pack"
install -m 0600 "$OUT/rehearsal.py" "$DIR/rehearsal.py"

echo "REHEARSAL DIRECTORY: $DIR"

python3 -u -B "$DIR/rehearsal.py" \
  "$DIR" "$BASE" "$SHA" "$IMAGE"
