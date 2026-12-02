#!/bin/bash
set -euo pipefail

if [[ "$#" -ne 1 ]]; then
  echo "Usage: $0 <pkg-or-dmg>" >&2
  exit 2
fi

# Ticket lookup via CloudKit fails transiently; retry stapling without resubmitting.
for attempt in 1 2 3 4 5; do
  if xcrun stapler staple "$1"; then
    break
  fi
  if (( attempt == 5 )); then
    echo "Stapling failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * 15))
done
xcrun stapler validate "$1"
