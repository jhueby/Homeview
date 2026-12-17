#!/bin/sh
# every SECONDS STAMPFILE COMMAND...: run COMMAND now and then every SECONDS. The stamp survives restarts, so restarting the
# container doesn't trigger an extra run. A failed run is logged and waits for the next turn like any other.
set -u
period=$1 stamp=$2
shift 2
trap 'exit 0' TERM INT
while :; do
  last=$(cat "$stamp" 2>/dev/null || echo 0)
  wait=$((last + period - $(date +%s)))
  if [ "$wait" -gt 0 ]; then
    sleep "$wait" &
    wait $!
  fi
  date +%s > "$stamp"
  "$@" || echo "$1 exited with $?" >&2
done
