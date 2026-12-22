#!/bin/sh
set -eu

case "${TRACE_PROFILE:-district}" in
  district) replicas=1 ;;
  state) replicas=3 ;;
  *) echo "Invalid profile" >&2; exit 1 ;;
esac

NATS_URL="nats://nats_admin:${NATS_ADMIN_PASSWORD}@nats:4222"

ensure_stream() {
  STREAM_NAME="$1"
  SUBJECT="$2"
  if nats --server="$NATS_URL" stream info "$STREAM_NAME" >/dev/null 2>&1; then
    actual=$(nats --server="$NATS_URL" stream info "$STREAM_NAME" --json | jq -er .config.num_replicas)
    [ "$actual" = "$replicas" ] || { echo "Replica mismatch for $STREAM_NAME" >&2; exit 1; }
  else
    nats --server="$NATS_URL" stream add "$STREAM_NAME" \
      --subjects="$SUBJECT" \
      --storage=file \
      --retention=limits \
      --discard=old \
      --max-msgs=-1 \
      --max-bytes=-1 \
      --max-age=7d \
      --max-msg-size=-1 \
      --dupe-window=2m \
      --replicas="$replicas" \
      --no-allow-rollup \
      --no-deny-delete \
      --no-deny-purge \
      --defaults
    echo "Created stream $STREAM_NAME ($SUBJECT)."
  fi
}

ensure_stream "COLLECT_REQUEST" "collect.request"
ensure_stream "COLLECT_RESULT" "collect.result"
ensure_stream "ENRICH_REQUEST" "enrich.request"
ensure_stream "ENRICH_RESULT" "enrich.result"

echo "All TRACE JetStream streams initialized."
