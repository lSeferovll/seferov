#!/bin/sh
# infra/cluster-init.sh — NOT EXECUTED (no Docker available in the
# environment that wrote it). Implements the architecture doc's explicit
# requirement: "Sadəcə sleep 2 qadağandır" — readiness is polled via real
# PING / CLUSTER INFO checks, not a fixed sleep.
set -eu

NODES="redis-1:6379 redis-2:6379 redis-3:6379 redis-4:6379 redis-5:6379 redis-6:6379"
MAX_WAIT_SECONDS=60

wait_for_ping() {
  node="$1"
  host="${node%%:*}"
  port="${node##*:}"
  elapsed=0
  while [ "$elapsed" -lt "$MAX_WAIT_SECONDS" ]; do
    if redis-cli -h "$host" -p "$port" PING 2>/dev/null | grep -q PONG; then
      echo "ready: $node"
      return 0
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done
  echo "FAILED: $node never responded to PING within ${MAX_WAIT_SECONDS}s" >&2
  return 1
}

echo "Waiting for deterministic readiness (PING) on all nodes..."
for n in $NODES; do
  wait_for_ping "$n"
done

echo "Creating cluster..."
CLUSTER_HOSTS=""
for n in $NODES; do
  host="${n%%:*}"
  port="${n##*:}"
  ip=$(getent hosts "$host" | awk '{print $1}')
  CLUSTER_HOSTS="$CLUSTER_HOSTS $ip:$port"
done

# --cluster-yes avoids an interactive prompt; replicas assigned 1:1 to the
# first 3 primaries per the architecture doc's 3-primary/3-replica topology.
redis-cli --cluster create $CLUSTER_HOSTS --cluster-replicas 1 --cluster-yes

echo "Verifying cluster_state:ok on every node (not just the seed node)..."
for n in $NODES; do
  host="${n%%:*}"
  port="${n##*:}"
  state=$(redis-cli -h "$host" -p "$port" CLUSTER INFO | grep cluster_state | tr -d '\r')
  echo "$n -> $state"
  case "$state" in
    cluster_state:ok) ;;
    *)
      echo "FAILED: $n reports $state, not cluster_state:ok" >&2
      exit 1
      ;;
  esac
done

echo "Cluster ready. This script has NOT been run against real Docker in this session — verify the above actually happens before trusting it."
