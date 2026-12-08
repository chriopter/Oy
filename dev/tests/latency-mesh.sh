#!/usr/bin/env bash
# The hub tests with the live mesh's round trips (server/tests/latency.rs), in a user and network namespace of their
# own (no root needed): a bridge 10.9.0.0/24 the test client sits on; each hub the tests start gets a network namespace
# of its own linked to it (hub-1 Europe 10.9.0.1, hub-14 Asia .4, hub-15 America .5), each link delayed by tc
# netem (eu-as 245 ms, eu-am 100 ms, as-am 150 ms round trip). Builds first, outside (the namespace has no
# network).
#
#   dev/tests/latency-mesh.sh                      # every test of latency.rs
#   dev/tests/latency-mesh.sh three_voters         # one of them
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo test -p oy-hub --test latency --locked --no-run
# A PID namespace too: whatever ends the run (a failed test, a signal to cargo or to this script), every hub it started
# goes with it. Its init is the inner bash, kept so by `exit "$?"` after cargo (as the last command bash would exec
# cargo, and an init takes no SIGTERM from outside); once cargo test ends, bash ends and the kernel kills what is left
# in the namespace. unshare (--fork) ignores SIGTERM: a signal to this script becomes a SIGKILL to it, and
# --kill-child then kills the namespace's init. 8 Dec: hubs of a killed run outlived it for an hour, holding the build
# slot locks they had inherited.
unshare --user --map-root-user --net --pid --fork --kill-child --mount-proc bash -euo pipefail -c '
ip link set lo up
ip link add br0 type bridge
ip addr add 10.9.0.254/24 dev br0
ip link set br0 up
OY_NETEM=1 cargo test -p oy-hub --test latency --locked --offline -- --nocapture --test-threads 1 "$@"
exit "$?"
' latency-mesh "$@" &
run=$!
trap 'kill -KILL "$run" 2>/dev/null; wait "$run" || true; exit 143' TERM INT HUP
wait "$run"
