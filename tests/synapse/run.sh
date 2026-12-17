#!/bin/sh
# Runs matrix-sdk against a real Synapse: starts the server with
# synapse.sh, registers two users for this run, builds the driver,
# driver.zig, and runs it, which prints a line for each step. Exits 1
# when a step fails.
#
#   sh tests/synapse/run.sh
#
# The users are sdk-alice-RUN and sdk-bob-RUN, new for each run, so that
# no run meets the rooms and devices of another. Other lanes use the same
# server at the same time, so this script never stops or resets it. The
# stores of the devices the driver makes go in a directory that is
# deleted after. The driver signs out each device it made as each part
# ends, and the script then deletes the devices of every sdk- user that
# no request used for ten minutes, which a run that stopped short left.
#
# OPTIMIZE names the build mode of the driver, ReleaseSafe by default,
# in which a passphrase's 500,000 rounds of PBKDF2 take a second and not
# nine.
set -eu
cd "$(dirname "$0")/../.."
synapse=tests/synapse/synapse.sh
# For this server alone, which only this machine reaches.
password='sdk synapse password'
run=$(date +%s)-$$

sh "$synapse" start
sh "$synapse" register "sdk-alice-$run" "$password"
sh "$synapse" register "sdk-bob-$run" "$password"
zig build synapse -Doptimize="${OPTIMIZE:-ReleaseSafe}"

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
status=0
./zig-out/bin/matrix-synapse-driver "$(sh "$synapse" url)" \
    "@sdk-alice-$run:localhost" "@sdk-bob-$run:localhost" "$password" "$dir" || status=$?
sh "$synapse" prune 10 sdk-
exit "$status"
