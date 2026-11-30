#!/usr/bin/env bash
# run.sh makes the BOLT11, recovery and macaroon vectors again.
#
# Usage: scripts/vectors/run.sh <output directory>
#
# It writes to that directory, not over the files the tests read, so you can
# compare the two. Everything is the same on every run except the two
# third-party macaroons, whose nonces are random. It uses only modules that
# are already in the Go module cache, and downloads nothing: if one is
# missing, the build fails. No test runs this script.
set -euo pipefail

if [ $# -ne 1 ]; then
	echo "usage: scripts/vectors/run.sh <output directory>" >&2
	exit 2
fi
mkdir -p "$1"
output=$(cd "$1" && pwd)

cd "$(dirname "$0")"
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly

go run ./bolt11 "$output"
go run ./macaroon "$output"
