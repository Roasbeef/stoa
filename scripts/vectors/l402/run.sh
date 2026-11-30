#!/usr/bin/env bash
# run.sh makes the L402 vectors again.
#
# Usage: scripts/vectors/l402/run.sh <output directory>
#
# It writes to that directory, not over the files the tests read, so you can
# compare the two. The output is the same on every run. It uses only modules
# that are already in the Go module cache, and downloads nothing: if one is
# missing, the build fails. No test runs this script.
#
# This program has its own module, because Aperture needs other versions of
# lnd and btcd than the programs in the directory above.
set -euo pipefail

if [ $# -ne 1 ]; then
	echo "usage: scripts/vectors/l402/run.sh <output directory>" >&2
	exit 2
fi
mkdir -p "$1"
output=$(cd "$1" && pwd)

cd "$(dirname "$0")"
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly

go run . "$output"
