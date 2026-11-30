#!/usr/bin/env bash
# lint.sh runs Stoa's own lint over the Gleam sources and manifests.
#
# Usage: scripts/lint.sh [options] [path...]   (default: every package)
#
# packages/lint/CLAUDE.md says what each rule is for. R0, R1, R2, R4, R6, R7,
# R10, R11, R13 to R16, R19 and R21 to R23 fail the build, and the rest warn.
# finding.error_by_default holds that list and the reason for each rule. To
# make another rule fail one run:
#
#   scripts/lint.sh --error=R5
#
# The linter's last line is `# <errors> <warnings>`, and this script reads
# it. A missing or malformed last line is a failure, because it means that
# the linter did not finish.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(pwd)

# The linter runs in packages/lint, so every path it gets is relative to
# that directory. It finds a package by splitting the path at `/src/`, and
# an absolute path can already contain one, as a checkout under
# ~/gocode/src does. That made the linter look for the wrong gleam.toml.
up=../..

paths=()
options=()
for argument in "$@"; do
	case $argument in
	-*) options+=("$argument") ;;
	*)
		relative=${argument#"$root/"}
		relative=${relative#./}
		case $relative in
		/* | ../* | */../*)
			echo "lint FAILED: $argument is outside this repository"
			exit 1
			;;
		esac
		if [ ! -e "$relative" ]; then
			echo "lint FAILED: $argument does not exist"
			exit 1
		fi
		paths+=("$up/${relative%/}")
		;;
	esac
done

# A full run passes every source directory, and every manifest in the
# repository. The manifests include those of packages with no src/ and any
# outside packages/, which R23 refuses.
if [ ${#paths[@]} -eq 0 ]; then
	for directory in packages/*/src; do
		[ -d "$directory" ] && paths+=("$up/$directory")
	done
	while IFS= read -r manifest; do
		paths+=("$up/${manifest#./}")
	done < <(find . \( -name build -o -name .git -o -name .worktrees \) -prune \
		-o -name gleam.toml -print | sort)
fi

# R19 reads tests, so a run over a package's src/ also includes its test/.
# The other rules stay on src/ (see lint/cli). R23 reads a whole package
# whichever paths are given.
for path in "${paths[@]}"; do
	case $path in
	*/src)
		sibling="${path%/src}/test"
		if [ -d "${sibling#"$up/"}" ]; then
			case " ${paths[*]} " in
			*" $sibling "*) ;;
			*) paths+=("$sibling") ;;
			esac
		fi
		;;
	esac
done

output=$(cd packages/lint && gleam run -m lint/cli -- \
	${options[@]+"${options[@]}"} "${paths[@]}")
printf '%s\n' "$output"

tail=${output##*$'\n'}
if [[ ! $tail =~ ^#\ ([0-9]+)\ ([0-9]+)$ ]]; then
	echo "lint FAILED: the linter did not print its summary line"
	exit 1
fi
errors=${BASH_REMATCH[1]}

if [ "$errors" -gt 0 ]; then
	echo "lint FAILED: $errors error(s)"
	exit 1
fi
