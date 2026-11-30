#!/bin/sh
# doc_check.sh checks the documentation that goes with each package.
#
# Every check here except staleness fails the build:
#
#   1. coverage   Every directory in packages/ has a gleam.toml, a CLAUDE.md
#                 and an AGENTS.md. The root has the last two.
#   2. mirror     Each AGENTS.md is the same, byte for byte, as the
#                 CLAUDE.md beside it.
#   3. staleness  A package's src/ has a newer last commit than its
#                 CLAUDE.md. This only warns, because some changes to the
#                 source need no change to the text.
#   4. citations  A place in docs/ written as `file.gleam:431` names one
#                 file, which has that line, and the name in backticks
#                 before it is near that line.
#
# A citation's file can be a full path or just the end of one. If it matches
# more than one file, the check reports it and does not guess.
# The name must be within DOC_CHECK_CITE_WINDOW lines. A citation with no
# name beside it is only checked for its file and line.
#
# A citation fails the build only when it is in backticks and the script
# can prove that it is wrong: there is no such file, more than one, no such
# line, or the name is somewhere else in the file. If the name is nowhere in
# the file, the script only warns. That can be a deleted function, or a word
# in backticks that was never in the code. A citation without backticks can
# be an example, so it only warns too.
#
# Staleness uses each path's last commit, because git does not keep file
# times. A path with no commit is skipped. Nothing here builds anything.
set -eu

cd "$(dirname "$0")/.."

errors=0
warnings=0

# Last commit time (unix seconds) for a path; empty when git cannot say.
committed_at() {
	git log -1 --format=%ct -- "$1" 2>/dev/null || true
}

# Check that a directory's AGENTS.md is the same as its CLAUDE.md.
check_docs() {
	name=$1
	dir=$2
	if [ ! -f "$dir/CLAUDE.md" ]; then
		printf 'ERROR    %-12s missing CLAUDE.md\n' "$name"
		errors=$((errors + 1))
		return
	fi
	if [ ! -f "$dir/AGENTS.md" ]; then
		printf 'ERROR    %-12s missing AGENTS.md (cp CLAUDE.md AGENTS.md)\n' "$name"
		errors=$((errors + 1))
	elif ! cmp -s "$dir/CLAUDE.md" "$dir/AGENTS.md"; then
		printf 'ERROR    %-12s AGENTS.md differs from CLAUDE.md\n' "$name"
		errors=$((errors + 1))
	fi
}

check_docs '(root)' .

packages=0
for dir in packages/*; do
	[ -d "$dir" ] || continue
	pkg=${dir#packages/}
	packages=$((packages + 1))

	# The Makefile finds packages by their gleam.toml, so it would skip a
	# directory without one.
	if [ ! -f "$dir/gleam.toml" ]; then
		printf 'ERROR    %-12s missing gleam.toml, so make would skip it\n' "$pkg"
		errors=$((errors + 1))
	fi

	before=$errors
	check_docs "$pkg" "$dir"
	[ "$errors" -eq "$before" ] || continue

	src_at=$(committed_at "$dir/src")
	doc_at=$(committed_at "$dir/CLAUDE.md")
	if [ -n "$src_at" ] && [ -n "$doc_at" ] && [ "$src_at" -gt "$doc_at" ]; then
		printf 'WARNING  %-12s source committed after CLAUDE.md\n' "$pkg"
		warnings=$((warnings + 1))
	else
		printf 'ok       %-12s\n' "$pkg"
	fi
done

if [ "$packages" -eq 0 ]; then
	printf 'ERROR    %-12s no packages found\n' packages
	errors=$((errors + 1))
fi

# ---------------------------------------------------------------------
# 4. citations
# ---------------------------------------------------------------------
#
# Two inputs on one stream: "I <path>" for every file citations may
# resolve against, "D <path>" for every doc to scan. Dot-directories
# (worktrees, .git) and build/ are pruned — a vendored copy of our own
# sources would make every bare filename ambiguous.

cite_window=${DOC_CHECK_CITE_WINDOW:-5}
cite_limit=${DOC_CHECK_CITE_LIMIT:-10}

cite_out=$({
	find . -path './.*' -prune -o -name build -prune -o -type f \
		\( -name '*.gleam' -o -name '*.erl' -o -name '*.go' \
		-o -name '*.py' -o -name '*.toml' -o -name '*.md' \
		-o -name '*.sh' \) -print | sed 's|^\./|I |'
	find docs -type f -name '*.md' -print 2>/dev/null | sort | sed 's|^|D |'
} | awk -v win="$cite_window" -v limit="$cite_limit" '
BEGIN {
	CITE = "[A-Za-z0-9_./@-]*[A-Za-z0-9_]\\.(gleam|go|erl|py|toml|md|sh):[0-9]+"
	IDENT = "[A-Za-z_][A-Za-z0-9_]*"
	# Keywords name no construct, so they prove nothing about a line.
	n = split("pub fn let use case const type opaque import todo panic " \
		"func var return package chan defer struct interface", word, " ")
	for (i = 1; i <= n; i++) keyword[word[i]] = 1
}
{
	path = substr($0, 3)
	if (substr($0, 1, 1) == "I") {
		n = split(path, part, "/")
		byname[part[n]] = byname[part[n]] path "\n"
	} else {
		docs[++ndocs] = path
	}
}
# The one file whose path ends in the cited one: "" none, "?" several.
function resolve(cited,   n, part, k, cand, i, hits, hit) {
	n = split(cited, part, "/")
	if (byname[part[n]] == "") return ""
	k = split(byname[part[n]], cand, "\n")
	hits = 0
	for (i = 1; i <= k; i++) {
		if (cand[i] == "") continue
		if (cand[i] == cited ||
		    substr(cand[i], length(cand[i]) - length(cited)) == "/" cited) {
			hits++
			hit = cand[i]
		}
	}
	if (hits == 0) return ""
	if (hits > 1) return "?"
	return hit
}
function load(f,   i, line) {
	if (f in nlines) return
	i = 0
	while ((getline line < f) > 0) src[f, ++i] = line
	close(f)
	nlines[f] = i
}
# Identifiers in one backticked span: paths and citations are not
# symbols, and a module qualifier is dropped (`api.prompt` -> prompt).
function symbols(span, out,   tok, after, n) {
	n = 0
	if (span == "" || index(span, "/") > 0 || match(span, CITE)) return 0
	while (match(span, IDENT)) {
		tok = substr(span, RSTART, RLENGTH)
		after = substr(span, RSTART + RLENGTH, 1)
		span = substr(span, RSTART + RLENGTH)
		if (after == "." || length(tok) < 3 || tok in keyword) continue
		out[++n] = tok
	}
	return n
}
# Docs also write the symbol just after the citation, parenthesised:
# `storage/memory.gleam:554` (`take_limit`). Only that exact shape — an
# unanchored look-ahead picks up the next English word instead.
function paren_span(s) {
	if (!match(s, /^`?[ ]*\(`[^`]*`\)/)) return ""
	s = substr(s, RSTART, RLENGTH)
	sub(/^`?[ ]*\(`/, "", s)
	sub(/`\)$/, "", s)
	return s
}
# Contents of the last backticked span in s (the one nearest the citation).
function nearest_span(s,   best) {
	best = ""
	while (match(s, /`[^`]*`/)) {
		best = substr(s, RSTART + 1, RLENGTH - 2)
		s = substr(s, RSTART + RLENGTH)
	}
	return best
}
# Is the citation inside a code span? Odd backtick count before it.
function backticked(before,   copy) {
	copy = before
	return gsub(/`/, "&", copy) % 2
}
# First line in [a,b] holding sym as a whole word, else 0.
function seek(f, a, b, sym,   i, re) {
	re = "(^|[^A-Za-z0-9_])" sym "([^A-Za-z0-9_]|$)"
	if (a < 1) a = 1
	if (b > nlines[f]) b = nlines[f]
	for (i = a; i <= b; i++) if (src[f, i] ~ re) return i
	return 0
}
# Where sym sits closest to the cited span — the line to cite instead.
function nearest(f, a, b, sym,   i, d, best, dist) {
	best = 0
	dist = nlines[f] + 1
	for (i = 1; i <= nlines[f]; i++) {
		if (!seek(f, i, i, sym)) continue
		d = i < a ? a - i : (i > b ? i - b : 0)
		if (d < dist) { dist = d; best = i }
	}
	return best
}
# Buffer one finding at its tier. Errors are never elided; warnings are
# tallied by the reason they are not gated, so the census says why.
function report(sev, msg) {
	nfind++
	fsev[nfind] = sev
	fmsg[nfind] = msg
	if (sev == "E") {
		nerr++
		return
	}
	nwarn++
	if (!ticked) w_bare++
	else w_absent++
}
END {
	for (d = 1; d <= ndocs; d++) {
		doc = docs[d]
		lineno = 0
		while ((getline line < doc) > 0) {
			lineno++
			rest = line
			while (match(rest, CITE)) {
				cite = substr(rest, RSTART, RLENGTH)
				before = substr(line, 1, length(line) - length(rest) + RSTART - 1)
				rest = substr(rest, RSTART + RLENGTH)
				total++
				ticked = backticked(before)
				if (ticked) backticks++
				# Decidable findings gate; the rest warn.
				hard = ticked ? "E" : "W"
				split(cite, part, ":")
				file = part[1]
				first = part[2] + 0
				last = first
				# Ranges: hyphen, en dash or em dash.
				if (match(rest, /^(-|–|—)[0-9]+/)) {
					span = substr(rest, RSTART, RLENGTH)
					sub(/^(-|–|—)/, "", span)
					if (span + 0 > last) last = span + 0
				}
				where = "%s:%d cites %s"
				f = resolve(file)
				if (f == "") {
					report(hard, sprintf(where " — no such file in the tree", doc, lineno, cite))
					continue
				}
				if (f == "?") {
					report(hard, sprintf(where " — several files match that name", doc, lineno, cite))
					continue
				}
				load(f)
				if (last > nlines[f]) {
					report(hard, sprintf(where " — %s has %d lines", doc, lineno, cite, f, nlines[f]))
					continue
				}
				resolved++
				nsym = symbols(nearest_span(before), sym)
				if (nsym == 0) nsym = symbols(paren_span(rest), sym)
				if (nsym == 0) { unchecked++; continue }
				checked++
				for (i = 1; i <= nsym; i++)
					if (seek(f, first - win, last + win, sym[i])) break
				if (i <= nsym) continue
				for (i = 1; i <= nsym; i++)
					if ((at = nearest(f, first, last, sym[i]))) break
				if (i <= nsym)
					report(hard, sprintf(where " — `%s` is at line %d", doc, lineno, cite, sym[i], at))
				else
					# Undecidable: a mis-attributed span looks exactly
					# like a symbol that has been deleted.
					report("W", sprintf(where " — `%s` is not in %s", doc, lineno, cite, sym[1], f))
				drifted++
			}
		}
		close(doc)
	}
	for (i = 1; i <= nfind; i++)
		if (fsev[i] == "E") print "E " fmsg[i]
	shown = 0
	for (i = 1; i <= nfind; i++) {
		if (fsev[i] != "W") continue
		if (limit > 0 && shown >= limit) continue
		shown++
		print "W " fmsg[i]
	}
	printf "S %d cited (%d backticked), %d resolve, %d symbol-checked (%d resolution-only), %d drifted\n",
		total, backticks, resolved, checked, unchecked, drifted
	printf "S %d error(s), %d warning(s): %d bare prose, %d symbol absent from file\n",
		nerr + 0, nwarn + 0, w_bare + 0, w_absent + 0
	if (limit > 0 && nwarn > shown)
		printf "S %d warning(s), %d shown — DOC_CHECK_CITE_LIMIT=0 lists every one\n",
			nwarn, shown
	printf "#%d %d\n", nerr + 0, nwarn + 0
}')

# Awk ends with the two finding counts; before it come the findings,
# each tagged with its tier, then the census.
nl='
'
cite_tail=${cite_out##*"$nl"}
cite_tail=${cite_tail#\#}
cite_errors=${cite_tail%% *}
cite_warnings=${cite_tail##* }
case "$cite_errors$cite_warnings" in
"" | *[!0-9]*)
	echo "doc-check FAILED: the citation check did not finish"
	exit 1
	;;
esac
cite_body=$(printf '%s\n' "$cite_out" | sed '$d')

echo
printf '%s\n' "$cite_body" |
	while IFS= read -r finding; do
		tag=${finding%% *}
		text=${finding#* }
		case $tag in
		E) printf 'ERROR    %-12s %s\n' citations "$text" ;;
		W) printf 'WARNING  %-12s %s\n' citations "$text" ;;
		S)
			if [ "$cite_errors" -eq 0 ] && [ "$cite_warnings" -eq 0 ]; then
				printf 'ok       %-12s %s\n' citations "$text"
			else
				printf '         %-12s %s\n' citations "$text"
			fi
			;;
		esac
	done
errors=$((errors + cite_errors))
warnings=$((warnings + cite_warnings))

echo
if [ "$errors" -gt 0 ]; then
	echo "doc-check FAILED: $errors error(s), $warnings warning(s)"
	exit 1
fi
echo "doc-check clean: 0 errors, $warnings warning(s)"
