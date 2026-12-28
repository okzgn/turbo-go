#!/bin/bash
# Runs a command of the CI that checks something and, if it fails, says what failed in an annotation of the run too:
# the job and the tests (or what else failed) in its title, and why under it. Anyone can read it, in the page of the run
# or through GitHub's API, and the log of a job can only be read with a session of GitHub. The output and the exit code
# are the command's.
#
# Usage: bash .github/annotate.sh <command...>   (for example: bash .github/annotate.sh go test ./...)
#
# It knows how go test, cargo, the scripts of deploy/, govulncheck and gosec say that something fails; of anything else,
# it gives the last lines. It has to work with the bash (3.2) and the awk of macOS too, which aren't those of Linux.
set -u

[ "$#" -gt 0 ] || { echo "Usage: $0 <command...>" >&2; exit 2; } # Without a command, the step would pass
log="$(mktemp)" || exit 1
"$@" 2>&1 | tee "$log"
status="${PIPESTATUS[0]}"
[ "$status" = 0 ] || COMMAND="$*" LC_ALL=C awk -v job="${GITHUB_JOB:-tests} (${RUNNER_OS:-here})" -v status="$status" '
	function escaped(text) { gsub(/%/, "%25", text); gsub(/\r/, "%0D", text); gsub(/\n/, "%0A", text); return text }
	function in_title(text) { text = escaped(text); gsub(/:/, "%3A", text); gsub(/,/, "%2C", text); return text }
	function name(test) { # In the title, those that fit
		if (test in named) return
		named[test] = 1
		if (names == "") names = substr(test, 1, 150)
		else if (length(names) + length(test) <= 150) names = names ", " test
		else more++
	}
	function tell(line) { if (length(rest) < 4000) rest = rest line "\n"; told++ }

	{ # Every line without its colours, and not whole if it is too long
		gsub(/\033\[[0-9;]*m/, ""); sub(/\r$/, "")
		if (length($0) > 300) $0 = substr($0, 1, 300) "..."
		recent[NR % 16] = $0
	}

	# go test: a test, and under it why it failed (ahead of it with -v, after a line that says whose it is)
	/^=== / { said = $3; sub(/\/.*/, "", said); in_test = in_block = 0; next }
	/^--- FAIL: / {
		name($3); told++; head[++tests] = $0; in_test = 1; in_block = 0
		for (i = 1; i <= saying[$3]; i++) why[tests, ++whys[tests]] = says[$3, i]
		next
	}
	/^--- [A-Z]+: / { saying[$3] = in_test = in_block = 0; next }
	# A panic, the end of the time (with the tests that were running), what does not compile, and a race: its two sides
	/^(panic|fatal error): / { in_test = 0; in_block = ++traces > 3 ? 0 : 14 }
	/^# / { in_test = 0; in_block = 12 }
	/^WARNING: DATA RACE/ { in_test = 0; in_block = race = ++traces <= 3 }
	/^(Previous )?([Aa]tomic )?([Rr]ead|[Ww]rite) at 0x/ { in_test = 0; in_block = race ? 7 : 0 }
	/^Goroutine .* created at:/ { in_block = 0 }
	/^\t\t(Test|Fuzz|Benchmark|Example)[^ ]* \(.*\)$/ { if (in_block) name($1) }
	# The end of a package: if it fails and has said nothing of the above, its last lines
	/^(ok|FAIL|PASS|failures:|\?)([ \t]|$)/ {
		if (/^FAIL\t/) {
			if (!told) { also = ""; for (i = NR - 10; i < NR; i++) if (i > package) rest = rest recent[i % 16] "\n" }
			tell(also $0)
		}
		if (/\t/) { package = NR; told = 0; also = "" }
		in_test = in_block = 0; next
	}
	/^-test\.shuffle / || /^signal: / { also = also $0 "\n"; next } # With it, the order can be repeated

	# cargo: a test, what does not compile, clippy, cargo deny and what is not formatted
	/^test .* \.\.\. FAILED$/ { test = $0; sub(/^test /, "", test); sub(/ \.\.\. FAILED$/, "", test); name(test); next }
	/^---- .* ----$/ || /^error(\[[^ ]+\])?: / { in_block = 10 }
	/^Diff in / { in_block = 6 }
	# govulncheck, and gosec: [/a/path/server/file.go:12] - G115 (CWE-190): why
	/^Vulnerability #[0-9]+: / { name($3); in_block = 10 }
	/^\[.*\.go:[0-9-]+\] - G[0-9]+ / {
		place = $1; sub(/\]$/, "", place); sub(/^.*[\/\\]/, "", place); name($3 " " place); in_block = 4
	}
	/^Golang errors in file: / { in_block = 2 } # That it could not read, with the first one
	# The scripts of deploy/
	/^  FAIL +[^ ]/ { test = $0; sub(/^  FAIL +/, "", test); sub(/: ".*/, "", test); name(test); tell($0); next }

	in_test && /^[ \t]/ { if (!/^ +--- (PASS|SKIP): /) why[tests, ++whys[tests]] = $0; next }
	in_block && NF { tell($0); in_block--; next }
	said != "" && /^    / { says[said, ++saying[said]] = $0 }

	END {
		if (tests == 0 && rest == "") for (i = NR < 15 ? 1 : NR - 14; i <= NR; i++) rest = rest recent[i % 16] "\n"
		if (rest ~ /^[ \t\n]*$/) rest = "Exit code " status "\n"
		# GitHub cuts it at 4096 characters: every test that fits and, while there is room, why each one failed
		room = 3900
		for (i = 1; i <= tests; i++) room -= length(head[i]) + 1
		for (i = 1; i <= tests; i++) {
			reason = ""
			for (j = 1; j <= whys[i]; j++) { # The first lines and, as the last one is often the one that says it, the last
				if (whys[i] <= 8 || j <= 4 || j > whys[i] - 4) reason = reason why[i, j] "\n"
				else if (j == 5) reason = reason "    ...\n"
			}
			if (length(reason) > room && i > 1) reason = "" # When many fail, the first one often says why
			room -= length(reason)
			text = text head[i] "\n" reason
		}
		job = job ": " (names != "" ? names : substr(ENVIRON["COMMAND"], 1, 100))
		if (more) job = job " and " more " more"
		text = substr(text rest, 1, 3900)
		sub(/\n[^\n]*$/, "", text) # What was cut in the middle of a line, or its end
		print "\n::error title=" in_title(job) "::" escaped(text)
	}' "$log"
rm -f "$log"
exit "$status"
