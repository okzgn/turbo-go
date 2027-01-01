#!/bin/bash
# Upgrade test, on Linux: it configures a previous version from the panel, replaces its binary with the new one on the
# same sites directory, checks that it serves the same with the same credentials, and goes back.
#
# Usage: deploy/upgrade-test.sh <previous binary> <new binary>
#
# It needs curl, openssl, ss, "sudo -n setcap" and the ports 80 and 443 free (v2.3.rc3 takes no others). It works in a
# temporary folder. From v2.3.rc3, the password is Admin again, as that version didn't save it, and turbo.config is
# migrated, with a copy in turbo.config.v1.bak.
set -u

OLD_BIN="${1:-}"
NEW_BIN="${2:-}"
[ -x "$OLD_BIN" ] && [ -x "$NEW_BIN" ] || { echo "Usage: $0 <previous binary> <new binary>" >&2; exit 2; }
for tool in curl openssl ss; do
	command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 2; }
done
if ss -ltn | grep -qE ':(80|443) '; then
	echo "Ports 80 or 443 are in use" >&2
	exit 2
fi

# Not in /tmp: it is often mounted nosuid, and then CAP_NET_BIND_SERVICE has no effect.
mkdir -p "${XDG_CACHE_HOME:-$HOME/.cache}"
TMPD="$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/turbo-upgrade.XXXXXX")"
RUN="$TMPD/sites"
PID=""
FAILURES=0
TOKEN=""
PASSWORD=Admin

stop_turbo() {
	[ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null
	PID=""
}
cleanup() {
	stop_turbo
	rm -rf "$TMPD"
}
trap cleanup EXIT

check() { # description, value got, value expected (regular expression)
	if [[ "$2" =~ ^$3$ ]]; then
		echo "  ok    $1: $2"
	else
		echo "  FAIL  $1: \"$2\"; expected \"$3\""
		FAILURES=$((FAILURES + 1))
	fi
}

start_turbo() { # binary, name of the log
	cp "$1" "$TMPD/turbo-$2"
	sudo -n setcap cap_net_bind_service=+ep "$TMPD/turbo-$2" || { echo "sudo -n setcap is not allowed" >&2; exit 2; }
	(cd "$RUN" && TURBO_DIR="$RUN/" TURBO_SCRIPTS_WITHOUT_ISOLATION=1 exec "$TMPD/turbo-$2" >"$TMPD/$2.log" 2>&1) &
	PID=$!
	for _ in $(seq 100); do curl -s -o /dev/null http://localhost/ && return 0; sleep 0.1; done
	echo "  FAIL  $2 does not answer on port 80. Its output:"
	cat "$TMPD/$2.log"
	FAILURES=$((FAILURES + 1))
	return 1
}

sign_in() { # password; sets TOKEN and PASSWORD
	local response
	response="$(curl -s --data "u=Turbo&p=$1" http://localhost/admin:)"
	[ "${response#ok}" != "$response" ] || return 1
	TOKEN="${response#ok}"
	PASSWORD="$1"
}

panel() { # action, parameters (urlencoded): prints the response and the code, or "no session" for the login page
	local response
	response="$(curl -s -D "$TMPD/panel-headers" -H "ok: $TOKEN" -w ' %{http_code}' --data "$2" "http://localhost/admin:inside:$1")"
	if grep -qi '^x-turbo-login:' "$TMPD/panel-headers"; then # The login page, also with 200
		echo "no session"
	else
		echo "$response"
	fi
}

setup() { # action, parameters: a step of the preparation; an answer other than 200 is shown
	local response
	response="$(panel "$1" "$2")"
	[[ "$response" =~ \ 200$ ]] || echo "  note  $1 $2: $response"
}

# What is served, one line per request: code, the headers that matter and body.
served() {
	local request host path
	for request in "a.test /" "a.test /old" "a.test /x.dat" "a.test /x.cgi?q=1" "a.test /missing" \
		"sub.a.test /" "alias.test /"; do
		host="${request% *}"
		path="${request#* }"
		curl -s -o "$TMPD/body" -D "$TMPD/headers" -H "Host: $host" "http://localhost$path"
		printf '%s %s: %s %s %s | %s\n' "$host" "$path" \
			"$(head -1 "$TMPD/headers" | cut -d' ' -f2)" \
			"$(grep -i '^x-test:' "$TMPD/headers" | tr -d '\r')" \
			"$(grep -i '^content-type:' "$TMPD/headers" | tr -d '\r' | cut -d';' -f1)" \
			"$(tr '\n' ' ' <"$TMPD/body")"
	done
	printf 'https s.test: %s\n' "$(curl -sk --resolve s.test:443:127.0.0.1 https://s.test/)"
}

mkdir -p "$RUN"
# v2.3.rc3 adds an empty "&" at the end of QUERY_STRING
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\ncgi-%%s\\n" "${QUERY_STRING%%%%&*}"\n' >"$TMPD/cgi.sh"
chmod +x "$TMPD/cgi.sh"

echo "== Previous version: configuration from the panel"
start_turbo "$OLD_BIN" old || exit 1
sign_in Admin || { echo "  FAIL  login with Turbo/Admin in the previous version"; exit 1; }
# The current password goes with every action that needs it in some version: the others ignore it
setup addSite "s=a.test"
setup addSite "s=s.test"
setup addSubdomain "s=a.test&d=sub"
setup addAlias "s=a.test&d=&a=alias.test"
setup addRewrite "s=a.test&d=&a=/old&b=/new.html"
setup addHeader "s=a.test&d=&a=X-Test&b=yes&c=Admin"
setup addMIME "s=a.test&d=&a=dat&b=text/x-dat&c=Admin"
setup addIndex "s=a.test&d=&a=start.html"
setup addPreprocessor "s=a.test&d=&a=cgi&b=$TMPD/cgi.sh&c=Admin"
setup addDenied "s=203.0.113.7&d=4102444800&b=Admin"
setup addCharsReplace "s=!&d=-x-&b=Admin"
setup addHttpCodeResponse "s=404&d=Not+here+{TURBO_RESPONSE_CODE}&b=Admin"
echo "start-a" >"$RUN/a.test/@/start.html"
echo "new-a" >"$RUN/a.test/@/new.html"
echo "data" >"$RUN/a.test/@/x.dat"
echo "x" >"$RUN/a.test/@/x.cgi"
echo "secure" >"$RUN/s.test/@/index.html"
setup addIndex "s=s.test&d=&a=index.html"
mkdir -p "$RUN/a.test/sub/@" && echo "sub-a" >"$RUN/a.test/sub/@/index.html"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=s.test -addext subjectAltName=DNS:s.test \
	-keyout "$RUN/s.test/privkey.pem" -out "$RUN/s.test/fullchain.pem" >/dev/null 2>&1
setup cfgS "s=s.test&d=&a=1"
# Since v2.4.1 a password has 12 to 64 bytes
check "setP" "$(panel setP "a=Secret-pass-2x&b=Admin")" ".* 200"
sign_in Secret-pass-2x || echo "  (the new password doesn't work in the previous version)"
check "setC (save)" "$(panel setC "a=&b=$PASSWORD")" ".* 200"
served >"$TMPD/before.txt"
cat "$TMPD/before.txt"
cp "$RUN/turbo.config" "$TMPD/old-config"
check "character replacement saved by the previous version" "$(grep -c -- '-x-' "$RUN/turbo.config")" "[1-9][0-9]*"
check "error template saved by the previous version" "$(grep -c 'Not here' "$RUN/turbo.config")" "[1-9][0-9]*"
SCHEMA1=$(grep -q '"\^"' "$RUN/turbo.config" && echo no || echo yes)
SAVES_HASH=$(grep -q '"PH"' "$RUN/turbo.config" && echo yes || echo no)
echo "  turbo.config of the previous version: schema 1 = $SCHEMA1, password saved = $SAVES_HASH"
stop_turbo

echo "== New version with the same directory"
start_turbo "$NEW_BIN" new || exit 1
if [ "$SCHEMA1" = yes ]; then
	check "migration warning" "$(grep -c 'Configuration in schema 1' "$TMPD/new.log")" "[1-9][0-9]*"
fi
check "no errors when loading" "$(grep -c 'level=ERROR' "$TMPD/new.log")" "0"
check "nothing discarded when loading" "$(grep -ci 'discarded' "$TMPD/new.log")" "0"
grep -i 'discarded' "$TMPD/new.log" | cut -c1-240
served >"$TMPD/after.txt"
check "serves the same" "$(diff "$TMPD/before.txt" "$TMPD/after.txt" >"$TMPD/differences.txt" && echo same || echo different)" "same"
[ -s "$TMPD/differences.txt" ] && cat "$TMPD/differences.txt"
if [ "$SAVES_HASH" = yes ]; then
	sign_in Secret-pass-2x && r=yes || r=no # Outside $(...), which would lose the TOKEN
	check "login with the saved password" "$r" "yes"
else
	sign_in Admin && r=yes || r=no
	check "login with Admin (the previous version didn't save the password)" "$r" "yes"
fi
check "setCGP (new key)" "$(panel setCGP "a=8&b=$PASSWORD")" ".* 200"
# A version before v2.7.0 drops it, and starts all the same
check "a proxy" "$(panel addRewrite "s=a.test&d=&a=/api/&b=proxy%3Ehttp://127.0.0.1:9&c=$PASSWORD")" "Proxy created 200"
check "the proxy asks its backend (no one there)" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: a.test' http://localhost/api/x)" "502"
check "setC (save)" "$(panel setC "a=&b=$PASSWORD")" ".* 200"
check "schema 2 when saving" "$(grep -o '"\^":{"v":"2"}' "$RUN/turbo.config")" '"\^":\{"v":"2"\}'
if [ "$SCHEMA1" = yes ]; then
	check "copy turbo.config.v1.bak" "$(cmp -s "$RUN/turbo.config.v1.bak" "$TMPD/old-config" && echo same || echo different)" "same"
	check "permissions of the copy" "$(stat -c %a "$RUN/turbo.config.v1.bak")" "600"
fi
stop_turbo

echo "== Back to the previous version"
if [ -e "$RUN/turbo.config.v1.bak" ]; then
	cp "$RUN/turbo.config.v1.bak" "$RUN/turbo.config"
	echo "  turbo.config.v1.bak restored as turbo.config"
fi
start_turbo "$OLD_BIN" back || exit 1
served >"$TMPD/back.txt"
check "the path of the proxy, dropped (404) or kept (502)" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: a.test' http://localhost/api/x)" "404|502"
check "serves the same as at the beginning" "$(diff "$TMPD/before.txt" "$TMPD/back.txt" >"$TMPD/differences.txt" && echo same || echo different)" "same"
[ -s "$TMPD/differences.txt" ] && cat "$TMPD/differences.txt"
stop_turbo

echo "== Result: $FAILURES failures"
[ "$FAILURES" = 0 ]
