#!/bin/bash
# Installs the reference unit (deploy/turbo.service) as its comments say, checks it and removes it all.
#
# Usage, as root, on a Linux with systemd: deploy/systemd-test.sh <Turbo binary>
#
# It needs curl, openssl, ss and the ports 80 and 443 free, or a network of its own:
#   sudo unshare --net bash -c 'ip link set lo up && exec bash deploy/systemd-test.sh <Turbo binary>'
# It refuses to start if there is something of Turbo installed, or drop-ins for every service. The accounts that Turbo
# makes (turbo, tb-...) are deleted at the end.
#
# DXECHO=<dxecho binary> (internal/testtools/dxecho, for Linux) also tests a worker of the mode dx.
# CERTBOT_WRAPPER=<folder> and CERTBOT_DOMAIN=<domain> also ask for a certificate with the certbot of that folder (for
# example, one that points to a test CA).
set -u

SRC_BIN="${1:-}"
UNIT=/etc/systemd/system/turbo.service
SITES=/home/server
PROGRAMS=/opt/turbo-systemd-test # Those that the test gives to Turbo
FAILURES=0
INSTALLED=0

check() { # description, value got, value expected (regular expression)
	if [[ "$2" =~ ^$3$ ]]; then
		echo "  ok    $1: $2"
	else
		echo "  FAIL  $1: \"$2\"; expected \"$3\""
		FAILURES=$((FAILURES + 1))
	fi
}

site_accounts() { # The names of the accounts of the sites
	getent passwd | cut -d: -f1 | grep '^tb-'
}

uninstall() {
	[ "$INSTALLED" = 1 ] || return
	echo "== Uninstalling"
	systemctl disable --now turbo >/dev/null 2>&1
	rm -f "$UNIT"
	rm -rf /etc/systemd/system/turbo.service.d
	systemctl daemon-reload
	systemctl reset-failed turbo >/dev/null 2>&1
	for account in $(site_accounts) turbo; do userdel "$account" 2>/dev/null; done
	rm -f /usr/local/bin/turbo
	rm -rf /etc/turbo /var/lib/turbo "$PROGRAMS"
	[ "$SITES" = /home/server ] && rm -rf /home/server
	check "credentials" "$([ -e /etc/turbo ] && echo exists || echo no)" "no"
	check "turbo user" "$(id turbo >/dev/null 2>&1 && echo exists || echo no)" "no"
	check "users of the sites" "$(site_accounts | wc -l)" "0"
	check "data" "$([ -e /var/lib/turbo ] || [ -e "$PROGRAMS" ] && echo exists || echo no)" "no"
	check "unit" "$([ -e "$UNIT" ] && echo exists || echo no)" "no"
	check "binary" "$([ -e /usr/local/bin/turbo ] && echo exists || echo no)" "no"
	check "sites" "$([ -e /home/server ] && echo exists || echo no)" "no"
	check "service loaded" "$(systemctl show -p LoadState --value turbo)" "not-found"
	echo "== Result: $FAILURES failures"
}
trap uninstall EXIT

[ "$(id -u)" = 0 ] || { echo "Run it as root" >&2; exit 2; }
[ -x "$SRC_BIN" ] || { echo "Usage: $0 <Turbo binary>" >&2; exit 2; }
[ "$(ps -p 1 -o comm=)" = systemd ] || { echo "systemd is not PID 1" >&2; exit 2; }
for tool in curl openssl ss useradd systemctl journalctl; do
	command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 2; }
done
if [ -n "${DXECHO:-}" ] && [ ! -x "$DXECHO" ]; then
	echo "DXECHO is not an executable" >&2
	exit 2
fi
if id turbo >/dev/null 2>&1 || [ -n "$(site_accounts)" ] || [ -e /usr/local/bin/turbo ] || [ -e /home/server ] || [ -e /etc/turbo ] ||
	[ -e /var/lib/turbo ] || [ -e "$PROGRAMS" ] || [ "$(systemctl show -p LoadState --value turbo)" != not-found ]; then
	echo "There is already a Turbo installation (a turbo or tb-... user, a turbo.service unit, /usr/local/bin/turbo, /home/server, /etc/turbo or /var/lib/turbo), or $PROGRAMS: it is not touched" >&2
	exit 2
fi
for dir in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
	for name in turbo.service turbo.service.d service.d; do
		if [ -e "$dir/$name" ]; then
			echo "$dir/$name exists: it would change the unit under test, or it belongs to another installation; it is not touched" >&2
			exit 2
		fi
	done
done
if ss -ltn | grep -qE ':(80|443) '; then
	echo "Ports 80 or 443 are in use:" >&2
	ss -ltnp | grep -E ':(80|443) ' >&2
	exit 2
fi
SRC_UNIT="$(cd "$(dirname "$0")" && pwd)/turbo.service"

echo "== Installing as the comments of the unit say"
INSTALLED=1
STARTED="$(date '+%F %T')"
journal() { journalctl -u turbo -o cat --no-pager --since "$STARTED"; } # Without that of another installation
install -o root -g root -m 0755 "$SRC_BIN" /usr/local/bin/turbo
mkdir -p /home/server/localhost/@/uploads /home/server/b.test/@ "$PROGRAMS"
echo "of b.test" >/home/server/b.test/@/secret
echo "x" >/home/server/b.test/@/x.test
echo "hello-systemd" >/home/server/localhost/@/index.html
echo "x" >/home/server/localhost/@/x.test
echo "x" >/home/server/localhost/@/x.slow
cat >"$PROGRAMS/slow.sh" <<'CGI'
#!/bin/sh
sleep 3
printf 'Content-Type: text/plain\r\n\r\nslow-complete\n'
CGI
cat >"$PROGRAMS/test.sh" <<'CGI'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'
grep '^Cap' /proc/self/status
( : >>/usr/local/bin/turbo ) 2>/dev/null && echo "binary: written" || echo "binary: no"
mkdir /home/server/turbo.dev 2>/dev/null && echo "turbo.dev: made" || echo "turbo.dev: no"
( : >>/etc/passwd ) 2>/dev/null && echo "accounts: written" || echo "accounts: no"
( : >/home/server/localhost/@/uploads/file ) 2>/dev/null && echo "uploads: written" || echo "uploads: no"
( : >/home/server/localhost/@/file ) 2>/dev/null && echo "its @: written" || echo "its @: no"
cat /home/server/turbo.config >/dev/null 2>&1 && echo "turbo.config: read" || echo "turbo.config: no"
cat /home/server/localhost/privkey.pem >/dev/null 2>&1 && echo "key: read" || echo "key: no"
cat /home/server/b.test/@/secret >/dev/null 2>&1 && echo "b.test: read" || echo "b.test: no"
cat /etc/turbo/credentials >/dev/null 2>&1 || env | grep -q TURBO_ && echo "credentials: read" || echo "credentials: no"
( : >"$HOME/file" ) 2>/dev/null && [ "$HOME" = "$TMPDIR" ] && echo "home folder: its own" || echo "home folder: no"
echo "user: $(id -un) $(id -G | wc -w)"
( : >/tmp/turbo-systemd-test ) 2>/dev/null && echo "tmp: written" || echo "tmp: no"
echo "home: $(ls -A /home 2>/dev/null | tr '\n' ' ')"
if command -v unshare >/dev/null; then
	( unshare -U true ) 2>/dev/null && echo "namespace: created" || echo "namespace: refused"
else
	echo "namespace: refused (no unshare to try)"
fi
echo "umask: $(umask)"
CGI
chmod -R u=rwX,go=rX "$PROGRAMS"
chmod 0755 "$PROGRAMS"/*.sh
DX_ENTRY=""
if [ -n "${DXECHO:-}" ]; then
	install -o root -g root -m 0755 "$DXECHO" "$PROGRAMS/dxecho"
	echo "x" >/home/server/localhost/@/x.dx
	DX_ENTRY=',"dx":"dx>'"$PROGRAMS"'/dxecho"'
fi
cat >/home/server/turbo.config <<CONFIG
{"^":{"v":"2"},
"localhost":{"":{"?":{"test":"$PROGRAMS/test.sh","slow":"$PROGRAMS/slow.sh"$DX_ENTRY},"-":{"index.html":"1"},"!":{"S":"1","D":"uploads"}}},
"b.test":{"":{"?":{"test":"$PROGRAMS/test.sh"},"!":{"D":""}}}}
CONFIG
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
	-keyout /home/server/localhost/privkey.pem -out /home/server/localhost/fullchain.pem >/dev/null 2>&1
if [ -n "${CERTBOT_WRAPPER:-}" ]; then
	[ -x "$CERTBOT_WRAPPER/certbot" ] || { echo "There is no certbot executable in $CERTBOT_WRAPPER" >&2; exit 2; }
	mkdir -p "/home/server/${CERTBOT_DOMAIN:?CERTBOT_DOMAIN is missing}/@"
	cp -r "$CERTBOT_WRAPPER" "$PROGRAMS/certbot-bin"
	chmod -R u=rwX,go=rX "$PROGRAMS/certbot-bin"
	echo "test-domain" >"/home/server/$CERTBOT_DOMAIN/@/index.html"
	mkdir -p /etc/systemd/system/turbo.service.d
	printf '[Service]\nEnvironment=PATH=%s/certbot-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' "$PROGRAMS" \
		>/etc/systemd/system/turbo.service.d/certbot-test.conf
fi
install -d -o root -g root -m 0755 /etc/turbo
install -o root -g root -m 0600 /dev/null /etc/turbo/credentials
PANEL_USER=tester
PANEL_PASSWORD="$(openssl rand -hex 8)"
printf 'TURBO_USER=%s\nTURBO_PASSWORD=%s\n' "$PANEL_USER" "$PANEL_PASSWORD" >/etc/turbo/credentials
cp "$SRC_UNIT" "$UNIT"
if [ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]; then
	echo "== The unit goes to the network of this test, which isn't that of the system"
	mkdir -p /etc/systemd/system/turbo.service.d
	printf '[Service]\nNetworkNamespacePath=/proc/%s/ns/net\n' "$$" >/etc/systemd/system/turbo.service.d/network-test.conf
fi
systemctl daemon-reload && systemctl enable --now turbo >/dev/null 2>&1

for _ in $(seq 100); do curl -s -o /dev/null http://localhost/ && break; sleep 0.1; done
# The pages are served at once, and the scripts once their users are made: until then, they answer 503
READY=503
for _ in $(seq 100); do
	READY="$(curl -sk -o /dev/null -w '%{http_code}' https://localhost/x.test)"
	[ "$READY" = 503 ] || break
	sleep 0.1
done
echo "== Service"
check "the first script" "$READY" "200"
check "state" "$(systemctl is-active turbo)" "active"
PID="$(systemctl show -p MainPID --value turbo)"
WEB_PID="$(pgrep -P "$PID" -u turbo -x turbo)"
check "users of the two processes" "$(ps -o user= -p "$PID" | tr -d ' ') $(ps -o user= -p "${WEB_PID:-0}" | tr -d ' ')" "root turbo"
check "the one of turbo listens on 80 and 443" "$(ss -ltnpH | grep "pid=${WEB_PID:-none}," | grep -oE ':(80|443) ' | sort -u | tr -d ' \n')" ":443:80"
check "CapEff of the one of root (the six of the unit)" "$(awk '/^CapEff/ {print $2}' /proc/"$PID"/status)" "00000000000004e3"
check "CapEff of the one of turbo" "$(awk '/^CapEff/ {print $2}' /proc/"${WEB_PID:-self}"/status)" "0000000000000000"
check "groups of the one of turbo" "$(awk '/^Groups/ {print NF - 1}' /proc/"${WEB_PID:-self}"/status)" "0"
check "HTTP redirects to HTTPS" "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://localhost/)" "301 https://localhost/"
check "HTTPS" "$(curl -sk https://localhost/)" "hello-systemd"
check "the sites directory" "$(stat -c '%a %U' /home/server)" "711 turbo"
check "turbo.config" "$(stat -c '%a %U' /home/server/turbo.config)" "600 turbo"
check "the @ of a site" "$(stat -c '%a %U %G' /home/server/localhost/@)" "750 turbo tb-[0-9a-f]{16}"
check "a folder in which it can write" "$(stat -c '%U' /home/server/localhost/@/uploads)" "tb-[0-9a-f]{16}"
check "users of the sites" "$(site_accounts | wc -l)" "[2-9]"
check "their shells" "$(getent passwd | grep '^tb-' | cut -d: -f7 | sort -u)" "/usr/sbin/nologin|/sbin/nologin"
check "/var/lib/turbo" "$(stat -c '%a %U' /var/lib/turbo)" "711 root"
check "credentials 0600 owned by root" "$(stat -c '%a %U' /etc/turbo/credentials)" "600 root"
check "login with Turbo/Admin" "$(curl -sk -o /dev/null -w '%{http_code}' --data 'u=Turbo&p=Admin' https://localhost/admin:)" "403"
check "login with the credentials of the file" "$(curl -sk --data "u=$PANEL_USER&p=$PANEL_PASSWORD" https://localhost/admin: | cut -c1-2)" "ok"

echo "== CGI"
OUTPUT="$(curl -sk https://localhost/x.test)"
for cap in CapInh CapPrm CapEff CapAmb; do
	check "$cap of the CGI" "$(echo "$OUTPUT" | awk -v c="$cap:" '$1 == c {print $2}')" "0000000000000000"
done
USER_OF_SITE="$(echo "$OUTPUT" | sed -n 's/^user: //p')"
check "user of the CGI, with a single group" "$USER_OF_SITE" "tb-[0-9a-f]{16} 1"
check "user of the CGI of another site" "$(curl -s -H 'Host: b.test' http://localhost/x.test | sed -n 's/^user: //p' | sed "s/^$USER_OF_SITE\$/the same/")" "tb-[0-9a-f]{16} 1"
check "the CGI writes in its uploads" "$(echo "$OUTPUT" | grep '^uploads:')" "uploads: written"
check "the CGI writes in its @" "$(echo "$OUTPUT" | grep '^its @:')" "its @: no"
check "the CGI reads turbo.config" "$(echo "$OUTPUT" | grep '^turbo.config:')" "turbo.config: no"
check "the CGI reads the key of its certificate" "$(echo "$OUTPUT" | grep '^key:')" "key: no"
check "the CGI reads another site" "$(echo "$OUTPUT" | grep '^b.test:')" "b.test: no"
check "the CGI reads the credentials" "$(echo "$OUTPUT" | grep '^credentials:')" "credentials: no"
check "the CGI writes the accounts" "$(echo "$OUTPUT" | grep '^accounts:')" "accounts: no"
check "the CGI has a home folder" "$(echo "$OUTPUT" | grep '^home folder:')" "home folder: its own"
check "the CGI writes the binary" "$(echo "$OUTPUT" | grep '^binary:')" "binary: no"
check "the CGI makes turbo.dev" "$(echo "$OUTPUT" | grep '^turbo.dev:')" "turbo.dev: no"
check "the CGI writes in its /tmp" "$(echo "$OUTPUT" | grep '^tmp:')" "tmp: written"
check "its /tmp is private" "$([ -e /tmp/turbo-systemd-test ] && echo "visible in /tmp" || echo private)" "private"
check "the CGI sees only /home/server in /home" "$(echo "$OUTPUT" | grep '^home:')" "home: server "
check "the CGI can't create a user namespace" "$(echo "$OUTPUT" | grep '^namespace:')" "namespace: refused.*"
check "umask of the CGI" "$(echo "$OUTPUT" | grep '^umask:')" "umask: 0022"

WORKER_PID=""
if [ -n "${DXECHO:-}" ]; then
	echo "== Worker of the mode dx"
	WORKER_PID="$(curl -sk 'https://localhost/x.dx?pid=1' | sed -n 's/^PID=//p')"
	check "the worker answers" "${WORKER_PID:-none}" "[0-9]+"
	if [ -n "$WORKER_PID" ]; then
		check "user of the worker" "$(stat -c %U "/proc/$WORKER_PID")" "${USER_OF_SITE% *}"
		for cap in CapInh CapPrm CapEff CapAmb; do
			check "$cap of the worker" "$(awk -v c="$cap:" '$1 == c {print $2}' /proc/"$WORKER_PID"/status)" "0000000000000000"
		done
		check "the same worker for the next request" "$(curl -sk 'https://localhost/x.dx?pid=1' | sed -n 's/^PID=//p')" "$WORKER_PID"
	fi
fi

# localhost has a certificate: the panel is used over HTTPS
TOKEN="$(curl -sk --data "u=$PANEL_USER&p=$PANEL_PASSWORD" https://localhost/admin: | sed 's/^ok//')"
panel() { curl -sk -H "ok: $TOKEN" -o /dev/null -w '%{http_code}' --data "$1" "https://localhost/admin:inside:$2"; }

echo "== The users of the sites, from the panel"
password_of() { # name of an account: whether it has a password
	getent shadow "$1" | cut -d: -f2 | grep -q '^\$' && echo "with a password" || echo "without a password"
}
check "cfgU (another name)" "$(panel "s=localhost&d=&a=tb-localhost&b=$PANEL_PASSWORD" cfgU)" "200"
check "user of the CGI" "$(curl -sk https://localhost/x.test | sed -n 's/^user: //p')" "tb-localhost 1"
SITE_PASSWORD="$(openssl rand -hex 12)"
check "cfgK (a password)" "$(panel "s=localhost&d=&a=$SITE_PASSWORD&b=$PANEL_PASSWORD" cfgK)" "200"
check "the account" "$(password_of tb-localhost) $(getent passwd tb-localhost | cut -d: -f7)" "with a password /bin/(ba)?sh"
check "cfgK (none)" "$(panel "s=localhost&d=&a=&b=$PANEL_PASSWORD" cfgK)" "200"
check "the account" "$(password_of tb-localhost) $(getent passwd tb-localhost | cut -d: -f7)" "without a password .*/nologin"
check "addSubdomain" "$(panel "s=localhost&d=shop&b=$PANEL_PASSWORD" addSubdomain)" "200"
check "the @ of a subdomain" "$(stat -c '%a %U %G' /home/server/localhost/shop/@)" "750 turbo tb-localhost"
check "cfgU (a user of its own)" "$(panel "s=localhost&d=shop&a=tb-shop&b=$PANEL_PASSWORD" cfgU)" "200"
check "the @ of the subdomain" "$(stat -c '%a %U %G' /home/server/localhost/shop/@)" "750 turbo tb-shop"
check "delSite (the subdomain)" "$(panel "s=localhost&d=shop&b=$PANEL_PASSWORD" delSite)" "200"

if [ -n "${CERTBOT_WRAPPER:-}" ]; then
	echo "== Certbot with NoNewPrivileges ($CERTBOT_DOMAIN)"
	panel "s=$CERTBOT_DOMAIN&d=&a=1&z=tests@example.org" cfgC >/dev/null
	STATUS=202
	for _ in $(seq 60); do
		STATUS="$(panel "s=$CERTBOT_DOMAIN&d=&a=1" cfgC)"
		[ "$STATUS" = 202 ] || break
		sleep 2
	done
	check "cfgC" "$STATUS" "200"
	check "certificate in the folder of the site" "$([ -s "/home/server/$CERTBOT_DOMAIN/fullchain.pem" ] && echo yes || echo no)" "yes"
fi

echo "== Journal"
check "warnings about the isolation" "$(journal | grep -c 'isolation of sites and subdomains is disabled')" "0"
check "errors" "$(journal | grep -c 'level=ERROR')" "0"
check "messages with level and time" "$(journal | grep -c 'level=INFO' | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"

echo "== systemd-analyze security"
EXPOSURE_LINE="$(systemd-analyze security turbo --no-pager 2>/dev/null | tail -1)"
echo "$EXPOSURE_LINE"
EXPOSURE="$(echo "$EXPOSURE_LINE" | grep -oE '[0-9]+\.[0-9]+' | head -1)"
# 2.7 with the reference unit: a change that loosens it shows here
check "exposure level at most 3.0" "$(awk -v e="${EXPOSURE:-99}" 'BEGIN { print (e + 0 <= 3.0) ? "ok" : e }')" "ok"

echo "== Restart after a crash"
[ "${PID:-0}" = 0 ] || kill -9 "$PID" # kill 0 would be every process of this test
if [ -n "$WORKER_PID" ]; then # Its group goes with the cgroup of the unit when systemd restarts it
	for _ in $(seq 50); do kill -0 "$WORKER_PID" 2>/dev/null || break; sleep 0.1; done
	check "the worker after the crash of Turbo" "$(kill -0 "$WORKER_PID" 2>/dev/null && echo running || echo ended)" "ended"
	WORKER_PID=""
fi
sleep 7 # RestartSec=5
NEW_PID="$(systemctl show -p MainPID --value turbo)"
check "state" "$(systemctl is-active turbo)" "active"
check "new process" "$([ "$NEW_PID" != "$PID" ] && [ "$NEW_PID" != 0 ] && echo yes || echo no)" "yes"
for _ in $(seq 50); do curl -sk -o /dev/null https://localhost/ && break; sleep 0.1; done
check "answers" "$(curl -sk https://localhost/)" "hello-systemd"

echo "== Stop"
STOP_WORKER=""
if [ -n "${DXECHO:-}" ]; then # A worker for the stop to end: it starts with its first request
	STOP_WORKER="$(curl -sk 'https://localhost/x.dx?pid=1' | sed -n 's/^PID=//p')"
	check "a worker before the stop" "${STOP_WORKER:-none}" "[0-9]+"
fi
# With a CGI in progress, which takes 3 s: Turbo lets it end
SLOW_OUT="$(mktemp)"
curl -sk https://localhost/x.slow >"$SLOW_OUT" &
CURL_PID=$!
sleep 1
START=$(date +%s)
systemctl stop turbo
check "seconds until it stops" "$(($(date +%s) - START))" "[0-9]"
wait "$CURL_PID"
check "the CGI in progress at the stop answers whole" "$(cat "$SLOW_OUT")" "slow-complete"
rm -f "$SLOW_OUT"
check "exit code" "$(systemctl show -p ExecMainStatus --value turbo)" "0"
check "state" "$(systemctl is-active turbo)" "inactive"
if [ -n "$STOP_WORKER" ]; then
	check "the worker after systemctl stop" "$(kill -0 "$STOP_WORKER" 2>/dev/null && echo running || echo ended)" "ended"
fi
if [ -n "${DXECHO:-}" ]; then
	check "workers after systemctl stop" "$(pgrep -f "$PROGRAMS/dxecho" >/dev/null && echo running || echo none)" "none"
fi

trap - EXIT
uninstall
[ "$FAILURES" = 0 ]
