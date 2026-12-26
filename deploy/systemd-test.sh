#!/bin/bash
# Test of the reference systemd unit (deploy/turbo.service) really installed,
# to run on Linux with systemd before each release.
#
# Usage, as root: deploy/systemd-test.sh <Turbo binary>
#
# It installs the unit as its comments say (the turbo user, the binary in
# /usr/local/bin/turbo, the sites in /home/server with turbo.dev owned by root
# and the credentials in /etc/turbo/credentials), starts it and checks: the
# ports, the user and the capabilities of Turbo, that the panel doesn't accept
# the default credentials, that a CGI inherits no capability and can't write
# the binary or turbo.dev, the private /tmp, stopping with systemctl stop (a
# CGI in progress ends and its response arrives whole), the restart after a
# crash and the journal. At the end it uninstalls everything and checks that
# nothing is left.
#
# It doesn't touch an existing installation: it refuses to start if the turbo
# user, /usr/local/bin/turbo, /home/server, /etc/turbo, a turbo.service unit
# or its drop-ins in any systemd folder already exist, or drop-ins for every
# service (service.d), which would change what is tested. It needs curl,
# openssl and ss. Ports 80 and 443 must be free. Where they aren't, it can run
# in a network of its own, which has only localhost, and puts the unit in it:
#   sudo unshare --net bash -c 'ip link set lo up && exec bash deploy/systemd-test.sh <Turbo binary>'
#
# With DXECHO=<dxecho binary> (internal/testtools/dxecho, built for Linux), it
# also installs it as a worker of the mode dx, owned by root outside /home, as
# the unit says, and checks that the worker gets no capability and that
# systemctl stop ends it.
#
# With CERTBOT_WRAPPER=<folder> and CERTBOT_DOMAIN=<domain>, it also requests
# from the panel a certificate for that domain with the certbot executable of
# that folder, which is copied whole (for example, a wrapper of the apt Certbot
# that points to a test CA, with its root certificate next to it): it checks
# that Certbot works with NoNewPrivileges.
set -u

SRC_BIN="${1:-}"
UNIT=/etc/systemd/system/turbo.service
SITES=/home/server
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

uninstall() {
	[ "$INSTALLED" = 1 ] || return
	echo "== Uninstalling"
	systemctl disable --now turbo >/dev/null 2>&1
	rm -f "$UNIT"
	rm -rf /etc/systemd/system/turbo.service.d
	systemctl daemon-reload
	systemctl reset-failed turbo >/dev/null 2>&1
	userdel turbo 2>/dev/null
	rm -f /usr/local/bin/turbo
	rm -rf /etc/turbo
	if [ -n "${DX_INSTALLED:-}" ]; then # Made by this run: without DXECHO, a folder of that name is someone else's
		rm -rf /opt/turbo-dx-test
		check "folder of the worker" "$([ -e /opt/turbo-dx-test ] && echo exists || echo no)" "no"
	fi
	[ "$SITES" = /home/server ] && rm -rf /home/server
	check "credentials" "$([ -e /etc/turbo ] && echo exists || echo no)" "no"
	check "turbo user" "$(id turbo >/dev/null 2>&1 && echo exists || echo no)" "no"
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
if [ -n "${DXECHO:-}" ] && { [ ! -x "$DXECHO" ] || [ -e /opt/turbo-dx-test ]; }; then
	echo "DXECHO is not an executable, or /opt/turbo-dx-test exists: it is not touched" >&2
	exit 2
fi
if id turbo >/dev/null 2>&1 || [ -e /usr/local/bin/turbo ] || [ -e /home/server ] || [ -e /etc/turbo ] ||
	[ "$(systemctl show -p LoadState --value turbo)" != not-found ]; then
	echo "There is already a Turbo installation (turbo user, a turbo.service unit, /usr/local/bin/turbo, /home/server or /etc/turbo): it is not touched" >&2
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
useradd --system --home-dir /home/server --shell /usr/sbin/nologin turbo
install -o root -g root -m 0755 "$SRC_BIN" /usr/local/bin/turbo
mkdir -p /home/server/localhost/@ /home/server/cgi
echo "hello-systemd" >/home/server/localhost/@/index.html
echo "x" >/home/server/localhost/@/x.test
echo "x" >/home/server/localhost/@/x.slow
cat >/home/server/cgi/slow.sh <<'CGI'
#!/bin/sh
sleep 3
printf 'Content-Type: text/plain\r\n\r\nslow-complete\n'
CGI
chmod 0755 /home/server/cgi/slow.sh
cat >/home/server/cgi/test.sh <<'CGI'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'
grep '^Cap' /proc/self/status
( : >>/usr/local/bin/turbo ) 2>/dev/null && echo "binary: written" || echo "binary: no"
( : >/home/server/turbo.dev/written ) 2>/dev/null && echo "turbo.dev: written" || echo "turbo.dev: no"
( : >/tmp/turbo-systemd-test ) 2>/dev/null && echo "tmp: written" || echo "tmp: no"
echo "home: $(ls -A /home 2>/dev/null | tr '\n' ' ')"
if command -v unshare >/dev/null; then
	( unshare -U true ) 2>/dev/null && echo "namespace: created" || echo "namespace: refused"
else
	echo "namespace: refused (no unshare to try)"
fi
echo "umask: $(umask)"
CGI
chmod 0755 /home/server/cgi/test.sh
DX_ENTRY=""
if [ -n "${DXECHO:-}" ]; then
	DX_INSTALLED=1
	install -d -o root -g root -m 0755 /opt/turbo-dx-test
	install -o root -g root -m 0755 "$DXECHO" /opt/turbo-dx-test/dxecho
	echo "x" >/home/server/localhost/@/x.dx
	DX_ENTRY=',"dx":"dx>/opt/turbo-dx-test/dxecho"'
fi
printf '{"^":{"v":"2"},"localhost":{"":{"?":{"test":"/home/server/cgi/test.sh","slow":"/home/server/cgi/slow.sh"%s},"-":{"index.html":"1"},"!":{"S":"1"}}}}' "$DX_ENTRY" >/home/server/turbo.config
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
	-keyout /home/server/localhost/privkey.pem -out /home/server/localhost/fullchain.pem >/dev/null 2>&1
if [ -n "${CERTBOT_WRAPPER:-}" ]; then
	[ -x "$CERTBOT_WRAPPER/certbot" ] || { echo "There is no certbot executable in $CERTBOT_WRAPPER" >&2; exit 2; }
	mkdir -p "/home/server/${CERTBOT_DOMAIN:?CERTBOT_DOMAIN is missing}/@"
	cp -r "$CERTBOT_WRAPPER" /home/server/certbot-bin
	echo "test-domain" >"/home/server/$CERTBOT_DOMAIN/@/index.html"
	mkdir -p /etc/systemd/system/turbo.service.d
	printf '[Service]\nEnvironment=PATH=/home/server/certbot-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' \
		>/etc/systemd/system/turbo.service.d/certbot-test.conf
fi
chown -R turbo:turbo /home/server
chmod 0750 /home/server
install -d -o root -g root -m 0755 /home/server/turbo.dev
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
echo "== Service"
check "state" "$(systemctl is-active turbo)" "active"
PID="$(systemctl show -p MainPID --value turbo)"
check "user of the process" "$(ps -o user= -p "$PID" | tr -d ' ')" "turbo"
check "listens on 80 and 443" "$(ss -ltnpH | grep "pid=$PID," | grep -oE ':(80|443) ' | sort -u | tr -d ' \n')" ":443:80"
check "CapEff of Turbo (only CAP_NET_BIND_SERVICE)" "$(awk '/^CapEff/ {print $2}' /proc/"$PID"/status)" "0000000000000400"
check "HTTP redirects to HTTPS" "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://localhost/)" "301 https://localhost/"
check "HTTPS" "$(curl -sk https://localhost/)" "hello-systemd"
check "turbo.dev owned by root" "$(stat -c %U /home/server/turbo.dev)" "root"
check "credentials 0600 owned by root" "$(stat -c '%a %U' /etc/turbo/credentials)" "600 root"
check "login with Turbo/Admin" "$(curl -sk -o /dev/null -w '%{http_code}' --data 'u=Turbo&p=Admin' https://localhost/admin:)" "403"
check "login with the credentials of the file" "$(curl -sk --data "u=$PANEL_USER&p=$PANEL_PASSWORD" https://localhost/admin: | cut -c1-2)" "ok"

echo "== CGI"
OUTPUT="$(curl -sk https://localhost/x.test)"
for cap in CapInh CapPrm CapEff CapAmb; do
	check "$cap of the CGI" "$(echo "$OUTPUT" | awk -v c="$cap:" '$1 == c {print $2}')" "0000000000000000"
done
check "the CGI writes the binary" "$(echo "$OUTPUT" | grep '^binary:')" "binary: no"
check "the CGI writes turbo.dev" "$(echo "$OUTPUT" | grep '^turbo.dev:')" "turbo.dev: no"
check "the CGI writes in its /tmp" "$(echo "$OUTPUT" | grep '^tmp:')" "tmp: written"
check "its /tmp is private" "$([ -e /tmp/turbo-systemd-test ] && echo "visible in /tmp" || echo private)" "private"
check "the CGI sees only /home/server in /home" "$(echo "$OUTPUT" | grep '^home:')" "home: server "
check "the CGI can't create a user namespace" "$(echo "$OUTPUT" | grep '^namespace:')" "namespace: refused.*"
check "umask of the CGI" "$(echo "$OUTPUT" | grep '^umask:')" "umask: 0027"

WORKER_PID=""
if [ -n "${DXECHO:-}" ]; then
	echo "== Worker of the mode dx"
	WORKER_PID="$(curl -sk 'https://localhost/x.dx?pid=1' | sed -n 's/^PID=//p')"
	check "the worker answers" "${WORKER_PID:-none}" "[0-9]+"
	if [ -n "$WORKER_PID" ]; then
		check "user of the worker" "$(ps -o user= -p "$WORKER_PID" | tr -d ' ')" "turbo"
		for cap in CapInh CapPrm CapEff CapAmb; do
			check "$cap of the worker" "$(awk -v c="$cap:" '$1 == c {print $2}' /proc/"$WORKER_PID"/status)" "0000000000000000"
		done
		check "the same worker for the next request" "$(curl -sk 'https://localhost/x.dx?pid=1' | sed -n 's/^PID=//p')" "$WORKER_PID"
	fi
fi

if [ -n "${CERTBOT_WRAPPER:-}" ]; then
	echo "== Certbot with NoNewPrivileges ($CERTBOT_DOMAIN)"
	# localhost has a certificate: the panel is used over HTTPS, with the credentials of /etc/turbo/credentials.
	TOKEN="$(curl -sk --data "u=$PANEL_USER&p=$PANEL_PASSWORD" https://localhost/admin: | sed 's/^ok//')"
	panel() { curl -sk -H "ok: $TOKEN" -o /dev/null -w '%{http_code}' --data "$1" "https://localhost/admin:inside:$2"; }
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
check "messages with level and time" "$(journalctl -u turbo -o cat --no-pager | grep -c 'level=INFO' | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"

echo "== systemd-analyze security"
EXPOSURE_LINE="$(systemd-analyze security turbo --no-pager 2>/dev/null | tail -1)"
echo "$EXPOSURE_LINE"
EXPOSURE="$(echo "$EXPOSURE_LINE" | grep -oE '[0-9]+\.[0-9]+' | head -1)"
# 1.7 with the reference unit (6.2 before its hardening): a change that loosens it shows here
check "exposure level at most 3.0" "$(awk -v e="${EXPOSURE:-99}" 'BEGIN { print (e + 0 <= 3.0) ? "ok" : e }')" "ok"

echo "== Restart after a crash"
[ "${PID:-0}" = 0 ] || kill -9 "$PID" # 0, the PID of a Turbo that isn't running, is every process of this test for kill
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
if [ -n "${DXECHO:-}" ]; then # A worker of the Turbo that runs now, for the stop to end: it starts with its first request
	STOP_WORKER="$(curl -sk 'https://localhost/x.dx?pid=1' | sed -n 's/^PID=//p')"
	check "a worker before the stop" "${STOP_WORKER:-none}" "[0-9]+"
fi
# With a CGI in progress (it takes 3 s): systemd sends SIGTERM only to Turbo (KillMode=mixed), which lets it end.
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
	check "workers after systemctl stop" "$(pgrep -f /opt/turbo-dx-test/dxecho >/dev/null && echo running || echo none)" "none"
fi

trap - EXIT
uninstall
[ "$FAILURES" = 0 ]
