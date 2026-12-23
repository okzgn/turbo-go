![Turbo Icon](turbo.icon.nano.png)

# Turbo

![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)
![Go Version](https://img.shields.io/github/go-mod/go-version/okzgn/turbo-go)
![Status](https://img.shields.io/badge/Status-Stable-green)

A cross-platform, high-performance HTTP web server with a real-time, visual management interface. Manage unlimited domains and multi-level wildcard subdomains, SSL certificates, URI rewrites, request preprocessing, fine-grained request rate and size limiting, as well as custom aliases, headers, MIMEs, and indexes.

![Turbo GUI](turbo.gui.png)

---

## Key Features
- **High-Performance:** Built for speed and efficiency.
- **Visual Management:** Real-time, intuitive administrative interface.
- **Flexible Domain Handling:** Unlimited domains, multi-level wildcard subdomains, and aliases.
- **Security:** Integrated SSL certificate management and concurrency safety; TLS 1.3, and TLS 1.2 only with ECDHE and AES-GCM or ChaCha20-Poly1305. See [Dependencies](#dependencies).
- **Traffic Control:** Fine-grained request rate and size limiting.
- **Deep Customization:** URI rewrites, request preprocessing, headers/MIMEs, and indexes.
- **Precompressed Files:** a site can answer with the `.br` or `.gz` copy that its deployment leaves next to each file, for the browsers that accept it (off by default; "Precompressed" in the panel, `cfgZ` in the API).
- **Preprocessors in two modes:** a CGI started for each request (PHP, through `php-cgi`), or a worker that Turbo keeps running and gives the requests through its input and output, without starting a process for each one: `dx>` and its program, such as `dx-lua` for Lua scripts in a sandbox. See [§6.4 of the API](./API_SPECIFICATION.md#64-the-mode-dx-workers-that-turbo-keeps).
- **Expressions:** the value of a site's header and the target of a rewrite can be computed for each request, with a small language without loops (`EXT in ['js', 'css'] ? 'public, max-age=31536000' : 'no-cache'`), within rules that keep what the client sends out of a header and out of the host of a redirection. See [§6.3 of the API](./API_SPECIFICATION.md#63-expressions-in-headers-and-rewrites).
- **HTTP/2 Rapid Reset Mitigation:** Go's protection against the [attack](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack) (CVE-2023-44487) plus Turbo's own limit of `RST_STREAM` frames that cancel an open stream: 4 × the 50 concurrent streams, that is 200 per second and connection.

---

## Documentation

**Visual documentation (website aliases):** [turbo.okzgn.com](https://turbo.okzgn.com), [turbo-server.github.io](https://turbo-server.github.io)

**API documentation:** [API_SPECIFICATION.md](./API_SPECIFICATION.md) (in Spanish: [API_SPECIFICATION.es.md](./API_SPECIFICATION.es.md))

**Tests:** [TESTING.md](./TESTING.md): how to run them, how they are organized and what their names mean.

**Changes and upgrading:** [CHANGELOG.md](./CHANGELOG.md) ([español](./CHANGELOG.es.md)). Upgrading from v2.5.5 to v2.5.6, from v2.5.4 to v2.5.5 and from v2.5.3 to v2.5.4 only needs the binary replaced: see "Upgrading from v2.5.5", "Upgrading from v2.5.4" and "Upgrading from v2.5.3", which apply from every earlier version too. Upgrading from v2.5.2 keeps what is configured, with the exceptions that "Upgrading from v2.5.2" lists: read it first. From v2.5.1, read "Upgrading from v2.5.1" first, and then that one. From v2.5, read "Upgrading from v2.5" first, and then those two. From v2.4.4 (or from v2.4.3, as v2.4.4 changed nothing in what Turbo does), read "Upgrading from v2.4.4" first, and then those three. From v2.4.2 there are breaking changes: read "Upgrading from v2.4.2" first (from v2.4.1, "Upgrading from v2.4.1" too; from v2.4, "Upgrading from v2.4" as well). Upgrading from v2.3.rc3 also changes the `turbo.config` format (the original is kept as `turbo.config.v1.bak`) and brings more: read "Upgrading from v2.3.rc3" first.

---

## Requirements

### Operating Systems
- **Windows:** Windows 10 or later.
- **Linux:** Ubuntu and other mainstream distributions. The release binaries are static (`CGO_ENABLED=0`) and need no system libraries; a binary built with cgo needs glibc 2.34 or later.
- **macOS:** 13 (Ventura) or later, which Go 1.27 needs. Builds, and its tests pass in the continuous integration (since v2.5.2); not tried by hand.

### System Architecture
- **x86-64** (Intel/AMD 64-bit processors).
- **ARM64** (ARMv8 and later, including AWS Graviton processors).

### Dependencies
- **Go 1.27.5** (for building from source), the version of `go.mod` and of `customNetHttp/UPSTREAM`: with `GOTOOLCHAIN=auto`, the default, an older Go downloads it.
- No external runtime dependencies — Turbo is distributed as a single, self-contained static binary, except for **[Certbot](https://certbot.eff.org/)** for SSL certificate issuance. See [Commercial Version](#commercial-version).

### Minimum Recommended Requirements
- **CPU:** 1 vCPU (1.5 GHz clock speed or higher).
- **RAM:** ~128 MB for runtime or 1 GB+ to build from source.
- **Storage:** ~100 MB for binary + websites + configuration files.
- **Network:** Standard HTTP/HTTPS ports (80, 443), which need `CAP_NET_BIND_SERVICE` (or root) on Linux; other addresses can be set with `TURBO_HTTP_ADDR` and `TURBO_HTTPS_ADDR`.

---

## Installation

### From Source
```bash
git clone https://github.com/okzgn/turbo-go.git
cd turbo-go
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o turbo .   # main.go; all the code, with its tests, is in server/

# Let a standard user open ports 80 and 443 (Linux), then run it without sudo
sudo setcap cap_net_bind_service=+ep ./turbo
./turbo
```

### As a systemd Service (Linux)
[`deploy/turbo.service`](./deploy/turbo.service) is a reference unit: Turbo runs as an unprivileged `turbo` user with `CAP_NET_BIND_SERVICE` (which the programs it runs, CGIs and Certbot, don't inherit), from `/usr/local/bin/turbo`, owned by root, so a CGI can't replace it; it has a private `/tmp`, is restarted if it fails, and its messages go to the journal (`journalctl -u turbo`). It also limits what a CGI that has been taken over can do on the rest of the host: it sees no other home folder and no devices, and can't create namespaces, change the kernel's settings or make system calls outside those of a service; and the files it creates aren't readable by other users (`UMask=0027`, with `/home/server` in `0750`). If a PHP extension needs more (a system call, an address family), give it that with a drop-in (`systemctl edit turbo`). CGIs and Certbot run as `turbo` too, so a CGI can change the sites, `turbo.config` and the certificates, and read Turbo's environment, `TURBO_USER` and `TURBO_PASSWORD` included: give a site you don't trust another server. With `NoNewPrivileges`, install Certbot with apt or pip, not snap. The comments in the file explain how to install it, and PHP sessions. Its steps create `turbo.dev` owned by root, which the service needs (a CGI can't create it there to change the panel's pages; one that rewrites `turbo.config`, which the service can write, could still lead `M` to a directory with a `turbo.dev` of its own: the trust model in the unit's comments), and `/etc/turbo/credentials` (`0600`, root) with `TURBO_USER` and `TURBO_PASSWORD`, so the panel never answers with the default credentials. `systemctl stop` lets the requests in progress end, CGIs included, for up to 10 s. If you move the sites directory out of `/home/server`, change the paths of the unit too, and create the new folder's `turbo.dev` owned by root, or the service won't start.

### Supported Platforms
```bash
# Linux x86-64
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o turbo-linux-amd64 .

# Linux ARM64 (AWS Graviton, Raspberry Pi, etc.)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o turbo-linux-arm64 .

# Windows
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o turbo.exe .

# macOS x86-64
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -o turbo-darwin-amd64 .

# macOS ARM64 (Apple Silicon)
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o turbo-darwin-arm64 .
```

Releases are built with [`release.sh`](./release.sh) once `HEAD` is tagged with the version (`git tag v2.5.6 && bash release.sh v2.5.6`), with the Go of `go.mod` itself first in the PATH, not an older one that switches to it (if it is in the module cache: `PATH="$(go env GOROOT)/bin:$PATH" bash release.sh v2.5.6`); it also checks that the tree is clean, that its scripts are executable in the repository, that `customNetHttp` matches the Go version in use (see [customNetHttp/PATCHES.md](./customNetHttp/PATCHES.md)) and that each binary was built from the tagged commit, without changes and without cgo, and runs `govulncheck` on the binaries before writing `SHA256SUMS`: without `govulncheck` it stops (`TURBO_RELEASE_WITHOUT_GOVULNCHECK=1` skips it on purpose), and if anything fails it removes `dist/<version>`.

Before a release, [`deploy/real-ports-test.sh`](./deploy/real-ports-test.sh) checks a build on Linux with the real ports 80 and 443: HTTP, HTTPS redirection, HTTP/1.1 and HTTP/2, TLS versions, SNI, size limits, log messages and the exit when port 80 is taken. It needs `sudo -n setcap` and free ports; with `TURBO_BIN=<binary>` it tests that binary, for example one from `release.sh`, instead of building one. On a Linux with systemd and no Turbo installed, [`deploy/systemd-test.sh`](./deploy/systemd-test.sh), run as root with a binary, installs the reference unit as its comments say, checks it (the user and capabilities of Turbo and of its CGIs, what a CGI can write, the private `/tmp`, the restart after a failure, the stop, the journal and, with a test CA, Certbot under `NoNewPrivileges`) and removes it all. [`deploy/upgrade-test.sh`](./deploy/upgrade-test.sh) configures an earlier version from the panel (with the real ports, which v2.3.rc3 needs), replaces it with the new one on the same sites folder, checks that it serves the same, checks the credentials (the saved ones, or `Admin` from v2.3.rc3, which didn't save the password) and that `turbo.config` is migrated as the CHANGELOG says, and goes back.

### Checks Before Publishing
[`.github/workflows/ci.yml`](./.github/workflows/ci.yml) runs these checks on GitHub Actions on every push and pull request: on Linux, all of them, with the tests also under `-race`, the real-ports test, the reference systemd unit (`deploy/systemd-test.sh`) and 15 s of fuzzing per target in three parallel shards; on Windows, the tests; on macOS, the tests, without blocking yet (they pass since v2.5.2); and the workers of the mode dx (`dx/`, in Rust, with the Rust of `dx/rust-toolchain.toml`) on Linux, Windows and macOS (there, without blocking too), with Turbo's tests of `dx-lua`, every one of which must pass. [`.github/workflows/upstream.yml`](./.github/workflows/upstream.yml) fails while go.dev lists a Go of the series of `customNetHttp/UPSTREAM` newer than it, warns when that series is the older of the two that Go fixes, and every week runs `govulncheck` and, on `dx/Cargo.lock`, `cargo deny check advisories` (RustSec), warning of newer versions of mlua and LuaJIT. Before merging a change or publishing a release, run them by hand too, from the repository root, with the Go of `go.mod` (that of `customNetHttp/UPSTREAM`):

```bash
gofmt -l .                                   # no output (on Windows, check the files without CR)
go vet ./...
staticcheck ./...                            # no warnings outside customNetHttp
govulncheck ./...
gosec . ./server ./internal/expr            # the program, its package and the expressions: customNetHttp is Go's code, internal/testtools the test tools
go run ./customNetHttp/regenerate -check     # customNetHttp == Go of UPSTREAM + the patches
go test -count=1 ./...                       # on Windows and on Linux
go test -race -count=1 -timeout 60m ./...    # on Linux or WSL (see below); some 25 min, over go test's default timeout
bash deploy/real-ports-test.sh               # on Linux, with ports 80/443 free and sudo -n setcap
for d in server internal/expr; do for f in $(grep -ho '^func Fuzz[A-Za-z0-9_]*' $d/*_test.go | cut -c6-); do go test -run '^$' -fuzz "^$f\$" -fuzztime 1m ./$d; done; done
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /dev/null .
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /dev/null .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /dev/null .
(cd dx && cargo fmt --all -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo build --locked --release)
(cd dx && cargo deny check advisories)       # with cargo-deny installed
TURBO_DX_LUA="$PWD/dx/target/release/dx-lua" go test -count=1 -run TestDXLua ./server   # dx-lua.exe on Windows
```

`-race` needs cgo and a C compiler. Run it on Linux or in WSL: on Windows it needs gcc (MinGW), whose linker fails when the path of the Go installation or of the user folder has spaces. The tests compile three helper tools (a CGI, a worker of the mode dx and a simulated Certbot) in `TOOLS_BIN`, or in a temporary folder; on Windows `TOOLS_BIN` should be a short path, as Turbo rejects preprocessor paths longer than 128 bytes.

### Execution
- **Windows:** `turbo.exe` opens ports 80 and 443 without Administrator rights (Windows has no privileged ports), as long as no other program, such as IIS, uses them. To be reached from other machines, the Windows Firewall needs an inbound rule for those ports, and creating it does take an administrator (the dialog shown at the first start, or `netsh advfirewall firewall add rule`).
- **Linux:** Grant execution permissions with `chmod +x` and run it: `./turbo` (requires free ports 80 and 443, or the addresses in `TURBO_HTTP_ADDR` and `TURBO_HTTPS_ADDR`). If it cannot open the HTTP address, Turbo exits with an error.
- **Which version is running:** the first line Turbo writes says it, with the commit it was built from and the Go it was built with, for example `level=INFO msg=Starting server="OKZGN Turbo" version=v2.5.6 commit=<hash> go=go1.27.5` (under systemd, `journalctl -u turbo | grep msg=Starting`). Compare it with the affected versions of a security advisory. A binary built from the source says `version=development`, and its commit ends in `+modified` if the tree had changes (`commit=unknown` if it was built without version-control information, as from a source archive).
- **A site whose folder disappears** (a deploy that deletes and recreates `@`, an upload by FTP, a network disk that is gone for a moment) is deactivated while its folder or its `@` isn't there, and comes back with its settings, also after a restart: they stay in `turbo.config` until the site is deleted from the panel (also without its folder) or from the file. Only a folder that doesn't exist counts, one that its parent folder, listed, doesn't have: when the disk doesn't answer (permissions, I/O, a network share whose errors Windows gives as "not found"), the site stays as it is, and when the sites directory can't be read, no site is deactivated. Site names are in lower case: on Windows and macOS, the folder of a site kept without it that comes back with other capitals brings it back; any other site folder with capital letters isn't served, and is logged once. A site of `turbo.config` whose folder doesn't exist yet, or can't be read when the file is read (permissions, I/O), gets its settings when the folder can be used. The panel lists the sites kept without their folder in **Sites without their folder**, where Turbo can be told to forget them once their folder is gone (it deletes no folder; while the folder is there, with only its `@` missing, or can't be read, the settings stay): deleting the folder of a site doesn't delete the site. A site and each of its subdomains go on their own: while only the `@` of a site is missing (a deploy of the site's root), its subdomains, with their folders and their `@`, are still served, and the site's own name answers 404; a subdomain whose `@` is missing doesn't take its site with it. The subdomains of a site whose `@` isn't there are looked for only for a site that Turbo knows (active, kept without its folder, or in `turbo.config`): another folder of the sites directory with subfolders that have an `@` (a copy of a site's folder) isn't served. A site or subdomain kept like that can't be created from the panel until it is forgotten there; a site created from the panel starts with the defaults.
- **PHP:** add a preprocessor for the `php` extension with the path of `php-cgi` (for example `/usr/bin/php-cgi`, from the `php-cgi` package). Turbo sets `REDIRECT_STATUS`, so `cgi.force_redirect` can stay on; PHP gets the URL path of the script in `PHP_SELF` and `SCRIPT_NAME`, the `REQUEST_URI` that the client asked for (through a rewrite whose target has a query, without the parameters that it sets), `CONTENT_LENGTH` also for chunked bodies (Turbo reads the whole body before the script starts), and the temporary folder of Turbo (`TMPDIR`, or `TEMP` and `TMP` on Windows), where it keeps uploads (and sessions when `session.save_path` is empty, as on Windows). Checked with PHP 8.5 on Ubuntu 26.04: forms, uploads with `move_uploaded_file`, `php://input`, `header()` and `http_response_code()`, sessions, scripts that pass `WT` (504, their processes killed) and fatal errors (500, with no details while `display_errors` is off, the default). Under the reference systemd unit, `/var/lib/php/sessions` (the default `session.save_path`) is read-only: point it to a folder inside `/home/server`.
- **Lua (mode dx):** the releases don't include `dx-lua`: build it from inside the folder `dx/` (`cd dx && cargo build --locked --release`, with Rust 1.88 or later; [`dx/README.md`](./dx/README.md) says what else it needs), install it where Turbo's user can't change it (under the reference unit, owned by root, `0755` and outside `/home`, for example `/opt/turbo-dx/dx-lua`), and add a preprocessor for the `lua` extension, mode **DX**, with its path. A script returns its answer (`return "<h1>Hello</h1>"`), and gets its request in the table `REQUEST`; it can't read files, the network or the system. `dx-lua --version` gives its version and the commit it was built from (with `+modified` if its source wasn't that commit's): when a release of Turbo fixes `dx/`, build it again (see [SECURITY.md](./SECURITY.md)). Its guide is [`dx/dx-lua/README.md`](./dx/dx-lua/README.md).
- **What a CGI gets of the request:** the headers with `_` in their name don't reach it, as in Apache (`X_Forwarded_For` would become the same `HTTP_X_FORWARDED_FOR` as the `X-Forwarded-For` of a proxy in front), and `HTTP_HOST` and `SERVER_NAME` carry the host as it chose the site: in lower case, without a final dot, an IPv6 address in its canonical form, and with its port. A `Host` that isn't a host (brackets around a name, an IPv6 zone, more than one `:` outside brackets, a port that isn't 1 to 5 digits) gets 400. Through a rewrite whose target has a query, the CGI gets in `QUERY_STRING` the request's query without the parameters that the target's sets, and then the target's, and in `REQUEST_URI` what the client asked for without those parameters, as Apache and nginx give it when the client sent none of them (`addRewrite` in the API): a CGI that reads its parameters from `REQUEST_URI` (one of Go: `net/http/cgi`) finds the target's in `QUERY_STRING`.
- **Certificates:** a site's certificate is the `fullchain.pem` and `privkey.pem` of its folder, issued by Certbot from the panel (and renewed before it expires) or put there by hand. Turbo reads them again within 30 s of a change, and a pair that doesn't load (a new chain whose key hasn't come yet), or that can't even be looked at (its permissions, a network disk that doesn't answer), leaves the one in use. A name covered by several certificates gets the panel's while it is valid, then the valid one of the site of that name, then any other valid one, and an expired one only if no valid one covers it. The sites' Certbot folders (`turbo.certificates/`) share the ACME account of their e-mail, kept in `turbo.certificates/_acme-accounts/` (one that the ACME server refuses is dropped, and the next attempt makes a new one): issuing many sites doesn't run into Let's Encrypt's limit of 10 new accounts per IP every 3 hours. A subdomain issued in the folder of its domain by an earlier version gets a folder of its own there, so a renewal of the domain doesn't leave it out. When Turbo stops, the Certbot in progress is stopped and waited for, with the certificate it may be putting in place, and none starts any more; after the sites directory changes (`setM`), an attempt of the directory left puts nothing in use.
- **A certificate that isn't renewed is in the log:** Turbo renews the ones it issued at the start and once a day, from 30 days before they expire (one of less than 90 days, when it has a third of its life left). An attempt that fails is a `WARN` with the site (or the hosts of the panel), when the certificate in place expires and what Certbot said, and is tried again the next day: `level=WARN msg="Certificate not issued" site=example.com expires=2027-01-17T16:27:56Z daysLeft=25 reason="…"`. That daily pass also writes, as `WARN`, a certificate that Turbo issued and can't read, and one in use that expires soon (within 14 days, or within a quarter of its life if that is less) and that Turbo isn't renewing: put there by hand, or of a site without an e-mail. And, as `ERROR`, one in use that has expired. Under systemd, `journalctl -u turbo | grep -iE 'level=(WARN|ERROR).*certificate'` lists them. Turbo checks that it can write in the folder of the site before it asks for a certificate, so a folder of another owner is an error in the log, not a certificate issued every day and thrown away.
- **Editing `turbo.config` by hand:** Turbo checks it every 30 s and, when it changes, applies it as it is: what isn't in the file any more (a header, an alias, a preprocessor, a denied IP…) stops applying, and changes made from the panel and not saved are lost. Sites, entries and settings are applied in a fixed order, and when two clash (`R` and `W` both on, `PHP` and `php`, an alias in two sites) the first wins and the log says so. A site that the file names only through its subdomains, or as `{}` or `null`, is served as one found on disk, with `index.html` as its index; one with a `""` section has exactly what the section says (`"": {}` leaves it without an index). An entry that can't be used (a rewrite whose source doesn't start with `/`, a header too long, an alias that is an IP address…) is dropped, and the log says which and why.
- **Invalid `turbo.config`:** if `turbo.config` is there but cannot be read (permissions, a broken symbolic link, a folder with that name) or is not valid JSON (for example after a manual edit), Turbo does not start: it exits with code 1 and writes to `stderr` the file, the line and column of the error and the backups (`.bak`) next to it (never the password hash). The same happens if the sites folder cannot be read. Only a missing `turbo.config` means a new installation, with the defaults. If the file breaks or disappears while Turbo is running, the configuration in use is kept and the log says so. Under systemd (`deploy/turbo.service` restarts it on failure) the service keeps restarting until the file is fixed; `journalctl -u turbo` shows the message. The same happens if `turbo.config` is not a JSON object (`null`, an array…). A single setting that can't be applied (out of range, or of another type) does not stop Turbo: its default is used and the log says which key and why (the password hash is never shown). The exception are the settings that guard the panel, `PA`, `U` and `PH` (or `P` without `PH`): if one can't be used (also with a control character, such as an escaped `\n`), the file counts as invalid, because its default would open the panel to every host or bring back `Turbo`/`Admin`. So does a key of the section of a site that is no list (`"? "` or `"Preprocessors"` for `"?"`: the lists are `!`, `=`, `$`, `.`, `?`, `-` and `&`), unless the file is of a later schema. So does a site, or a list of a site, that isn't a JSON object, or a list written in a site outside its `""` section (`"example.com": {"?": {…}}` instead of `"example.com": {"": {"?": {…}}}`): skipped, the site would be served without its preprocessors, its scripts as text. So does the key of a site or of a subdomain that isn't the name of its folder, a host name in lower case (`Example.com`, `example.com.`, one with a space), with `*` where the folder of a wildcard has `#`, for the same reason. So does a whole `turbo.config` whose `M` names a directory that doesn't exist or can't be listed. So does an `M` with a control character: in JSON a backslash starts an escape, and `"D:\turbo"` holds a tab (write `\\` or `/`). A preprocessor of `turbo.config` that can't be used (a program that isn't there, a control character) makes its extension answer 500, and one whose extension can't be used does the same with the extension it was meant for (`"php "`, `"php."`, `"*.php"` or `"blade.php"` close `php`), unless the file has an entry of that extension that can be used; a key that no extension can be read from only gets a warning in the log. Numbers may be written as JSON integers (`"MBB": 5242880`) or as strings.

---

## Getting Started

Once Turbo is running, access the admin interface (GUI) at:

- `http://localhost/admin:`
- `http://<your-server-ip>/admin:`
- `http://<your-domain>/admin:`

**Default credentials:**
- **Username:** `Turbo`
- **Password:** `Admin`

> Change the default credentials immediately after your first login, **or compile from source**. See [GUI section](https://turbo-server.github.io/#Get-started-on-interface). While they are in use, Turbo warns about it at startup, and the password `Admin` opens a session only from the machine itself, by one of its names (`localhost`, a loopback address or a host of `PA`; a page of another name can't use it): at `http://localhost/admin:`, or through an SSH tunnel to Turbo's HTTP port (`ssh -L 8080:localhost:80 <user>@<server>`, then `http://localhost:8080/admin:`). Elsewhere, the login page says so; to sign in from elsewhere the first time, set `TURBO_PASSWORD`. A proxy on the same machine must send `X-Forwarded-For` (in nginx, `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`), `Forwarded` or `X-Real-IP`, or Turbo takes its clients for the machine itself. After 5 failed logins from the same IP within 10 minutes, that IP must wait before trying again (1 minute, then longer, up to 15); the IPv6 /64s of a /48 share a limit of 20, which a client that signed in correctly in the last 12 hours skips. A new password needs 12 to 64 bytes. A session ends after 10 minutes without requests, and 12 hours after the login at most; changing the user or the password, or **Close every session** (in **General settings**), ends every session, and the browser that did it goes on with a new one. The fifth wrong current password in a session (in the settings, or in an action that asks for it) ends that session.

**Give the panel a host of its own.** Without any entry in `PA` (by default `PA` is empty) the panel answers on every host, the sites' included, so a page served by Turbo on a site's host (uploaded by a customer, or compromised) shares the panel's origin and could use the administrator's session. With networks and no host, the panel answers only on an IP address or `localhost`, never on a name: a page whose name resolves to Turbo (DNS rebinding) would otherwise reach it from the browser of someone in those networks. Turbo warns about both at startup. With networks and no host, the IP addresses and `localhost` are the panel's hosts: a site `*` (which serves the requests by IP address) or `localhost`, or an alias `localhost`, would share the panel's origin, so the panel refuses a new one, and Turbo warns about one that is there (in `turbo.config`, or a folder on disk) when it reads its configuration, when a site appears and when `PA` is set. The recommended setup is a host name that serves no site, only for the panel, for example `admin.example.com` with its own certificate: set it in **Where the panel answers** (`PA`), optionally together with the networks allowed to reach the panel (with both, a request needs both). Turbo refuses a `PA` host that serves a site, and a new site, subdomain or alias that would serve the `PA` host. A site folder created on disk for the `PA` host is still activated (the disk is where sites come from), and the log warns that the panel shares its origin with it: remove or rename that folder. Every error page is sent with a `Content-Security-Policy` that allows no scripts, on every host, so an error template can't run code on the panel's origin; on a `PA` host, so is everything other than the panel's own pages. A `Content-Security-Policy` among a site's headers is sent next to Turbo's, never in its place. Changing an error template or a character replacement needs the current password, as the settings do, and so do a site's MIME types and headers, which can make one of its files run as a page. So do deleting a certificate and what stops its renewal (removing a site's e-mail, changing a DNS adapter).

**HTTPS for the panel's host:** in the panel, **Panel certificate** has Certbot issue a certificate for the hosts in `PA` (by HTTP on those hosts, or with a DNS adapter), and Turbo renews it like the sites' ones. You can also put one by hand in the `turbo.panel` folder of the sites directory (`fullchain.pem` and `privkey.pem`; Turbo reads them again when they change, but doesn't renew them), or put a TLS proxy in front of Turbo for that host. With a certificate and HTTPS open, the panel redirects HTTP to HTTPS and, on its own host, sends `Strict-Transport-Security` (one year). Once no certificate covers that host (its files removed, or the sites directory moved to one without `turbo.panel`), the answers there carry `max-age=0`, so that the browser can come back by HTTP: copy `turbo.panel` to the new sites directory to keep the panel on HTTPS. A certificate put by hand that has expired still covers the host for Turbo: the panel goes on redirecting to HTTPS with the year of HSTS, and a browser refuses that certificate without a way through, so replace it before it expires (the log says it every day from 14 days before). Over plain HTTP, the credentials and the session travel in clear text.

**Notes:**

- An example `turbo.config` is in [`server/testdata/config/v2-example.json`](./server/testdata/config/v2-example.json). Running Turbo in the root of the repository leaves nothing for git: `turbo.config`, its copies, the certificates, `turbo.certificates/`, `turbo.panel/` and the logs are in `.gitignore`.
- The repository has one sample site, [`localhost/@/index.html`](./localhost/@/index.html): run from the repository root, Turbo serves it at `http://localhost/` (by default, the sites directory is the working directory).
- A site is a folder of the sites directory named as the host it serves (the exact name routed to your server, or `localhost` when running locally), with a folder `@` inside for its public content. Turbo activates it by itself, at start and every 30 s, also without a `turbo.config`; "Add site" in the GUI creates that folder. A request by an IP address is served by the site `*` (the folder `#`), if there is one: a site named as an IP address (`192.168.1.10`) is never reached, so "Add site" refuses one, and a folder named so is activated with a warning.
- The **GUI can be customized or fully replaced**: copy the [`turbo.dev`](./server/turbo.dev) folder (in `server/` in the repository) to the sites directory and modify its files. Each file there replaces the embedded one; files that are missing are served from the binary. The embedded pages are sent with a `Content-Security-Policy` that lets them run only their own script and style; Turbo can't know the scripts of a page of your own, so it sends it only with `frame-ancestors 'none'`. Give it a policy in its `<head>`, for example `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; object-src 'none'; base-uri 'none'">` with its scripts and styles in files of the folder, or with their hashes in `script-src` and `style-src`.
- On Windows, use [`rsrc`](https://github.com/akavel/rsrc) (installed beforehand) to generate a `.syso` file from `turbo.windows.manifest` and `turbo.icon.png`, then link it with the executable to produce an `.exe` with a custom icon. The published `turbo-windows-x64.exe` is built by `release.sh` without them.
- **Sites directory:** by default, the working directory; `TURBO_DIR` sets another one; with it, an `M` that is `{TURBO_CURRENT_DIR}` in the `turbo.config` of that directory (what a save wrote when Turbo was started from it) isn't followed to the working directory, and the log says so; one with a folder after it (`{TURBO_CURRENT_DIR}/sites`) is followed, to that folder of the working directory. `M` (and `TURBO_DIR`) may be relative to the working directory or use `{TURBO_CURRENT_DIR}`, and `M` is saved as written, so the configuration can be moved to another machine. If the directory is changed from the GUI and the configuration is saved, the `turbo.config` of the starting directory keeps a pointer to the new one; if that file had a whole configuration, it is first copied next to it (`turbo.config.<date>.bak`). A `turbo.config` that only points to its own directory (what saving could leave before v2.4), or to one that doesn't exist, has no `turbo.config` or an unusable one, or points back to it, stops Turbo from starting: restore one of its `.bak` copies, or make that directory available again. A whole `turbo.config` whose `M` names a directory without `turbo.config` applies there, with its sites, which are those of that directory: the next save writes it there and leaves a pointer here (after copying the whole one), so edit the one there afterwards; until that save, a change to this one is read at the next start. A whole `turbo.config` whose `M` names a directory that doesn't exist (a disk not mounted yet) or can't be listed, or one with a `turbo.config` that can't be used (invalid, or with pointers that lead back), stops Turbo from starting too, and a reload keeps the configuration in use; changing the directory from the GUI checks the same before changing anything, and refuses a directory whose `turbo.config` leads back to the one in use (a copy of the sites folder whose `M` still names the original: change that `M`, or delete that `turbo.config`). An `M` that names a directory that isn't there yet is tried again in each reload, and followed once it is: until then, `turbo.config` is read again in each reload (every 30 s), and its warnings are written again. A whole `turbo.config` whose `M` names a directory with a `turbo.config` of its own is followed like a pointer: that one applies, and the credentials of the first stay where it has none. Turbo follows at most two directories counted from the starting one, at the start and in every reload, and a directory it leads to is put in use only together with its configuration, all at once: until then, the one in use stays as it is. If the `turbo.config` of the starting directory is a symbolic link to that of the new one, saving leaves it whole. Changing to a directory without `turbo.config` from the GUI keeps the settings in use (global settings, credentials, denied IPs, replacements and responses), which are written there with the next save; one with `turbo.config` applies it whole, and the panel says what changes of `PA` and of the credentials.
- **Environment Variables:**
  - `TURBO_USER`, `TURBO_PASSWORD`: panel credentials. They take priority over the configuration. Set but empty, Turbo does not start, nor with a `TURBO_USER` of more than 24 bytes (UTF-8: `ñ` or `é` count as 2) or with control characters (it is saved as `U`, which can't be one), nor with a `TURBO_PASSWORD` of more than 64 bytes or with control characters. With the password still `Admin`, whatever the user, or with fewer than 12 bytes, Turbo warns at startup.
  - `TURBO_DIR`: sites directory.
  - Certbot and its hooks get Turbo's environment without these variables (`TURBO_*`).
  - `TURBO_HTTP_ADDR`, `TURBO_HTTPS_ADDR`: listening addresses (`host:port`, `:port` or just the port; by default `:80` and `:443`), for example to run Turbo behind a proxy. Redirections to HTTPS go to the port of `TURBO_HTTPS_ADDR` when it is not 443. The two can't be the same address (the same port, and the same host or one of them on every interface): Turbo doesn't start.

  Credentials can also be changed via the GUI: saving the configuration stores the username and a PBKDF2 hash of the password in `turbo.config`.
- A request for a path ending in `/index.html` is redirected (301) to its folder (`./`), as Go's file server does, where `index.html` is the index that its folder serves (an index of the site, with no other index of that folder before it) and the path wasn't rewritten; elsewhere the file is served. A folder requested without its final `/` (`/docs` for `/docs/`) is redirected to the same path with it (301; 308 for a method other than GET and HEAD, which keeps its method and body), so that the relative links of its index work.
- **Downloads and `WT`:** `WT` (10 s by default) is the time of a whole response, and also how long a CGI may run: a file that a client takes longer than that to download is cut. `WFT` ("File write" under "Time for each request") gives the files of the sites their own time, apart from `WT`: set it (for example `10m`) if your sites serve large files. Its default, `0s`, leaves `WT`.

**Logs:**
- To log the IPs blocked by the rate limiter and the failed-login lockouts (one line per block, not one per rejected request; requests rejected by `CGL` are not logged), create an accessible file (a regular one: a pipe isn't opened) named `turbo.denials` in the sites directory; to log every access to every file or route on the server, create one named `turbo.visits`. Turbo checks for these files every 30 seconds, so logging starts (or stops, after deleting the file) within that time; a file rotated by renaming it (logrotate's `create`) is noticed then too, and the new one is used. A line of `turbo.denials` is who (an IP address, the network of a lockout or of a count of the limiter that a client shares with it, or `*` for the new clients that share one once there are too many), when (Unix seconds) and what (`conn denial`, `login denial <time>`, `session closed after 5 wrong current passwords`); one of `turbo.visits` is `Visit`, the client's address and port, when, the method, the host and the URL. Fields with spaces or control characters (an HTTP/2 path may have them) are written quoted and escaped, and an empty one (the host of an HTTP/1.0 request without `Host`) as `""`. Do not create these files if logging is not needed, as they can grow very large.
- **Privacy:** for every request that reaches Turbo's handler, `turbo.visits` records the client IP, the time, the method, the host and the full URL with its query string, including the requests to the GUI. It never records request bodies. It does not record everything: requests answered by the rate limiters (429, 503), connections closed on arrival from a blocked IP, and requests rejected before the handler because they are malformed or too large (400, 414, 431) are not in it; the blocks and the failed-login lockouts are in `turbo.denials`.
  - The GUI sends its parameters, including the current password (`b`) of the general settings, in the request body, so they do not appear in the URL or in `turbo.visits`. The exception is `hardUpload`, which sends the site and subdomain (`s`, `d`) in the URL, as they aren't sensitive; its password goes in the body, before the files, so that it is checked before they are read.
  - An API client that put the password (or any other sensitive value) in the URL would leave it in `turbo.visits`: send the parameters in the body (`application/x-www-form-urlencoded`), as the GUI does.
  - Treat `turbo.visits` as sensitive: restrict its permissions, do not share it, rotate or delete it, and do not commit it to version control (both log files are in `.gitignore`). Nothing is logged if the file does not exist.
- Any other message (startup, configuration, sites, certificates, errors) goes to `stdout` with a level and a timestamp (`time=… level=INFO msg=…`); under systemd, to the journal. The exception is the message of an invalid `turbo.config` at startup, which goes to `stderr`. The errors of the connections (failed TLS handshakes from scanners, clients without SNI or with a host without certificate, connections closed because their IP is blocked, malformed HTTP/2 frames…) and those of the CGIs (a client that went away) are grouped by kind: the first of each kind is logged at once, and then at most one line a minute with the count and the last one, so that they can't fill the log. So is what the CGIs and the workers of the mode dx write to their standard error (the warnings of a PHP with `log_errors` on, a `print` of `dx-lua`): each line, cut at 4 KiB, goes after the name of its program in brackets, and its kind is its first words; to keep every line of PHP, have it write them to a file (`error_log`).

---

## Known Limitations
- This version was tested on Ubuntu 26.04 LTS (in WSL 2) and on Windows 11, x86-64, and its continuous integration also runs on GitHub's Ubuntu runners, where it installs and checks the reference systemd unit (`deploy/systemd-test.sh`). PHP 8.5 and Certbot against a test CA were last checked by hand with v2.4. The ARM64 Linux binary was run under QEMU user emulation, not on ARM hardware. macOS builds, and its tests pass in the continuous integration (GitHub's macOS runners), but it hasn't been tried by hand. Alpine and Amazon Linux have not been tested with this version (earlier versions were, extensively); `deploy/real-ports-test.sh` checks a build on any Linux.
- Admin interface (GUI) not extensively tested on older OS versions or old browsers.
- On Windows, the `0600` with which Turbo writes `turbo.config`, its copies and the certificate keys has no effect: the files get the permissions (ACL) of their folder, so restrict who can read the sites directory.
- Behind a proxy, Turbo sees the proxy's address as the client IP: the rate limits, the shares of the CGIs' slots (`CGP`), output and request bodies, denied IPs, logs, `PA` networks and the binding of panel sessions to an IP all see only the proxy, and 5 failed logins through it lock every client out of the panel, the administrator included, for up to 15 minutes, while a correct one makes every client through it trusted for 12 hours (the PBKDF2 slot kept for the administrator). A proxy on the same machine that sends neither `X-Forwarded-For`, `Forwarded` nor `X-Real-IP` makes its clients look like the machine itself, the only place where the default password signs in (see Getting Started).
- The checks for the file names Windows treats specially (a final `.` or space, `:`, device names such as `CON` or `COM1`, 8.3 short names, and the characters `<>"|?*` and control characters) apply on Windows and, on Linux, where the sites directory was found to take a name in other capitals for the same file (a volume of Windows: NTFS, FAT or an SMB share; looked at on each reload with the folder of a site, and logged). There, rewrites ignore case too, as on Windows and macOS. A site folder that is itself a mount of another kind than the sites directory isn't looked at on its own. Whatever the file system, in a site with preprocessors a path with `~` and a digit, with `:`, or with an extension outside ASCII answers 404, so that a script is never served as text under another of its names. File upload and index names apply the checks on every system.
- When Turbo stops, it gives the requests in progress up to 10 s; then it closes their connections, which ends their CGIs with whatever they started, and waits up to 3 s for them to be gone. A CGI that starts a process in a session of its own (`setsid`, a daemon) escapes its process group: under the reference unit, systemd kills it (`KillMode=mixed`), and on Windows its Job Object does.
- A site's `@` that is a symbolic link is followed (a deploy that points `@` at a release folder works), so whoever can write in a site's folder, not only in its `@`, can point it anywhere Turbo can read, `turbo.config` and the certificate keys included: give such a folder only to whom you would give the server.
- Error pages are sent with a `Content-Security-Policy` that allows no scripts and sandboxes them: an error template can use its own styles and `data:` images, not external stylesheets, fonts or images.
- A CGI ends when its client goes away, also when an HTTP/1 client only closes its sending side after the request, as some command-line tools do (`nc -N`): the CGI is killed and the connection is closed without a response.
- A preprocessor is run as `php-cgi` expects: without arguments, in the folder of its own executable, and with the script in `SCRIPT_FILENAME`. An interpreter that takes the script as an argument (`python3`, `perl`) doesn't work as one without a wrapper.
- A worker of the mode dx serves one request at a time, has its whole body in memory (`dx-lua` takes up to 8 MiB, and answers 413 beyond: with the 16 MiB of its Lua state, and its answer copied out of it, up to some 40 MiB a worker while it answers, besides the scripts it keeps in memory, up to 16 MiB, and what a script reaches of the 256 MiB of stack that each worker reserves: a recursion through `string.gsub` down to LuaJIT's limit leaves some 116 MiB of it in use on Linux until the worker ends, times the workers that `CGP` lets run), and lives between requests: it is shared by every site that names its program, so it must keep nothing of a request for the next (`dx-lua` makes a new Lua state for each). It reads its script by the path Turbo checked, after the check, as a CGI does. A worker stops a script when `WT` is over only if it watches `DX_TIMEOUT_MS`, and only between the steps of the script: one held inside a single call (a Lua pattern that backtracks, a sort) goes on until Turbo kills its worker at `WT` (504); with `WT` at 0 nothing stops it. A new version of a worker's program is used once its workers end: 60 to 120 s after their last request, or when Turbo restarts.
- The headers of a site win over those of its CGIs: a header that the site sets replaces, whole, the CGI's header of the same name. With `Set-Cookie` or `Vary` among a site's headers, those of its CGIs are lost. A header whose expression gives nothing doesn't take the place of the CGI's, and the headers that the expressions read are added to the CGI's `Vary`.
- An alias whose host falls under the domain of a site (`m.example.com` with the site `example.com`) is refused, also when no subdomain serves that host, and is dropped, with a warning, when the folder of that site appears. With a site `*`, every alias is taken for a host of a site.
- The request bodies of the CGIs that don't fit in memory (1 MiB each, 32 MiB in all) wait in temporary files, up to 1 GiB in all or, if more, 16 bodies of `MBB`: beyond that, a request with a body for a CGI gets 503 with `Retry-After`. A body is kept until its CGI has ended, and a client (an IPv4 address or an IPv6 /64) may take a quarter of each of those two totals, an IPv6 /48 half: beyond its share of the memory its bodies go to files, and beyond that of the files its requests get that 503. Behind a proxy, every client shares the proxy's quarter.
- "Delete SSL" deletes the certificate files of a site, both or neither (not while Certbot issues or renews it: then it answers 400, and the certificate can be deleted once Certbot is done) and, when the site's HTTPS is on, asks whether to stop using the certificate too. If it stays in use, it does until another one is installed or Turbo restarts; if not, the site has no HTTPS, and isn't redirected to it, until another certificate is installed.
- Turbo doesn't compress its responses: with precompressed files on for a site, it serves the `<file>.br` and `<file>.gz` that are next to each file, without comparing their dates with the file's. A copy left behind when its file changed is served, old, to the browsers that accept it: a deployment makes the copies again, or deletes them.
- An HTTP/2 connection has 1 s to send its preface and its first `SETTINGS` (Go gives 10 s and 2 s): a client on a very slow or lossy network, where a single retransmission takes longer, has its connection closed and has to open another one.
- If Turbo ends abruptly (it is killed, or it crashes), nothing of Turbo ends the CGIs still running. Under systemd, the reference unit (`KillMode=mixed`) has every process left in its group ended; started by hand, a CGI that hangs keeps running until it ends or is killed.
- The output of a CGI waits for a slow client in memory (up to 1 MiB per response and 64 MiB in all, besides one piece of each response that has nothing waiting, so that every CGI goes on) and then in temporary files of 32 MiB in Turbo's temporary folder, without a name (a Turbo that stops, however it stops, leaves none behind; on Windows they have a name while they are open, which no other process can open, and are deleted when closed, so one may be left by a machine that loses its power), each deleted as soon as it is sent (up to 256 MiB per response and 1 GiB in all, measured on disk), so the CGI frees its slot (`CGP`) when it ends. Once a CGI that goes on has been quiet for 100 ms, what it wrote is flushed to its client, and from then on what it writes is flushed at once: server-sent events and progress work; a CGI that ends sooner is sent whole (with its length, if it is shorter than 2 KiB). A client (an IPv4 address or an IPv6 /64) may take a quarter of each of those totals, and a /48 half. Beyond those limits a CGI waits for its client, and at most a quarter of the slots (at least one; half for a /48) may wait for responses of one client that are over their limits or its share: a response that would wait beyond that is cut, which a client that downloads several large outputs at once over a slow connection may notice. A CGI that waits only because other clients took the totals is never cut; it goes on as its client reads. An HTTP/2 connection where nothing can be written for 30 s is closed, with every request on it.
- The expressions of headers and rewrites check where each piece of what they give may go, not what was meant: a list of allowed origins that is too wide, or a wrong condition, isn't caught. `Refresh`, `Location` and `Content-Location` don't take `SUBDOMAIN` nor `FIRST_SUBDOMAIN`; in another header that names an origin or a URL (`Access-Control-Allow-Origin`, `Content-Security-Policy`, `Link`), write a `.` and a domain of the site's after them. One that fails for a request answers 500, and one that reads a header or a cookie adds it to `Vary`, so a cache keeps a copy of the response for each value of it.

---

## Commercial Version

The commercial license includes the following features:

- **More powerful features:** Integrated SSL certificate issuance, smarter rate-limiting and routing engine, and **updated `customNetHttp`**.

Interested in the commercial version? Contact:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact

---

## Architecture & Design Philosophy

Turbo is engineered as a high-performance, single-binary solution with a focus on efficiency, developer experience, and architectural integrity.

*   **Real-Time Admin Interface:** Turbo provides a fully embedded, zero-dependency Web GUI, enabling real-time management of domains, SSL certificates, and traffic policies without requiring external tooling or complex deployments. See [Dependencies](#dependencies). It is not intended to be used through API.

---

## Contributing

1. **Report Issues:** Found a bug (not a vulnerability: see 3)? Open an issue and include:
   - **Steps to reproduce:** A clear, step-by-step description of how to trigger the issue.
   - **Expected behavior:** What you expected to happen.
   - **Actual behavior:** What actually happened, including any error messages or logs.
   - **Environment:**
     - OS and version (e.g., Ubuntu 22.04, Windows 11)
     - Architecture (e.g., x86-64, ARM64)
     - Environment/Image/VM description (e.g., RAM, disk space, running processes, capabilities, limitations...)
     - Go version (if building from source)
     - Relevant Turbo configuration files, denial logs, visit logs (redact sensitive data before sharing)
     - Turbo version and commit (the first line Turbo writes: `version=` and `commit=`)

2. **Suggest Features:** Describe your use case and expected behavior in a GitHub issue.

3. **Security Concerns:** See [SECURITY.md](SECURITY.md). Report every vulnerability privately, never in an issue: from the repository's *Security* tab (**Report a vulnerability**), or through the contact forms, and await our response and decision before disclosing anything publicly:
   - https://okzgn.com/#contact
   - https://okzgn.github.io/#contact

---

## License

Turbo uses a dual licensing model.

* **Open Source (AGPL v3):**

    This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License (AGPL v3) as published by the Free Software Foundation. If you modify this software and offer it as a service over a network, you must release your modifications under the same license. See: https://www.gnu.org/licenses/agpl-3.0.html

* **Commercial License:**

    For those who intend to use Turbo in a proprietary project, integrate it into a closed-source product, or opt out of the AGPL v3 requirements, a commercial license is available for purchase.

    For commercial licensing inquiries, please visit one of the following:
    - https://okzgn.com/#contact
    - https://okzgn.github.io/#contact

* **Third-Party Components:**

    The panel's font is Karla, Copyright (c) 2011-2012, Jonathan Pinhorn (jonpinhorn.typedesign@gmail.com), with Reserved Font Names 'Karla', under the **SIL Open Font License, Version 1.1**: see [`LICENSE.Karla.txt`](./LICENSE.Karla.txt).

    The `customNetHttp` package contains the Go standard library `net/http` of Go 1.27.x (the exact version is in `customNetHttp/UPSTREAM`) with Turbo's patches, described in [`customNetHttp/PATCHES.md`](./customNetHttp/PATCHES.md). It is distributed under the **BSD 3-Clause License**. Please refer to the `customNetHttp/LICENCE`, `customNetHttp/PATENTS` and `customNetHttp/NOTICE` files within that directory for full details and attribution.

---

Copyright (C) 2026 [OKZGN](https://okzgn.com)
