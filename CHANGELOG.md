# Turbo changelog

[Español](CHANGELOG.es.md)

- **To upgrade:** back up the sites folder, `turbo.config` included, and read "Upgrading" of every version newer than yours, from the oldest to the newest. Then stop Turbo, replace the binary, start it and read its log. `dx-lua` is built and replaced apart, if you use it.
- **To go back:** put the previous binary back. "Upgrading" of v2.4, and of each version since v2.5, says what else it needs.
- **`turbo.config`** has had the same format since v2.4. An older one is converted, and the first save from the panel keeps the original as `turbo.config.v1.bak`, which going back to v2.3 needs.
- **Binaries:** v2.5.2 was the first release with binaries after v2.3.rc3; the versions between them are commits of `main`, and v2.5.4 and v2.5.5 are tags without binaries. The published ones are static and built with the latest patch of Go 1.27: check the download with `SHA256SUMS` ([SECURITY.md](SECURITY.md#checking-a-download)).

## v2.8.0

- **Automatic certificates:** Turbo asks Let's Encrypt for the HTTPS certificates of the sites and of the panel, and renews them, without Certbot. Subdomains and aliases share the one of their domain. Turn it on in **Certificates**, for every site or only for those that you choose ([README](README.md#certificates)).
- **Certbot** still works as it did, in the sites that you leave in the manual mode, and for the wildcards.
- **A new panel:** the menu at the side, each site with its settings in tabs, an address for each page, every question of a change in a single form, and the limits changed together. It follows the light or dark theme of the system, and works on a phone. The API hasn't changed.
- **The panel is made of modules** of JavaScript and CSS, without anything to install or to compile ([how it is made](server/PANEL.md)).
- **`TURBO_ACME_CA`** sets another authority, such as the test one of Let's Encrypt.

### Upgrading

- Nothing changes until you accept the terms of Let's Encrypt in **Certificates**, or say there that you keep doing it by hand: meanwhile, the panel shows a notice. Then use "Save configuration".
- The certificates in use stay until they are due for renewal. The sites with a DNS adapter stay with Certbot.
- **A copy of `turbo.dev` in the sites directory** is still served, in the place of the new panel. Move it away, and make your changes again over the new files: `admin/m.css` is no longer used.
- **To build it,** Go downloads now the modules of `go.mod`: `acmez`, and three of `golang.org/x`.
- **To go back to v2.7.0,** which doesn't know the automatic certificates, ask first for one with Certbot in the sites that only have an automatic one (**HTTPS**: "Switch to manual", and "Create"), and in the panel if it has a host of its own (the same, in **Certificates**): without it, they lose their HTTPS. v2.7.0 ignores the new settings of `turbo.config`, says so in the log, and drops them when it saves.

## v2.7.0

Two big changes. There was no v2.6: what it was going to have is here.

- **A user for each site:** on Linux and Windows, the scripts of each site run with a system user of its own, which Turbo makes: they can't read other sites, `turbo.config` nor the keys of the certificates. For that, Turbo starts as root or as administrator. Without it, **scripts don't run** unless you allow it.
- **Reverse proxies:** any path of a site can be answered by another server or an internal port, which the visitor doesn't see.

### Upgrading

**On Linux, with the reference unit**

- Copy the sites folder, and replace the binary **and the unit** ([`deploy/turbo.service`](deploy/turbo.service)): `sudo cp turbo.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl restart turbo`. Take what you had changed in the old one to the new one, or keep it in a drop-in (`systemctl edit turbo`). With the old unit, or a `User=` of yours, sites are served, but their scripts answer 500.
- The permissions change at the first start: `/home/server` and the folder of each site become `0711`, and each `@`, `0750` with the group of the user of its site. What you keep next to the sites (a copy, a key) could be read by other users of the machine if its own permissions let them: the log says so. The private keys and `turbo.config` are closed again every 30 seconds, also those that you put there by hand.
- Someone who edits the sites as a member of the group `turbo` can no longer enter each `@`. Copy the files as root, and give them back with `sudo chown -R turbo:turbo /home/server`: Turbo sets the rest.

**On Linux, started in another way**

- Put the binary where only root can change it (`/usr/local/bin`), and start it with `sudo` from the sites folder. Turbo answers the requests with the user that owns that folder; if it is root, with a new one, `turbo`. To go on without root, `TURBO_SCRIPTS_WITHOUT_ISOLATION=1` runs the scripts as until now.

**On Windows**

- Replace the program, and start it from a console opened with "Run as administrator", in the sites folder or with `TURBO_DIR`; or [as a service](README.md#as-a-windows-service), without WinSW nor NSSM. To go on without administrator rights, set `TURBO_SCRIPTS_WITHOUT_ISOLATION=1`.
- Keep the program where only administrators can change it, such as `C:\Program Files\Turbo`: it runs as administrator, and the log warns if someone else can put another one in its place.
- If Turbo doesn't take your sites folder, it writes the order that lets it (`icacls … /grant …`). It never takes the root of the disk of Windows, `C:\Program Files`, `C:\ProgramData`, the whole folder of a user nor a folder of the network: in one of these, sites have no users.
- The program of a preprocessor has to be in a disk of the machine: the user of a site has no access to the network folders.
- The first time, look at whether the firewall lets the visitors in: it is another account that opens the ports.
- With certificates of Certbot: as administrator, Turbo doesn't run it while users that aren't administrators can change `C:\Certbot`, where it reads its `cli.ini`. If that folder was there already, the certificate says how to close it.
- The `@` of a site whose scripts can write all of it gets an empty file `turbo.keep`, which they can't delete.

**On macOS**

- Sites have no users there: start Turbo without `sudo`, with `TURBO_SCRIPTS_WITHOUT_ISOLATION=1` if it has scripts. As root it no longer runs any.

**Scripts, on Linux and Windows**

- **Where they can write:** the sites that already had preprocessors go on writing in the whole `@`. In a new one, only in the folders of **Writable folders** (`cfgD`). Once you know which ones an old site needs, choose them there: that is what keeps a script from changing the others.
- **PHP:** in `php.ini`, `session.save_path = "${TMPDIR}"` (`"${TEMP}"` on Windows). The open sessions are lost: PHP doesn't take those of another user.
- **Programs in a closed folder** (`php-cgi`, `dx-lua`): every user has to be able to go through it. The log says which one isn't, with the order that solves it.
- **What counted on the user of Turbo** stops working: folders out of the sites in which a script wrote, tasks of cron, or a database that lets in a user of the system without a password. The new one is in **User**, in each site, and you can give it another name.
- **Files that a script makes with `0600`**, on Linux, aren't served: Turbo can't read them. They answer 503, and the log says so.
- A script no longer signs in to the panel with the default password.

**API and `turbo.config`**

- `turbo.config` gets `D` in the `!` of each site. In the queries, `!` has `D`, `U`, `UI` and `UK` too, and `.`, `ISO` and `DEF` ([API](API_SPECIFICATION.md#85-operational-detail-the-user-of-each-site-cfgu-cfgk-cfgd)).
- `.` has two settings more, `BT` and `BR`, those of the proxies.
- `addRewrite` takes `proxy>http://…`, and `proxy>=…` with an expression. They are in the same list, `=`: a client that reads it can find them ([API](API_SPECIFICATION.md#proxies)).
- Adding or deleting a rewrite in the endpoint of a proxy, or inside it, needs the current password. `delRewrite` takes it in `b`.
- Turbo makes the challenges of Certbot in `turbo.certificates/.webroot`, no longer in the `@` of the site. On Windows as administrator, Certbot's folder is `C:\ProgramData\Turbo\certificates`, and it makes a new account of Let's Encrypt.
- The workers dx are shared only by the sites with the same user: there may be more. The idle ones have a common limit, `CGP`.

**To go back to v2.5.6**

- Put back the binary and, on Linux, the unit and the permissions: `sudo systemctl stop turbo`, `sudo chown -R turbo:turbo /home/server && sudo chmod 0750 /home/server` and `sudo install -d -o root -g root -m 0755 /home/server/turbo.dev`. On Windows, delete the service first, if you made it: v2.5.6 can't be one. The sites folder keeps the permissions of v2.7.0: the user that started it can go on with it, and another account that ran v2.5.6 has to be given it again (`icacls … /grant …`).
- `turbo.config` works as it is, but v2.5.6 drops the proxies, `BT`, `BR` and the writable folders, with a warning in the log, and loses them when it saves: keep a copy of it. The paths that a proxy took are answered by the files of the site. Without the copy, coming back to v2.7.0 finds no proxies, and lets the scripts write again in the whole `@` of each site with preprocessors.
- The accounts `tb-…` can stay, as nothing runs with them. Before going back, empty the passwords that you gave in **User password**: an account keeps its own.

### New

- Panel: **User**, **User password** and **Writable folders**, in each site and subdomain (`cfgU`, `cfgK`, `cfgD`). A subdomain uses the user of its site until you give it one.
- Panel: a notice stays on top while the sites have no users of their own, and another one while the password is the default one.
- On Linux as root, and on Windows as administrator, Turbo is two processes: a small one with privileges, which doesn't read what comes from the network, and the one that answers the requests, without them.
- On Windows, Turbo can be a service by itself, with its messages in the Event Viewer.
- Deleting a site ends all that its scripts had running, also what had left them behind (`setsid`).
- Panel: **Add proxy**, in each site and subdomain, with an address or an expression (`addRewrite`). Close the port of each backend to the network, or make it listen only on `127.0.0.1`.
- What goes through a proxy is sent as it comes, without waiting for the rest, with WebSockets and events (`text/event-stream`).
- The backend gets the `Host` that the visitor asked for if it is written by its IP, `localhost` or a name without dots, and its own if it is a domain.
- Panel: **Silence of a proxy** (`BT`, one minute) and **Concurrent requests to a backend** (`BR`, 1024, of which a client may hold a quarter).
- A proxy that leads back to Turbo answers 508 instead of going round.

### Fixes

- HTTP/1: an answer given before the whole body is read (a 404, a 413) reaches a client that asked to close the connection. On Windows, it could be lost.
- On Windows, the first visit after a start no longer waits for the MIME types to be read from the registry.
- Panel: an error that comes just after a long message of success is no longer shown in green.

### In the repository

- The proxies are in `server/a.turbo.main.proxy.go`, but for what they share with the rewrites. They add no dependencies.
- `customNetHttp` has three patches more ([PATCHES.md](customNetHttp/PATCHES.md)): P17, so that another process can run a CGI; P18, that of the fix of HTTP/1; and P19: what a backend sends without being asked isn't logged.
- The tests of the users of the sites need root or an administrator ([TESTING.md](TESTING.md#running-the-tests)), and the continuous integration runs them.
- `turbo_windows_amd64.syso` and `turbo_windows_arm64.syso` are the manifest that `go build` puts in the program. `internal/windowsmanifest` makes them.

## v2.5.6

It fixes what a review of v2.5.5 found; among it, that nothing said that a certificate wasn't being renewed until it had expired.

### Upgrading

**Steps**

- Turbo no longer starts with a repeated key in `turbo.config` (two blocks of the same site, two `"PA"`), of which it used the last one. If yours may have been edited by hand, copy it and save the configuration from the panel before upgrading: each key is written once, with what is in use.
- Replace the binary, and build `dx-lua` 0.3.4 if you use it. `turbo.config` doesn't change, and going back to v2.5.5 needs nothing.
- Read the log after the start: it may say for the first time that a certificate isn't being renewed (under systemd, `journalctl -u turbo | grep -iE 'level=(WARN|ERROR).*certificate'`).
- If you have managed several sites over a slow connection, check that none has what was meant for another: the panel could apply an action to the site opened meanwhile.
- If a cache in front of Turbo has kept a 412 or a 416 in the place of a file, purge it: those errors went out with the site's `Cache-Control`.

**Configuration**

- An `M` that is only `{TURBO_CURRENT_DIR}` or `.` is the directory of its own `turbo.config`, wherever Turbo is started from; a `WARN` says so until the configuration is saved. If yours counts on the working directory, write its path. In a file that has nothing else, it still is the working directory.
- `setM` accepts a copy of the sites folder whose `M` is that one (it answered 400), and names the directory in use when it isn't the one asked for.
- A reload also takes away the response `0` that the file no longer has (its built-in text comes back), and the subdomains of a domain without an `@` of its own that was taken out. They stayed until Turbo stopped. A site with an `@` that is taken out of the file is still served, with the default settings: move its folder out too.
- A `WARN` says when the panel's username or password in use isn't in `turbo.config`: the next start would have the default one. Save the configuration to write it.

**Hosts**

- A host goes to the closest name that covers it, a site's or a subdomain's. The subdomains written in `example.com` that `*.example.com` or `dev.example.com` answered for, or that gave 404, are served again. If you have both and want the site to answer, delete the subdomain (`delSite`, with its folder). A `WARN` at the start says if a site now serves a host of `PA`.
- `addSubdomain` accepts a subdomain that another site covers. It answered 400 `"Matches site: …"`.
- On Windows and macOS, a new subdomain folder is also served inside a site folder written with capitals (`Example.com/new/@`).

**Files and deployments**

- What a site has and can't be read answers 503 with `Retry-After: 2`, not 404 nor a 200 cut short, and an `ERROR` names the file. So does a site whose `@` was deleted, until Turbo deactivates it (up to 30 s); then, 404.
- On Linux and macOS, Turbo's user must be able to read the folders of a site, not only enter them (`0755`, or `0750` with its group): with `0711` their pages answered 404, and now 503. A file hidden with its permissions shows now that it exists: take it out of `@`.
- `delSite` says why it couldn't delete a site, after `"Error deleting"`. While a site is being deleted, it and its subdomains answer 503.
- `delSite` answers 400 if another site would then serve the panel's host, and so does `cfgR` when turning off the redirection of `www.<site>`. Give the panel another host (`PA`) first.
- While the disk of the sites isn't there, `delSite`, `addSite`, `addSubdomain`, `setC`, and `cfgC` and `cfgPC` with `a="1"`, answer 400 and do nothing; what they did was lost once it was back. If you put a new, empty sites directory in the place of the one in use, leave the folder of a site in it.
- `hardUpload` answers 500, not 400, when it can't leave `@` as it was, and names the folder that has the files (`@.previous-…`). If the log warns of one of those folders, check that the site isn't missing any of it before you delete it.
- On Windows, `hardUpload` and `delSite` wait up to some 10 s for the files that are open. Give your API clients more time than that: if they leave, nothing is done.
- Of two files of an upload with the same name, the first one stays and the other is listed as discarded; the last one stayed. A client that sends a file twice to replace it must send only the last one.

**Rewrites**

- A rewrite applies to every path that opens its folder or file, also under another name that the disk takes for the same one. If a link (symbolic or hard) differs from what it leads to only in capitals, accents or invisible characters, the rewrites of one apply to both, and a redirection between them would never end: delete the link.
- If a rewrite closes a folder on APFS, HFS+, a Linux folder with `casefold`, a ZFS with `normalization` or a Windows volume mounted on Linux, look in `turbo.visits` at how it was asked for: it could be got under another of its names.
- A redirection with a `?` right after its domain goes to that domain, without the path and the query asked for, also when nothing follows the `?`. To add them, write the domain alone. If yours goes to a server that isn't yours, that server may have got those parameters.
- Through an alias of a wildcard, `{SITE}` gives the alias, and so does `{DOMAIN}` for a wildcard site. `{WILDCARD_SITE}` and `{WILDCARD_DOMAIN}` still give the wildcard. `cfgR` and `cfgW` no longer redirect an alias of a wildcard site.
- Through a rewrite whose target has a query, a script gets at most 1,000 parameters, the target's among them, and none that PHP takes for one of the target's in another spelling (`user.role` for `user_role`, `role[]` for `role`). What followed the `;` of a dropped one keeps a `;` before it.

**Scripts**

- The headers of a script that keeps running go out 100 ms after it writes them; over HTTP/1.1 its answer is then chunked, without `Content-Length` unless the script gives it. Redirects and answers without a body still wait for the script to end.
- A CGI that answers 204 or 304 goes on to its end, whatever it writes after its headers, and its answer goes out then.
- A `WARN`, at most once a minute for each script, names the one whose answer isn't as long as its `Content-Length`.

**Limits**

- The limit of each IP is `CII` requests per `CIS` with any `CIL`. With a `CIL` less than `CIS`, or that isn't a multiple of it, up to 50 times more got through: check that `CII` is enough for your visitors. The default values change nothing.
- `setMBB` refuses less than 1,024 bytes, and `setMHB` less than the headers of that very request plus 1,024 (400). A `turbo.config` that has less still loads.
- `MHB` should be at least 2,048 bytes over `MUB`: `setMUB`, `setMHB` and a `WARN` for `turbo.config` say how much is enough. Over HTTP/2, an address that fits in `MUB` and not in `MHB` gets 431, not a protocol error.
- Over HTTP/1.1, a malformed request always gets its own error (400, or 501 for an unknown `Transfer-Encoding`), never a 431.

**Certificates**

- New lines in the log, at the start and once a day. `WARN`: a renewal that failed (with `expires`, `daysLeft` and `reason`), a certificate that can't be read, and one that Turbo isn't renewing and expires within 14 days, or within a quarter of its life if that is less. `ERROR`: one in use that has expired.
- `cfgC` with `a="1"` ("Create SSL") answers first, once, the error of a renewal that failed (400). It answers `"SSL certificate active"` only for a certificate that can be loaded and isn't due for its renewal, and issues another one in any other case; it went by the date of the files.
- The panel offers "Create SSL", not "Delete SSL", for a certificate due for its renewal, also for one put by hand, which Turbo doesn't renew. `C` of `subdomains` and `subdomainData` is then `0`, and `PCC` is `false`.
- Certificates that last less than 90 days are renewed when a third of their life is left, or half if they last less than ten days.
- `"Certbot is not installed"` means only that there is none in the `PATH`; the other errors of Certbot say their cause.
- What Certbot has started (a hook, for one) ends with it when Turbo stops or an attempt runs out of time.

### Fixes

**Sites and files**

- The 412, and the 416 of a range, go without the site's headers about caching or decoding a body: a cache could keep them in the place of the file.
- When the first index of a folder can't be read, the next one is no longer served in its place.

**Panel**

- Over HTTP/2, a long upload is no longer cut by `WT`: `RT` limits the body, and `WT` what comes after it.
- An action has `WT` for its answer from when it starts: the panel said "Network error" after a long one that it had done.
- An upload that takes longer than `RT`, or exceeds `MBB`, says which limit it was.
- An upload no longer leaves a site without its files when a script makes `@` again meanwhile.
- "Site deleted" says if some files couldn't be deleted, and in which folder they are.
- A login or an action in progress when the credentials change, or when every session is closed, no longer applies with the old ones.
- `delMIME`, `delHeader`, `delPreprocessor` and `delIndex` answer `… not found`, as the API says, also in a site that has none; it was `No MIMEs defined` and the like.

**Configuration**

- A `turbo.config` that couldn't be read is tried again every 30 s. One that disappears just as it is read is no longer taken for a new installation, with the default settings and credentials.

**Scripts and workers dx**

- `QUERY()` and `COOKIE()` give `''` also when the name comes again after the first 1,000 with another value (for `COOKIE()`, as an array).
- An answer longer than its `Content-Length` arrives up to what it declares; it could arrive empty, or close an HTTP/2 connection.
- An answer or a request body whose temporary file can't be read back is no longer given as complete: the client sees the cut, or gets a 500.
- With the temporary folder full, the answers of one client are cut only when another request needs their slot, and the log says why.
- On Windows, when Turbo ends a script, a worker or Certbot, everything that it has started ends too.
- `dx-lua` 0.3.4 and `dx-core`: reading a form takes no more memory than its body.

**Limits**

- `Retry-After` says how long there really is to wait, also for the logins of an IPv6 network.

**Certificates**

- Turbo checks that it can write in the folder of a site before it asks for its certificate, which it issued and threw away each day.
- The panel keeps its certificate in use when its files can't be looked at; only files that aren't there take it out of use.
- "Delete SSL" deletes both files or neither, and an installation cut halfway (a power cut) is finished at the next start.
- A certificate isn't renewed if the e-mail of its site, or `PCE`, was removed while it waited for its turn.

### In the repository

- `dx-lua` is built with mlua 0.12.3, and patch P16 of `customNetHttp` ends a CGI whose body can't be read whole.
- The macOS tests are in a workflow of their own (`macos.yml`), which `macos-again.yml` launches again when GitHub has no machine for it. Each run says what failed in its annotations.
- `deploy/real-ports-test.sh` and `deploy/systemd-test.sh` say how to run them where ports 80 and 443 are in use.
- The documents and the comments of the code say the same in far fewer words, and unused code is gone. Tests, checks and releases are now explained in [TESTING.md](TESTING.md), not in the README.

## v2.5.5

v2.5.4 with the HTTP server of Go 1.27.5, whose HTTP/2 is written again.

### Upgrading

- Replace only the binary: `turbo.config`, the API and `dx-lua` don't change, and going back to v2.5.4 needs nothing.
- A request with more than 500 header fields gets 431, also when they fit in `MHB`.
- HTTP/2 sends first what the client says is more urgent.
- HTTP/2 refuses a request with two different `Content-Length`, or with one other than 0 and no body. One that comes through HTTPS and says `:scheme: http` counts as HTTPS, also for the scripts.
- macOS 13 (Ventura) or later. Building from the source needs Go 1.27.5.

### In the repository

- `customNetHttp` is regenerated from Go 1.27.5, with its 15 patches redone. `regenerate` also merges `net/http/internal/http2` and `net/http/internal/httpsfv`.

## v2.5.4

v2.5.3 with the security fixes of Go 1.26.12. **Upgrade as soon as possible.**

### Upgrading

- Replace only the binary: `turbo.config` and `dx-lua` don't change, and going back to v2.5.3 needs nothing.
- `hardUpload` no longer takes a field named with `name*=`, nor a file name in pieces (`filename*0=`, `filename*1=`). What browsers send (`name=`, `filename=`) and `filename*=UTF-8''…` go on as they were.
- Building from the source needs Go 1.26.12.

### Fixes

- Reading a form of the panel, the login included, no longer takes many times its size in memory (GO-2026-7037, CVE-2026-97048; GO-2026-7039, CVE-2026-97049).
- The other fixes of Go (GO-2026-7049, GO-2026-7051 and GO-2026-7052) are in code that Turbo doesn't use.

### In the repository

- `regenerate` also merges `internal/mediatype`. `govulncheck` doesn't see the packages of Go copied in `customNetHttp`: a v2.5.3 built with Go 1.26.12 still lacks these fixes.

## v2.5.3

Fixes what an external review of v2.5.2 found.

### Upgrading

- Replace the binary, and build `dx-lua` 0.3.3 if you use it.
- **Going back to v2.5.2:** delete first the sites whose name only v2.5.3 takes (a single or last label of 32 to 63 bytes, or labels above the third level of more than 63 bytes in all), or v2.5.2 won't start. And a domain without its `@` is kept there with its subdomains, unserved, until its `@` is back.
- **Sites without their `@`:** while only the `@` of a site is missing, its subdomains are still served, and the site's own name answers 404, never through a wildcard subdomain. `delSite` of one of those subdomains deletes its folder too.
- **`QUERY()` and `COOKIE()` read as a script does:** `&` separates the parameters, not `;`, a `%` without two hexadecimal digits stays as it is, and only the first 1,000 count. They give `''` where scripts could read different values: a name repeated with another value (`QUERY()`), as an array (`id[]`) or in a spelling that PHP takes for the same (`id.x` for `id_x`), and a cookie with `%XX`, between double quotes or with spaces around it.
- **Review your guards:** one that lets through what it recognizes (`QUERY('id').matches('^[0-9]+$')`) stops those cases; one that stops what it recognizes (`QUERY('role') != 'admin'`) lets them through.
- **Redirections:** one whose host starts with `.` or has `..`, because a value gives nothing (`https://{SUBDOMAIN}.example.org/` in a site's root), answers 500. The log warns of the rewrites where that may happen.
- **A `#` in a target starts its fragment:** the request's query goes before it, the URI asked for isn't added, and an internal target is served without it (it answered 404).
- **API:** a `POST` to `/admin:` without `u` or `p`, or to `/admin:inside:` without an action, answers 400 (it was the page, with 200). `addIndex` of an index that is already there answers 400 `"Index unchanged"`.
- **Names:** each label of a site may have 63 bytes, and a site whose name only a wildcard covers is accepted.
- **With `TURBO_DIR`,** an `M` with a folder after `{TURBO_CURRENT_DIR}` leads to that folder of the working directory.
- **`turbo.denials`:** a block that a client shares with its network names the network (`198.51.100.0/24`, or `*`). Beyond 100,000 clients, the failed logins of the new ones are counted together, as `*`.

### Fixes

- **Panel:** the whole body of `hardUpload` is limited (`MBB` plus 80 KiB); editing a header or a preprocessor into other capitals replaces it; a domain without its `@` is listed, with its subdomains.
- **Certificates:** what Certbot was doing when `setM` changes the sites directory isn't used in the new one, and Certbot ends when Turbo stops.
- **Mode dx:** a worker that is starting no longer outlives Turbo. `dx-lua` 0.3.3 reads again a script written in place with its old date.
- **Windows:** another process can't open the temporary files of the CGIs.

## v2.5.2

The first release with binaries after v2.3.rc3. It fixes what a review of v2.5.1 found; among it, a header written with `SUBDOMAIN` that let the client choose where a browser went.

### Upgrading

- Replace the binary, and build `dx-lua` 0.3.2 if you use it. Going back to v2.5.1 needs nothing.
- **Expressions in `Refresh`, `Location` and `Content-Location`** don't take `SUBDOMAIN` nor `FIRST_SUBDOMAIN`, except in `oneOf` and in the conditions. With one in `turbo.config`, the site answers 500 until it is changed, and the log says so: redirect with a rewrite.
- **`REQUEST_URI` is again what the client asked for,** without the parameters that the rewrite sets, which are in `QUERY_STRING`: `/x?role=admin&z=1` through `/x` → `/app.cgi?role=user` gives `REQUEST_URI=/x?z=1` and `QUERY_STRING=z=1&role=user`. A CGI that reads its parameters from `REQUEST_URI` has to read `QUERY_STRING`.
- **The host of a redirection** doesn't take `{REWRITE}` nor a `\`. In `turbo.config`, a target written as a text is dropped with a warning, and an expression answers 500.
- **`urlencode` in the target of a rewrite** is no longer encoded twice.
- **Turbo doesn't start** when `TURBO_HTTP_ADDR` and `TURBO_HTTPS_ADDR` are the same address.
- **Panel:** over HTTPS, a host without a certificate gets `Strict-Transport-Security: max-age=0` also once it isn't in `PA`. `hardUpload` answers 400 if the sites directory changed during the upload.
- **`dx-lua` 0.3.2:** each worker reserves 256 MiB of stack (some 116 MiB used at most, on Linux), `table.insert` outside 1 to `#t + 1` is an error, and a `Content-Length` returned by a script is dropped.

### Fixes

- **Rewrites:** an IPv6 address in the host of a redirection goes between brackets, and a long path in capitals no longer holds the other requests on Windows and macOS.
- **Stop:** a signal stops Turbo while a disk doesn't answer.

### In the repository

- The release binaries have the version in their name again: `turbo-v2.5.2-linux-amd64`, `turbo-v2.5.2-linux-arm64` and `turbo-v2.5.2-windows-x64.exe`.

## v2.5.1

Commit `fb3a595` of `main`, without binaries. It fixes security issues of v2.5 and earlier versions: **upgrade as soon as possible.**

### Upgrading

- Replace the binary, and build `dx-lua` 0.3.1 if you use it. Going back to v2.5 needs nothing.
- **A key in the section of a site that isn't a list makes `turbo.config` invalid:** Turbo doesn't start, and says where it is. The lists are `!`, `=`, `$`, `.`, `?`, `-` and `&`, written exactly so; with another name (`"Preprocessors"`), the scripts of the site were served as text. A setting whose name doesn't exist (`"pa"` for `"PA"`) gets a warning.
- **A rewrite to `https://{SUBDOMAIN}.{FIRST_DOMAIN}/…`, or with `{FIRST_SITE}` there,** answers 500 to what comes through no alias and no wildcard domain. Write the rest of the host with `{DOMAIN}` or `{SITE}`, or as a text; the log warns of such rewrites.
- **`quoted` is refused in the header `Refresh`:** with one in `turbo.config`, the site answers 500 until it is changed. Use `urlencode` or `oneOf`.
- **Through a rewrite whose target has a query,** `REQUEST_URI` carries the query of `QUERY_STRING` (v2.5.2 changed it again).
- **Request bodies of the scripts:** one client may take a quarter of the memory and of the temporary files kept for them (an IPv6 /48, half); beyond that, 503 with `Retry-After`. Behind a proxy all the clients share that quarter: 8 MiB in memory, and 256 MiB in files, or four bodies of `MBB` if that is more.
- **With `TURBO_DIR`,** an `M` with `{TURBO_CURRENT_DIR}` in the `turbo.config` of that directory isn't followed, and the log says so (v2.5.3 changed it for one with a folder after it).
- **`setM`** refuses a directory whose `turbo.config` leads back to the one in use. Change its `M`, or delete that file to keep the settings in use.
- **"Save configuration"** answers with an error, and replaces nothing, when the `turbo.config` there can't be read.
- **`R` and `W`** are refused for the site `*`, and dropped from `turbo.config` with a warning.
- **`/folder/index.html`** is served, not redirected to `/folder/`, where another index goes before it.
- **Panel over HTTPS:** without a certificate that covers its host, it sends `Strict-Transport-Security: max-age=0`, so that the browser can go back to HTTP.
- **Logs:** an empty field of `turbo.visits` is `""`, and `turbo.visits` and `turbo.denials` can't be pipes.
- **`dx-lua` 0.3.1** writes numbers as Lua does (`1.5`, `1e+14`): for integers of 15 digits or more, use `string.format("%d", n)`. Each worker reserves 128 MiB of stack.

### Fixes

- **Workers dx:** a script with an endless recursion gets a 500 instead of ending its worker, and a pipe with the name of a script answers 404.
- **Sites directory:** an `M` that names a disk not mounted yet is tried again in each reload.
- **Certificates:** a reload keeps the one in use when its files can't be loaded, a corrected chain is put in use, and an expired one of the panel no longer goes before the valid ones of the sites.
- **Panel:** it says so when a character replacement would change the name of a MIME type, a header, an alias or a preprocessor.
- **Slow disks:** they no longer keep Turbo from accepting connections, nor from stopping when it is told to.

### In the repository

- `release.sh` and the scripts of `deploy/` are executable, and the continuous integration checks it.

## v2.5

Commit `0d6d7a7` of `main`, without binaries. It fixes a security issue of v2.4.3 and v2.4.4 (a stolen panel session could turn off the HTTPS of a site): **upgrade as soon as possible.**

### Upgrading

- Replace the binary.
- **Going back to v2.4.4:** delete the expressions first, as it sends those of the headers as a text and drops those of the rewrites. The extensions with a preprocessor `dx>` answer 500 there.
- **A header whose value starts with `=` is an expression.** With one of `turbo.config` that isn't valid, the site answers 500 until it is changed: write the text between quotes (`"X-Name": "='=text'"`).
- **A preprocessor whose value starts with `dx>`** runs in the mode dx; v2.4.4 refused it.
- **Redirections:** the host of a rewrite to `http(s)://` takes only the names of the site (`{DOMAIN}`, `{SITE}`…), `{SUBDOMAIN}` or `{FIRST_SUBDOMAIN}` followed by a `.` and the rest of the host, or a list of hosts (`oneOf`), and it can't start with `/`, `\`, `?` or `#`. `{TURBO_CURRENT_DIR}` is refused in any rewrite. `addRewrite` answers 400, and those of `turbo.config` are dropped with a warning.
- **Current password:** needed for `addRewrite` with an expression (in `c`), for turning off the HTTPS of a site (`cfgS`) and for what stops a renewal (in `b`): an empty `cfgE`, `cfgA`, or `y` of `cfgC` and `cfgPC`. `cfgS` takes `a` only as `"0"` or `"1"`.
- **A key of `turbo.config` that isn't the name of a site or a subdomain** (`Example.com`, `example.com.`) makes the file invalid: Turbo doesn't start, and says where it is. Write it in lower case, as its folder, with `*` where the folder of a wildcard has `#`.
- **A preprocessor of `turbo.config` that can't be used** (`"php "`, `"php."`, `"blade.php"`) makes its extension (`php`) answer 500, unless another entry of it can be used; its files were served as text.
- **Names refused:** an alias that is an IP address (dropped from `turbo.config`) and, with only networks in `PA`, a new site `*` or `localhost` and a new alias `localhost`. Those already there stay, with a warning.
- **Login:** a browser gets `ok` alone; an API client (without `Sec-Fetch-Site` nor `Origin`) gets the token in the body, as before.
- **Logs:** each line of `turbo.denials` has the Unix time after who. The standard error of the CGIs goes to the log grouped, with a count once a minute.
- **CGI slots (`CGP`):** while others wait, one client (an IPv4 address or an IPv6 /64) may hold a quarter of them, and an IPv6 /48 half. Behind a proxy, all the clients are one.
- **CGIs:** `Status` counts in any case, `Trailer` is dropped, and the `ok` header of the API doesn't reach them. Turbo's own errors for a script (413, 500, 503, 504) go without the site's headers about caching or decoding a body.
- **Other answers:** a FIFO, a socket or a device in the folder of a site gets 404, and `cfgC` and `cfgPC` with `a=0` answer 400 while Certbot works on that certificate.

### New

- **Expressions in headers and rewrites** ([§6.3 of the API](API_SPECIFICATION.md#63-expressions-in-headers-and-rewrites)): the value of a header or the target of a rewrite computed for each request, in a subset of CEL. One that fails answers 500. The headers of the request that it reads are added to `Vary`.
- **Mode dx of the preprocessors** ([§6.4](API_SPECIFICATION.md#64-the-mode-dx-workers-that-turbo-keeps)): a program that keeps running and takes one request after another, with the limits of a CGI. The first one, `dx-lua`, runs Lua in a sandbox, with bodies of up to 8 MiB; it is built from `dx/`, and isn't in the releases.

### Fixes

- **Panel:** an action whose session is closed meanwhile isn't applied, and an upload keeps its session open.
- **CGIs:** the requests that wait for a slot get it in their order of arrival.
- **Files:** on macOS, the rewrites take a letter and its accent apart for the same letter with it. The ACME challenges are served as they are, also with a preprocessor for the files without extension.
- **Windows:** the Ctrl+C of the console no longer ends the CGIs before Turbo stops.

### In the repository

- New folders: `internal/expr` (the expressions) and `dx/` (`dx-core` and `dx-lua`, with Rust 1.88 or later, which Turbo itself doesn't need).

## v2.4.4

Commit `0e1668c` of `main`, without binaries. The server is the same as in v2.4.3.

### Upgrading

- Replace the binary, and nothing else.

### New

- The panel and the sample site have a new isotype. A copy of `turbo.dev` in the sites directory goes on showing its own `admin/i.png`.

### In the repository

- The source and its tests are in `server/`, and the example configuration in `server/testdata/config/v2-example.json`. `go build .` works as before.

## v2.4.3

Commit `c82106e` of `main`, without binaries. It fixes security issues of Turbo and of Go (1.26.11): **upgrade as soon as possible.**

### Upgrading

- **Current password:** needed for `addRewrite` to `http://` or `https://` (in `c`), and for `addDenied` and `cfgS` with `a=0` (in `b`).
- **`hardUpload`:** `b` has to come before the first file, or the answer is 400. It is 500, not 400, when the folder of the site can't take the upload.
- **Folders without their final `/`** are redirected to the same path with it: 301, or 308 for the methods with a body.
- **`setP` and `setU` answer 400** with `TURBO_PASSWORD` or `TURBO_USER` set: change the variable and restart Turbo.
- **A session opened by HTTP** signs in again once the panel is reached by HTTPS. The `ok` header of an API client is valid in both.
- **In a site with preprocessors,** a path with `~` and a digit, with `:` or with an extension outside ASCII answers 404 on every system. On Linux, if the disk of the sites ignores capitals, so do the rewrites, and the special names of Windows are refused.
- **Extensions with a dot inside** (`blade.php`, `tar.gz`) are refused for a preprocessor or a MIME type. In `turbo.config`, such a preprocessor runs nothing, and such a MIME type is dropped.
- **Headers:** a site can't set `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer` nor `Upgrade` (400 `"Header reserved"`; dropped from `turbo.config` with a warning).
- **Names refused:** a site or a subdomain that is an IP address, which only the site `*` serves, and the subdomains `fullchain.pem`, `privkey.pem`, `fullchain.pem.new` and `privkey.pem.new`.
- **`Host` with a port above 65535:** 400. A URI over `MUB` always gets 414, not 431.
- **Request bodies of the CGIs in temporary files:** 1 GiB in all, or 16 bodies of `MBB` if that is more; beyond, 503 with `Retry-After`.
- **Building from the source** needs Go 1.26.11.

### New

- **Precompressed files** (`cfgZ`, "Precompressed" in the panel, `"Z"` in `turbo.config`): a site can serve the `<file>.br` or `<file>.gz` next to a file. It is off by default, and Turbo doesn't make the copies.
- **`WFT`** (`setWFT`, "File write" in the panel): the time to send a file, apart from `WT`, from 100 ms to 24 h. With `0s`, the default, `WT` applies.
- **"Delete SSL" can also stop using the certificate at once** (`cfgC` with `a=0` and `x=1`). Without `x`, it is in use until another one is installed or Turbo restarts.
- **`cfgE` with an empty value** removes the e-mail of a site: its certificate stays, and is no longer renewed.

### Fixes

- **Files:** with the Linux binary and the sites on a Windows volume, a script is no longer served as text nor a rewrite skipped. `/index.html` is redirected to its folder only where it is an index of the site.
- **Uploads:** `@` keeps its permissions, and names with control characters or invalid UTF-8 are discarded. The start puts back an `@` that a stop left aside, and deletes temporary folders older than an hour.
- **Certificates:** files that couldn't be loaded are read again until they can, a new one can be installed on another volume, and a DNS adapter has 10 minutes, not 3.
- **API:** `cfgC` saves the e-mail and the adapter together or neither, and `cfgPC` with `a=0` answers 400 if it can't delete the files.
- **`turbo.config`:** `CIL` and `CIS` written as numbers are migrated from the old format, and the error of a broken file never shows `P`.
- **Panel:** a new password is typed twice, and an upload is given up after 30 s without progress, not 30 s after it starts.
- **Speed:** a request takes less work, and a slow disk holds the others less. When stopping, a second signal ends the wait for the requests in progress.

### In the repository

- `release.sh` signs `SHA256SUMS` if `TURBO_RELEASE_SIGNING_KEY` is set, the tests also run on macOS, and [TESTING.md](TESTING.md) says how to run them.

## v2.4.2

Commits `ac63977` and `15dcff2` of `main`, without binaries. It fixes security issues, described in the repository's advisories: **upgrade as soon as possible.**

### Upgrading

- **The default password (`Admin`) signs in only from the machine itself,** by `localhost`, a loopback address or a host of `PA`, and without a proxy in front (otherwise, 403 with `X-Turbo-Login: local-only`). Set your own before upgrading (or `TURBO_PASSWORD`), or sign in through an SSH tunnel. A proxy on the same machine must send `X-Forwarded-For`, `Forwarded` or `X-Real-IP`.
- **Current password:** needed for `addMIME` and `addHeader` (in `c`), and for `delMIME` and `delHeader` (in `b`).
- **The fifth wrong current password in a session closes it** (`X-Turbo-Login: required`), and no longer blocks the logins of the IP.
- **The `ok` header with a new session** goes only to API clients, and a login from another origin gets 403.
- **Your own pages in `turbo.dev/`** are sent only with `frame-ancestors 'none'`: give them a `Content-Security-Policy`. The panel's other files run no scripts, and a site's policy on the panel's host is added to the panel's.
- **Error templates are sandboxed:** they can't redirect with a `meta` refresh, send forms nor open windows.
- **A list written directly in a site of `turbo.config`,** outside its `""` section, makes the file invalid: Turbo doesn't start.
- **`setM` answers 400,** and changes nothing, if the configuration of the new directory can't be applied. `M` leads through two directories at most, counted from the starting one.
- **HTTP:** a `Host` that isn't one, and `CONNECT`, get 400. TLS 1.2 takes only AEAD suites (AES-GCM, ChaCha20-Poly1305).
- **CGIs:** behind a rewrite with a query, they don't get the client's parameters of the same names. The output of one that goes on is sent as it goes, chunked over HTTP/1.1. The bodies take 32 MiB of memory in all, and the rest go to temporary files.
- **Certbot** and its hooks don't get the `TURBO_*` variables.
- **Denied IPs:** an IPv6 address in `::/64` is refused, as `::1` is there.
- **Building from the source** needs Go 1.26.10.

### Fixes

- **Sites:** one that `turbo.config` names without a section of its own gets `index.html` as its index, one whose folder comes back with other capitals gets its settings back, and a network share that doesn't answer no longer deactivates its sites.
- **Certificates:** each name gets the valid one of its site before an expired one of another, those renewed outside Turbo are used within 30 s, and the sites with the same e-mail share an ACME account (`turbo.certificates/_acme-accounts/`).
- **Configuration:** a `P` in clear no longer closes the sessions in each reload, an e-mail with `+` is kept, and the error of an invalid file never shows `P` nor `PH`.
- **Limiter:** past its 200,000 entries, a new client shares the count of its network, not one with every other new client.
- **Limits:** Turbo warns of an `RT`, `WT`, `RHT` or `IT` of 0, which means no limit.

### In the repository

- Every vulnerability is reported in private ([SECURITY.md](SECURITY.md)), and `upstream.yml` watches the new versions of Go.

## v2.4.1

Commits `775a809` and `5bc3b9e` of `main`, without binaries. It fixes security issues, described in the repository's advisories: **upgrade as soon as possible.**

### Upgrading

- **Current password:** needed (in `b`) for the response templates and the character replacements (`addHttpCodeResponse`, `delHttpCodeResponse`, `addCharsReplace`, `delCharsReplace`).
- **Character replacements:** the actions that need the current password, `cfg<KEY>`, `hardUpload` and the parameters `s` and `d` take their values as sent: an API client sends them URL-encoded, without tokens. A replacement for letters or digits is refused, and dropped from `turbo.config`.
- **Passwords:** a new one has 12 to 64 bytes; the one in use stays valid. With a `TURBO_PASSWORD` of more than 64 bytes, or a `TURBO_USER` of more than 24, or with control characters in them, Turbo doesn't start.
- **Sessions:** they last 12 hours at most. Changing the credentials (`setU`, `setP`, `setM`) or `closeSessions` also ends the session that asks, and the answer brings a new one, which an API client takes from the `ok` header.
- **`PA` with networks and no host:** the panel answers only on an IP address or `localhost`. To reach it by a name, add the name to `PA`.
- **An invalid `turbo.config` stops the start:** one with a site or a list that isn't a JSON object, with an `M` that names a directory that doesn't exist or can't be listed, or with control characters in `M` (in JSON, `"D:\turbo"` holds a tab: write `\\` or `/`).
- **A site whose folder is deleted** stays in `turbo.config` with its settings, and can't be created again until `delSite` forgets it. `sites` lists them under `~`.
- **Error pages** carry a `Content-Security-Policy` without scripts, on every host.
- **CGI slots:** at most a quarter of them (at least one; half for an IPv6 /48) wait for one client that reads slowly; beyond that, its answers are cut. Behind a proxy, all the clients are one.
- **CGI variables:** the request headers with `_` in their name don't reach them, and `HTTP_HOST` and `SERVER_NAME` are the host in lower case, without its final dot.
- **IPs:** a denied IPv6 address denies its /64, and the /64s of a /48 share a limit of 20 failed logins in 10 minutes.
- **A request whose target doesn't start with `/`** gets 400.
- **Logs:** the errors of the connections, of TLS and of the CGIs go out grouped, with a count once a minute.
- **The systemd unit** restricts more what Turbo and its CGIs can do: no other home folders nor devices, and files that other users can't read. Install it again following its comments (`/home/server` with `0750`), and check that your CGIs still work.

### New

- **"Close every session"** (`closeSessions`), in "General settings". It needs the current password.
- **"Sites without their folder"** in the panel: the sites that Turbo keeps without their folder, which it can forget.

### Fixes

- **Sites:** one whose folder disappears for a moment, or can't be read, gets its settings back with it; it came back with the defaults, its scripts served as text. A slow disk no longer holds the requests during a reload.
- **CGIs:** a script frees its slot when it ends, not when its client has read the answer: up to 256 MiB of it wait in memory and in a temporary file.
- **HTTP/2:** a connection where nothing can be written for 30 s, or that doesn't answer a PING within 15 s, is closed.
- **Configuration:** the HTTPS of a site whose certificate can't be loaded yet is kept.
- **Stop:** the CGIs still running after 10 s are ended with Turbo.

### In the repository

- `release.sh` needs `govulncheck` (unless `TURBO_RELEASE_WITHOUT_GOVULNCHECK=1`), and checks that each binary is of the tagged commit.

## v2.4

Commit `57cbb3c` of `main`, without binaries. It fixes security and stability issues of v2.3.rc3, described in the repository's advisories: **upgrade as soon as possible.** The commits `9307623` ("v2.3.rc4.") and `808dc6f` (the first "v2.4.") have only a part of it: if you built one of them, upgrade too; their `turbo.config` has the new format already.

### Upgrading

**Steps, from v2.3.rc3**

1. **Back up the sites folder,** `turbo.config` included. The copy of step 2 doesn't have the certificates nor the content of the sites.
2. **`turbo.config` changes format.** Turbo converts the old one in memory. The first save from the panel keeps the original as `turbo.config.v1.bak` (`0600`) and writes the new one, marked with `"^": {"v": "2"}`. The copy has the password in clear if the original did: delete it once you won't go back.
3. **To go back,** restore `turbo.config.v1.bak` as `turbo.config`. With the new file, v2.3.rc3 takes `CIL` and `CIS` for units of 10 ms (10 times longer), ignores the saved password (it is `Admin` or `TURBO_PASSWORD`), tries the indexes in random order and doesn't apply `PA`.
4. **Give the panel a host of its own** in `PA`, one that serves no site, and change the default credentials: v2.3.rc3 didn't save the password, which is `Admin` again (or `TURBO_PASSWORD`) after the upgrade.
5. **Read the log after the first start:** what can't be used is dropped with a warning, and the next save leaves it out of `turbo.config`.

**Configuration**

- Turbo doesn't start with a `turbo.config` that isn't valid or can't be read, whose `PA`, `U`, `PH` or `"^"` can't be used, or that only points to a directory that it can't use, nor with a sites folder that can't be read; while it runs, it keeps the configuration in use. It used the defaults, `Admin` included.
- A `turbo.config` edited by hand applies whole when it changes: what is no longer there stops applying, and what was changed in the panel and not saved is lost.
- Changing the sites directory (`setM`) to one without `turbo.config` keeps the settings in use.
- A preprocessor of `turbo.config` that can't be used, or whose program is missing, makes its extension answer 500.
- Names refused: the sites `turbo.dev`, `turbo.panel`, `turbo.certificates`, `turbo.config`, `turbo.visits` and `turbo.denials`; a site `c.a.b` together with the subdomain `c` of `a.b`; and an alias with the host of a site.
- Turbo doesn't start with an empty `TURBO_USER` or `TURBO_PASSWORD`, nor if it can't open port 80.

**Panel and API**

- The panel, the API messages and the logs are in English, the keys of the log lines too. `setC` confirms with `a=overwrite`. Update the clients and scripts that compare them.
- Login only by `POST /admin:`, with at most 4 KiB, and sign-out only by `POST /admin:signout:`. The session goes in a cookie (`turbo_session`; over HTTPS, `__Host-turbo_session`) or in the `ok` header, never in the URL; it is of its IP, ends after 10 minutes without use, and with the cookie a `POST` must come from the same origin (403).
- Current password: needed in `b` for every `set<KEY>`, `delPreprocessor`, `hardUpload`, `delSite` and `cfgC` and `cfgPC` with `a=0`, and in `c` for `addPreprocessor`.
- Five failed logins from an IP in 10 minutes block its logins: 429 with `Retry-After`, from 1 to 15 minutes. 503 if there are too many checks at once.
- `PA` combines hosts **and** networks: a request needs one of each. A host of `PA` can't serve a site.
- Over HTTP, a panel whose host has a certificate redirects to HTTPS (301, or 308 for a `POST`): use `https://` in the API clients. Over HTTPS it sends `Strict-Transport-Security` for a year. It no longer sends CORS headers (`default://home`), nor can it be shown in an `iframe`.
- New answers: 400 for missing or unreadable parameters, control characters, invalid UTF-8 or a value that doesn't change; 413 for a body that is too large; 202, not 400, while a certificate is issued. `addDenied` refuses your own IP (`"Current IP"`), `0.0.0.0` and `::`, and `cfgR` and `cfgW` are only for the root of a site.
- `hardUpload` replaces the whole `@` or, if something fails, nothing. It takes up to 9,999 files, and lists the names that it discards.
- Character replacements: a token has at least 2 characters and no replaced one, can't overlap another, and never applies to the credentials.

**Hosts, paths and rewrites**

- A subdomain serves only its own host: the deeper levels need a wildcard (`*.api`, or the `*` of the site).
- A `Host` with characters outside `[a-z0-9.-]` gets 404, and an IP address is served only by the site `*`.
- 404 for a path with `..`, `\`, `%2F`, `%5C`, control characters, an invalid `%` or invalid UTF-8, a segment that ends in `.` or a space, or a file with a `/` after it; on Windows, also with `:`, a device name or `~` and a digit. Indexes and uploads refuse those names on every system.
- Extensions of preprocessors and MIME types match in any case.
- The source of a rewrite is compared with the decoded path: save `/a%20b` again as `/a b`. In an internal target, a literal `%` is written `%25`. A source that ends in `/` also takes the folder without it.
- Keywords in a target are encoded for the place where they go, and `{REWRITE_COMPLEMENT}` in the path takes only the path: check that your rewrites still give the URL that you expect. One with an unknown keyword, or that starts with neither `/`, `http://` nor `https://`, is dropped.
- A redirection with a path or a query goes to that exact target. To a domain alone, the URI asked for is added.
- Indexes are tried in the order they were added, and a new site has `index.html`.

**Limits and scripts**

- `MUB`, `MHB` and `MBB` really apply: check that yours aren't too low. Over HTTP/2, each header field counts 32 bytes more. A form that isn't multipart may have 10 MiB at most, and a multipart one 1,000 parts.
- `CIL` and `CIS` are milliseconds (the migration multiplies them by 10). An IP may make `CII` requests per `CIS`, beyond which it gets 429 and is blocked for 5 s, and an IPv6 /64 counts as one client: raise `CII` if your traffic needs it.
- `CIS`/`CII` ≤ 66, `CII` ≤ `CIS` and `RHT` ≤ `RT`/2 always hold: if `turbo.config` breaks them, `CII` or `RHT` goes back to its default. `RHT` and `IT` at 0 use `RT`.
- At most `CGP` CGIs run at once (by default 4 per CPU, at least 16); beyond, 503 after 2 s. A CGI has `WT` to run (504) and `MBB` for its body.
- CGIs: `SCRIPT_NAME` is the URL path of the script, `PATH_INFO` is empty, and what a script started is ended with it when `WT` runs out or its client leaves. A malformed `Status` gives a 500. The headers of a site win over those of its scripts, and `Server` is always `OKZGN Turbo`.

**HTTPS and certificates**

- TLS 1.2 at least, without 3DES nor RSA key exchange. Certificates with a negative serial number, and RSA keys under 1,024 bits, are refused.
- A connection by IP, without SNI or for a name without a certificate is refused. An alias needs one that covers it.
- Only the sites with HTTPS on, and with a certificate that covers the host, redirect to HTTPS.
- Certbot runs only when it is asked for, needs an e-mail, takes only `dns-<provider>` adapters and works in a folder for each site. The Certbot of snap doesn't work under the reference unit: install it with apt or pip.

**System**

- "Denied IP" really blocks.
- `turbo.visits` and `turbo.denials` don't come with the repository: create them to have those logs, which start up to 30 s later. A field with spaces goes between quotes. The console messages have another format, and the first one says the version, the commit and the Go.
- The systemd unit runs as the user `turbo`, not root, with the binary in `/usr/local/bin/turbo`, the credentials in `/etc/turbo/credentials` and `turbo.dev` read-only, which must exist: install it again following its comments.

### New

- **Certificates:** automatic renewal 30 days before they expire, one for each name (SNI), and HTTPS for the panel's own host, with "Panel certificate" (`cfgPC`, `PCE`, `PCA`) or the files of `turbo.panel`.
- **Panel:** `PA` limits it to some hosts or networks, and its password is saved as a hash (`PH`).
- **Settings:** `TURBO_HTTP_ADDR` and `TURBO_HTTPS_ADDR` set where Turbo listens, `CGP` limits the CGIs, and `CGL` the requests per second of all the clients (off by default; beyond, 503).
- **Go 1.26** in `customNetHttp`, with its security fixes ([PATCHES.md](customNetHttp/PATCHES.md)), and a systemd unit (`deploy/turbo.service`).

### Fixes

- **Files:** no path, rewrite or link leaves the `@` of its site, and names with spaces or accents are served.
- **Stability:** a slow client or disk no longer holds the other requests, and several hangs and crashes are gone. `SIGTERM` and Ctrl+C give the requests in progress up to 10 s.
- **Saving:** `turbo.config` is written whole or not at all, in a fixed order, with `0600`, and what it would overwrite is kept in `turbo.config.<date>.bak`.
- **CGIs:** bodies without a length reach them, and so do `TMPDIR`, `TEMP` and `TMP`.
- **HTTP:** `Host` in capitals or with a final dot, absolute-form requests, `xn--` names and denied IPs in any form are recognized.
- **Certbot:** its challenge is answered whatever the rewrites and redirections of the site, and e-mails with `+` are accepted.

### In the repository

- Continuous integration in GitHub Actions. `release.sh` needs the tag of the version on `HEAD` and a clean tree.
