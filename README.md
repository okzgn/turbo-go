![Turbo Icon](turbo.icon.nano.png)

# Turbo

![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)
![Go Version](https://img.shields.io/github/go-mod/go-version/okzgn/turbo-go)
![Status](https://img.shields.io/badge/Status-Stable-green)

**English** | [Español](README.es.md)

A cross-platform HTTP web server with a real-time, visual management interface, in a single binary.

![Turbo GUI](turbo.gui.png)

## Key Features
- **Sites:** unlimited domains, multi-level wildcard subdomains and aliases, managed from the panel and applied at once.
- **HTTPS:** certificates that Turbo gets and renews by itself from Let's Encrypt, or through Certbot; TLS 1.3, and TLS 1.2 only with modern ciphers; HTTP/2.
- **Scripts:** a CGI for each request (PHP, with `php-cgi`), or a worker that Turbo keeps running, such as `dx-lua` for Lua in a sandbox ([mode dx](./API_SPECIFICATION.md#64-the-mode-dx-workers-that-turbo-keeps)).
- **Isolation:** on Linux and Windows, the scripts of each site run with a system user of its own, which can't read other sites nor Turbo's settings ([users of the sites](#users-of-the-sites)).
- **Reverse proxies:** each path of a site can be answered by another server or an internal port, with WebSockets and events ([proxies](#proxies)).
- **Customization:** URI rewrites, headers (fixed or [computed for each request](./API_SPECIFICATION.md#63-expressions-in-headers-and-rewrites)), MIME types, indexes, error pages and precompressed files (`.br`, `.gz`).
- **Protection:** limits of rate, size and time for the requests, denied IPs, and a limit of its own against HTTP/2 Rapid Reset (CVE-2023-44487).

## Documentation
- **Website:** [turbo.okzgn.com](https://turbo.okzgn.com), [turbo-server.github.io](https://turbo-server.github.io)
- **API and `turbo.config`:** [API_SPECIFICATION.md](./API_SPECIFICATION.md) ([español](./API_SPECIFICATION.es.md))
- **Changes and upgrading:** [CHANGELOG.md](./CHANGELOG.md) ([español](./CHANGELOG.es.md)). Before upgrading, read "Upgrading" of every version later than yours.
- **Lua and other workers:** [dx/README.md](./dx/README.md)
- **Tests, checks and releases:** [TESTING.md](./TESTING.md)
- **Vulnerabilities:** [SECURITY.md](./SECURITY.md)

## Requirements
- **System:** Windows 10 or later, Linux, or macOS 13 or later; x86-64 or ARM64.
- **Resources:** 1 vCPU and some 128 MB of RAM (1 GB to build it).
- **Ports:** 80 and 443, or those of `TURBO_HTTP_ADDR` and `TURBO_HTTPS_ADDR`.
- **Privileges:** root on Linux, or administrator on Windows, for each site to have its user. Without them Turbo serves the sites, but doesn't run their scripts unless you allow it ([users of the sites](#users-of-the-sites)).
- **To build it:** the Go of [`go.mod`](./go.mod), which an older Go downloads by itself.
- **To issue certificates:** ports 80 and 443 reachable from the Internet. [Certbot](https://certbot.eff.org/) is only needed for those of a wildcard, or to do it by hand. Nothing else is needed to run Turbo.

## Installation

### From Source
```bash
git clone https://github.com/okzgn/turbo-go.git
cd turbo-go
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o turbo .

# On Linux: the program where only root can change it, and Turbo in the folder of the sites
sudo install -o root -g root -m 0755 turbo /usr/local/bin/turbo
sudo turbo
```

Started with `sudo`, Turbo keeps a small process as root, and answers the requests with the user that owns the folder. Without `sudo`, it needs `sudo setcap cap_net_bind_service=+ep /usr/local/bin/turbo` to open ports 80 and 443, and has no users for the sites. On macOS, start it without `sudo`: any user can open those ports.

For another system, add `GOOS` (`linux`, `windows`, `darwin`) and `GOARCH` (`amd64`, `arm64`) to the build.

On Windows, open a console with "Run as administrator", go to the folder of the sites and start `turbo.exe` from there. Keep the program where only administrators can change it, such as `C:\Program Files\Turbo`: the log warns if others can. The ports need no rights, but the firewall needs an inbound rule for them. If you open it from the Explorer, Turbo uses the folder of the program if it has a `turbo.config`, and `C:\ProgramData\Turbo\sites` if not. For an `.exe` with an icon, make a `.syso` file from `turbo.windows.manifest` and `turbo.icon.png` with [`rsrc`](https://github.com/akavel/rsrc) and put it in the place of `turbo_windows_<GOARCH>.syso`, which only has the manifest, before building.

The first line that Turbo writes says its version, its commit and its Go: `level=INFO msg=Starting server="OKZGN Turbo" version=v2.7.0 commit=<hash> go=go1.27.5`. A binary built from the source says `version=development`.

### As a systemd Service (Linux)
[`deploy/turbo.service`](./deploy/turbo.service) is a reference unit, with its installation explained in its comments. Turbo starts as root with only six capabilities, answers the requests as the unprivileged user `turbo`, which it makes, and has a private `/tmp`, no access to other homes or devices, and its messages in the journal (`journalctl -u turbo`).

- If a PHP extension needs more than the unit allows, add it with `systemctl edit turbo`.
- If you use Certbot, install it with apt or pip, not snap, which doesn't work under `NoNewPrivileges`.
- If you move the sites out of `/home/server`, change the paths of the unit.

### As a Windows Service
Turbo is one by itself, without other programs. With `turbo.exe` in `C:\Program Files\Turbo`, in PowerShell as administrator:

```powershell
New-Service -Name Turbo -BinaryPathName '"C:\Program Files\Turbo\turbo.exe"' -StartupType Automatic
Start-Service Turbo
```

- The sites are in `C:\ProgramData\Turbo\sites`, unless `TURBO_DIR` or a `turbo.config` next to the program says another folder.
- Its messages are in the Event Viewer (Application, source `OKZGN Turbo`), and Windows starts it again if it fails.
- To take it away: `Stop-Service Turbo`, and `sc.exe delete Turbo`.

## Getting Started

Open `http://localhost/admin:` (or `http://<your-domain>/admin:`) and sign in with the user `Turbo` and the password `Admin`. **Change them at once.**

- The password `Admin` only works from the machine itself. On a remote server, set `TURBO_PASSWORD`, or open an SSH tunnel: `ssh -L 8080:localhost:80 <user>@<server>`, and then `http://localhost:8080/admin:`.
- A new password needs 12 to 64 bytes. If you lose it, take `PH` out of `turbo.config` and restart Turbo: it is `Admin` again.
- After 5 failed logins in 10 minutes, an IP waits from 1 to 15 minutes. A session ends after 10 minutes without requests, and after 12 hours at most.

A site is a folder of the sites directory, named as its host, with a folder `@` inside for what it publishes: `example.com/@/index.html`. "Add site" creates it, and Turbo also finds within 30 s those created by hand; started from the repository, it serves the sample site [`localhost/@/index.html`](./localhost/@/index.html). The site `*` (folder `#`) serves the requests for any other host or for an IP address.

### Give the Panel a Host of Its Own
By default the panel answers on every host, so a page of any of your sites shares its origin and could use the administrator's session. In **Where the panel answers** (`PA`), set a host that serves no site, such as `admin.example.com`, and, if you want, the networks that may reach it. Turbo then refuses a site on that host.

Its certificate is [automatic](#certificates) as those of the sites; in **Certificates** you can have Certbot issue and renew it instead. You can also put `fullchain.pem` and `privkey.pem` in the folder `turbo.panel` of the sites directory, which you then renew yourself. With a certificate, the panel redirects to HTTPS and sends HSTS for a year; without one, credentials travel in clear text.

### Customize the Panel
Copy [`server/turbo.dev`](./server/turbo.dev) to the sites directory and change its files: reload the page to see them. Leave there only those that you have changed, as the others are served from the binary. To change the colors, for instance, `turbo.dev/admin/css/tokens.css` is enough.

With a page (`#.html`) of your own there, Turbo sends it as it is, with `frame-ancestors 'none'` alone: give it a `Content-Security-Policy` in its `<head>`. [How the panel is made](./server/PANEL.md).

## Configuration

Turbo keeps its settings in `turbo.config`, a JSON file of the sites directory that "Save configuration" writes ([example](./server/testdata/config/v2-example.json), [format](./API_SPECIFICATION.md)).

### Environment Variables

| Variable | Use |
|---|---|
| `TURBO_USER`, `TURBO_PASSWORD` | Credentials of the panel, over those of the configuration. At most 24 and 64 bytes; Turbo doesn't start if they are set but empty. |
| `TURBO_DIR` | Sites directory (the working directory by default). |
| `TURBO_HTTP_ADDR`, `TURBO_HTTPS_ADDR` | Addresses to listen on: `host:port`, `:port` or the port (`:80` and `:443` by default). |
| `TURBO_ACME_CA` | Address of the directory of another authority for the automatic certificates, such as the test one of Let's Encrypt (`https://acme-staging-v02.api.letsencrypt.org/directory`), whose certificates no browser accepts. One that asks for an external account (EAB) doesn't work. To stop using it, delete also the folder [`_auto`](./API_SPECIFICATION.md#86-operational-detail-automatic-certificates-cfgac-cfgm-cfgpm-cfgn-cfgpn), with Turbo stopped. |
| `TURBO_SCRIPTS_WITHOUT_ISOLATION` | `1` runs the scripts also where the sites can't have [users of their own](#users-of-the-sites). |
| `STATE_DIRECTORY` | Folder of Turbo's data: the list of those users and their home folders (`/var/lib/turbo`, or `C:\ProgramData\Turbo`). Two Turbos in a machine need one each. |

Certbot and the programs that it runs don't get them.

### Editing `turbo.config` by Hand
Turbo reads it every 30 s and applies it whole: what is no longer in the file stops applying, and so do changes of the panel that weren't saved.

- A site taken out of the file whose folder is still there goes on being served, with the defaults and **its scripts as text**. Move its folder away too.
- An entry that can't be used is dropped, and the log says why. A setting out of range takes its default.
- A file that isn't valid stops Turbo from starting, with the line of the error in `stderr`; if Turbo is running, it keeps the configuration in use. It isn't valid if it isn't a JSON object, repeats a key, names a site in capitals, writes a list of a site outside its `""` section or has a wrong `PA`, `U` or `PH`: applied halfway, it could open the panel or serve scripts as text.
- The copies `turbo.config*.bak` are next to it.

### Sites Directory
`M`, in `turbo.config` or in the panel, moves the sites to another directory. It may be relative to the working directory or use `{TURBO_CURRENT_DIR}`.

- If the new directory has a `turbo.config`, that one applies whole. If not, the settings in use stay, and are written there with the next save.
- After saving, the `turbo.config` of the starting directory only points to the new one, with a copy of what it had. Turbo follows two directories at most.
- A pointer to a directory that doesn't exist, has no usable `turbo.config` or leads back stops Turbo from starting, so that a disk that isn't mounted never means a server with the defaults.

## Sites

- **A folder that disappears** (a deployment, a disk that is away) leaves its site out of service: 503 until Turbo notices it, within 30 s, and 404 after that. The site comes back with its settings when the folder does. To forget them, use **Sites without their folder** in the panel.
- **A file that can't be read** (permissions, a network disk that fails) answers 503, not 404, and the log says which one and why. Turbo's user has to be able to list the folders of a site too: `0755` or `0750`, not `0711`.
- **Names are in lower case.** A site folder with capital letters isn't served.
- **`/index.html`** redirects to its folder, and a folder asked for without its final `/` to the same path with it.
- **Large files:** `WT` (10 s) limits a whole response. For large downloads, set `WFT` ("File write"), and for large uploads raise `RT` ("Total request read", 5 s).
- **Precompressed files:** when turned on for a site, Turbo serves the `.br` or `.gz` next to each file without comparing dates: deployments have to make them again.

## Users of the Sites

On Linux as root, and on Windows as administrator, Turbo gives each site a system user (`tb-` and 16 characters), and runs its scripts with it. There is nothing to turn on.

- **What a script can do:** read its own site, and write in its temporary folder and in the folders that you choose in **Writable folders**, such as `wp-content/uploads` (`/` is the whole site). It can't read other sites, `turbo.config`, the keys of the certificates or Turbo's environment, nor sign in to the panel with the default password.
- **Subdomains** run with the user of their site, so they can read each other. To separate one, give it a user in **User**.
- **To use the account out of Turbo** (`su`, `runas`), give it a password in **Password of the user** (**Scripts**, in the site). On Linux it can then sign in over SSH too, if the server takes passwords: `DenyUsers tb-*` in `sshd_config` prevents it.
- **Files copied by hand** on Linux: `sudo chown -R turbo:turbo <sites directory>`, or the user that owns it. Turbo sets the permissions of each site again within 30 s or, if a script is asked for before, at once: that one gets 503.
- **The programs of the scripts** (`php-cgi`, `dx-lua`) must be in folders that every user can go through. If one isn't, the panel or the log says which, and the order that solves it.
- **Without privileges,** on macOS, or on a disk without permissions (FAT, some network folders; on Windows, all of them), sites have no users: the scripts answer 500, and the log and the panel say why. `TURBO_SCRIPTS_WITHOUT_ISOLATION=1` runs them with the user that started Turbo, which can change `turbo.config` and every site: only for a machine of yours alone. On macOS as root they never run.
- **It doesn't limit** the network, the memory, the processor or the disk that a script uses, and `/tmp` is shared: what a script leaves there open to all, the others can read.

## Scripts

- **PHP:** add a preprocessor for `php` with the path of `php-cgi`. `cgi.force_redirect` can stay on. Keep `max_input_vars` at 1000 or more. In `php.ini`, `session.save_path = "${TMPDIR}"` (`"${TEMP}"` on Windows) keeps the sessions of each site apart; Turbo deletes what has been there for 30 days without changes.
- **Lua:** build `dx-lua` ([dx/README.md](./dx/README.md)), install it in a folder that only root or an administrator can change, and add a preprocessor for `lua` in mode **DX** with its path. A script returns its answer (`return "<h1>Hello</h1>"`) and can't reach files, the network or the system ([guide](./dx/dx-lua/README.md)). Releases don't include it: build it again when one changes `dx/`.
- **Other programs** run as `php-cgi` does: without arguments, in the folder of the program, and with the script in `SCRIPT_FILENAME`. Interpreters that take the script as an argument (`python3`, `perl`) need a wrapper.
- **What a CGI gets:** the headers with `_` in their name don't reach it, and the body arrives whole, with its `CONTENT_LENGTH`. After a rewrite, `QUERY_STRING` has the parameters of the target last.

## Proxies

**Add proxy**, in a site or a subdomain, takes an endpoint (`/api/`) and its backend (`http://127.0.0.1:3000`): Turbo asks it for what is under that path, and answers with what it gives. The visitor doesn't see it. [All the detail](./API_SPECIFICATION.md#proxies).

- **The path** arrives whole (`/api/users`). To take the endpoint away (`/users`), end the backend with `/{REWRITE_COMPLEMENT}`.
- **The whole site:** the endpoint `/`. With a rewrite of its own, a path goes back to the files of the site: `/static/` → `/static/{REWRITE_COMPLEMENT}`.
- **The `Host`** is the visitor's if the backend is written by its IP, `localhost` or a name without dots, and its own if it is a domain.
- **Close the backend's port** to the network, or make it listen only on `127.0.0.1`: without Turbo in front, nobody limits who gets in.
- **It has to talk HTTP on a port:** a socket file (`unix:`) or a FastCGI (`php-fpm`) can't be a backend.

## Certificates

The certificate of a site is automatic or manual. **Certificates** chooses it for all of them and for the panel; **HTTPS**, in each site, for that one.

**Automatic:** Turbo asks Let's Encrypt for it and renews it, once you accept its terms in **Certificates**, for every site or only for those that you choose. Until then, nothing is asked for.

- It needs ports 80 and 443 reachable from the Internet, and the name in the DNS. A name that fails doesn't stop the others: **See why**, in the **HTTPS** of its site, says why and when it is tried again.
- A domain shares a certificate with its subdomains and aliases, up to 100 names in each one. They are public, in the certificate logs.
- It doesn't redirect to HTTPS: **Send visitors to HTTPS** does, in each site.
- A valid certificate in the folder of a site stays in use until it is due for renewal.
- Wildcards, and the sites with a DNS adapter of Certbot, stay manual.

**Manual:** Turbo uses the `fullchain.pem` and `privkey.pem` of each site's folder, issued by Certbot from the panel or put there by hand, and reads them again within 30 s of a change.

- It renews daily the ones that it issued, from 30 days before they expire. Those put by hand are yours to renew.
- What fails is in the log, along with what expires soon: `journalctl -u turbo | grep -iE 'level=(WARN|ERROR).*certificate'`.
- **Delete**, in the **HTTPS** of a site, deletes both files and asks whether to stop using the certificate too.

## Logs

Messages go to `stdout`, or to the journal under systemd; frequent errors of the same kind are grouped, one line a minute. To log more, create these files in the sites directory, and delete them to stop (up to 30 s):

- **`turbo.visits`:** every request, with its IP, time, method, host and whole URL. Treat it as sensitive, and rotate it. An API client must send passwords in the body, never in the URL, or they end here.
- **`turbo.denials`:** IPs blocked by the limits and by failed logins.

The scripts' errors go to Turbo's messages, with lines cut at 4 KiB. To keep all of those of PHP, set its `error_log`.

## Known Limitations

- **Behind a proxy**, every client has the proxy's address: limits, denied IPs, logs and failed logins count for all of them together. The proxy must send `X-Forwarded-For`, `Forwarded` or `X-Real-IP`, or on the same machine its clients pass for local ones, which may use the default password.
- **A reverse proxy** talks HTTP/1.1 with its backend, tries only the one that it has, without sharing the requests among several nor keeping copies of the answers, and doesn't change the paths of the pages or of the cookies: a program under `/app/` has to know it.
- **On Windows without administrator rights**, `turbo.config` and the keys get the permissions of their folder: restrict who can read it. In any case, uploads and deletions wait up to 10 s for the files in use of the site, and are refused after that.
- **Volumes of Windows mounted on Linux** are recognized, and their special names refused, but not their 8.3 short names in a rewrite: keep what is private out of `@` instead of closing it with a rewrite.
- **A site's `@` may be a symbolic link**, so whoever can write in the folder of a site can publish anything that Turbo can read. On Windows as administrator, such a site is served without scripts.
- **Error pages** run no scripts and load no external styles, fonts or images.
- **A CGI ends when its client goes away**, or with its time (`WT`). One that starts a session of its own (`setsid`) escapes, except under the reference unit and on Windows.
- **What a script writes** is sent as it goes on once it pauses for 100 ms. Its body can't be longer than its `Content-Length`. A 204, a 304 or a redirect isn't sent until the script ends.
- **Bodies and outputs of scripts** wait in memory and then in temporary files, up to 1 GiB for the bodies and 1 GiB for the outputs, and one client may take a quarter of each. Beyond that, a request with a body gets 503, and a CGI waits for its client.
- **A worker of the mode dx** is shared by the sites that have the same user and name its program, serves one request at a time and holds its body in memory (8 MiB at most in `dx-lua`).
- **Headers of a site** replace those of the same name of its scripts, `Set-Cookie` and `Vary` included.
- **An alias** can't be a host under the domain of a site.
- **HTTP/2:** a client has 1 s to start its connection, which a very slow network may not manage.
- **Not tried:** ARM64 hardware (only under emulation), macOS by hand (its tests pass), Alpine, Amazon Linux and old browsers.

## Commercial Version

The commercial license adds smarter rate limiting and routing. Contact: https://okzgn.com/#contact or https://okzgn.github.io/#contact

## Contributing

- **Bugs:** open an issue with the steps, what you expected and what happened, your system, and the first line that Turbo writes. Take passwords and other sensitive data out of what you attach.
- **Ideas:** open an issue with your use case.
- **Vulnerabilities:** never in an issue. See [SECURITY.md](./SECURITY.md).

## License

Turbo has a dual license:

- **Open source:** [GNU AGPL v3](./LICENSE). If you modify Turbo and offer it as a service over a network, you must publish your changes under the same license.
- **Commercial:** for proprietary projects, through the contacts above.

Third-party components: the panel's font is Karla, Copyright (c) 2011-2012 Jonathan Pinhorn (jonpinhorn.typedesign@gmail.com), with Reserved Font Names 'Karla', under the [SIL Open Font License 1.1](./LICENSE.Karla.txt). `customNetHttp` is Go's `net/http` with [Turbo's patches](./customNetHttp/PATCHES.md), under the BSD 3-Clause License ([LICENCE](./customNetHttp/LICENCE), [PATENTS](./customNetHttp/PATENTS), [NOTICE](./customNetHttp/NOTICE)). The automatic certificates use [acmez](https://github.com/mholt/acmez), by Matthew Holt, under the Apache License 2.0, and the modules `crypto`, `net` and `text` of [golang.org/x](https://pkg.go.dev/golang.org/x), under the BSD 3-Clause License.

Copyright (C) 2026 [OKZGN](https://okzgn.com)
