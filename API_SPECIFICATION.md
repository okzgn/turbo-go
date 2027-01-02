# Turbo - API, Technical Specification

*En español: [API_SPECIFICATION.es.md](./API_SPECIFICATION.es.md).*

The actions that manage Turbo, for programs that talk to its panel, and the format of [`turbo.config`](#the-file-turboconfig), for whoever edits it.

## 1. General Architecture and Communication Protocol

Every action is a `POST` to `/admin:inside:<action>` with its parameters in a form. The answer is a text or, for the queries ([§4]), JSON.

### 1.1. Main Access Routes (Base URLs)

| Route | Use |
|---|---|
| `POST /admin:` | Logs in ([§3.1]). A `GET` serves the login page |
| `POST /admin:inside:<action>` | Runs an action. A `GET` of `/admin:inside:` serves the panel's page; a `POST` without an action gets 400 |
| `POST /admin:signout:` | Logs out ([§3.2]) |

```bash
curl http://localhost/admin: --data-urlencode "u=$NAME" --data-urlencode "p=$PASSWORD"             # ok<token>
curl http://localhost/admin:inside:addSite -H "ok: $TOKEN" --data-urlencode "s=example.com"        # Site added
```

### 1.2. Headers and Security

**Parameters** (`s`, `d`, `a`, `b`…) go in an `application/x-www-form-urlencoded` body. They are also read from the URL, but `turbo.visits` records whole URLs: never send a password there. `hardUpload` has rules of its own ([§9]).

**The session** comes in a cookie or in a header:

| How | Rules |
|---|---|
| Cookie `turbo_session` (HTTP) or `__Host-turbo_session` (HTTPS, with `Secure`), both `Path=/; HttpOnly; SameSite=Strict` | The request must come from the panel's own origin: `Sec-Fetch-Site: same-origin` or `none` or, without that header, an `Origin` equal to `<scheme>://<Host>`. Otherwise, 403. The cookie of HTTP is no session over HTTPS |
| Header `ok: <token>` | For API clients. It needs no `Origin` and works over HTTP and HTTPS |

The token is never read from the URL.

- **It lasts** 600 seconds without requests, and 12 hours at most. It only works from the IP address that logged in. Every request to `/admin:inside:` renews it, except those that a browser sends from another origin. An upload renews it while it arrives and is written.
- **It is replaced** by `setU`, `setP`, `closeSessions`, and a `setM` whose `turbo.config` brings other credentials. They close every session and open a new one for the client that asked: its answer sets the new cookie and, if the session came in the header `ok`, has the new token in a header `ok`. A reload of `turbo.config` that changes the credentials closes them all.
- **Without a valid session**, the answer is the redirect of [§3.2] with the header `X-Turbo-Login: required`. Look at that header, not at the body.
- The session is checked again when the body has arrived and when the action is applied. If it was closed meanwhile, nothing is applied and the answer is the same.

**The current password** is also needed by the actions that delete, that open or close something to the visitors, or that may run code in a page of a site:

| Parameter | Actions |
|---|---|
| `c` | `addMIME`, `addHeader`, `addPreprocessor`, and `addRewrite` if its target is `http://…`, `https://…`, a proxy or an expression, or its source is [in the endpoint of a proxy](#proxies) |
| `b` | Every `set<KEY>`, `closeSessions`, `delSite`, `delMIME`, `delHeader`, `delPreprocessor`, `addDenied`, `addHttpCodeResponse`, `delHttpCodeResponse`, `addCharsReplace`, `delCharsReplace`, `hardUpload`, `cfgU`, `cfgK`, `cfgD`, `cfgAC`; `cfgC`, `cfgPC` and `cfgS` with `a=0` |
| `b`, in some cases | `cfgE` that removes a saved e-mail; `cfgA`, `cfgC` and `cfgPC` with another adapter than the saved one; `cfgM` and `cfgPM` with an `a` other than `auto`; `delRewrite` of a proxy, or [in its endpoint](#proxies) |

The rest only needs the session.

| Password | Answer |
|---|---|
| Missing | 400 `"Missing data: the current password (b)"`, or `(c)`; in `set<KEY>`, `"Missing data"` |
| Wrong | 400 `"Wrong current password"` |
| Wrong for the fifth time in the session | 400 `"Wrong current password: 5 in this session, which is closed. Sign in again"`, with `X-Turbo-Login: required`. A right one starts the count again |
| One more while five of the session are being checked | 429 with `Retry-After: 2` |
| Not checked within 2 seconds (server busy) | 503 with `Retry-After: 2` |

**Where the panel answers.** `PA` ([§5]) limits `/admin:` to some hosts, some networks or both. A request that doesn't meet it gets 404.

| `PA` | The panel answers when |
|---|---|
| Empty (default) | Always, so it shares the origin of every site: a page of a site could use the administrator's session. Give it a host of its own, which serves no site |
| Hosts | The `Host` of the request is one of them. The client chooses that header: this separates origins, but doesn't limit who may reach the panel |
| Networks (CIDR) | The client's IP is in one of them, and the `Host` is an IP address or `localhost`. A name is refused, as it could be of a page that resolves to Turbo (DNS rebinding) |
| Both | The `Host` is one of the hosts and the IP is in one of the networks |

No site may serve a host of the panel (with networks alone, the IP addresses and `localhost`, so a site `*` or `localhost` or an alias `localhost`). A `PA`, a new site, subdomain or alias, or a deletion that would lead to it gets 400 with the reason. One that `turbo.config` or a folder brings is kept, with a warning in the log, and so is one that was there when a `PA` of networks alone is set.

**Headers of the answers** under `/admin:`:

| Header | Value |
|---|---|
| `Content-Type` | `text/plain; charset=utf-8` or, for JSON, `application/json; charset=utf-8` |
| `X-Frame-Options` | `DENY` |
| `Cache-Control` | `no-store` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Content-Security-Policy` | Of the panel's pages: only their own script and style, by their hashes, and the panel's files. Of a page of your own (`#.html`) in `turbo.dev/`: `frame-ancestors 'none'`. Of everything else: `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` |
| `Strict-Transport-Security` | Only over HTTPS: `max-age=31536000` on a host of `PA` with a certificate, and `max-age=0` on a host of the panel that no certificate covers any more |

---

## 2. Data Encoding and Character Replacement Conventions

Some characters travel replaced in the paths and values of the resources of a site.

### 2.1. Immutable (Fixed) Substitutions

| Character | Send |
|---|---|
| `;` | `-.-` |
| `#` | `-,-` |
| `&` | `-_-` |

- **Where they are undone:** in `a` and `b` of `addRewrite`, `addMIME` and `addHeader`, and in `a` of `addIndex`, `addAlias`, `delRewrite`, `delMIME`, `delHeader`, `delIndex` and `delAlias`. Every other parameter, `s`, `d` and the passwords among them, is taken as sent.
- They can't be changed or deleted. `addCharsReplace` adds others ([§7.3]).
- They are undone in one pass, the longest tokens first. `turbo.config` keeps the texts already decoded.
- A replaced character next to the start or the end of a token may be read as another: `-,#` and `#,-` are both sent as `-,-,-`, which is read as `#,-`. Undo the replacements of what you are going to send and compare it with the original.

### 2.2. Characters Not Accepted

A parameter with control characters (bytes below `0x20`, and `0x7f`) gets 400 `"Control characters not allowed"`, and one with invalid UTF-8 `"Invalid UTF-8 text"`. Tabs and line breaks are allowed in the template of `addHttpCodeResponse` ([§7.2]) and in an expression ([§6.3]).

---

## 3. Authentication and Session Control API

While HTTPS is open, a request to the panel over HTTP, on a host that a certificate covers, is redirected to HTTPS: 301 for `GET` and `HEAD`, 308 for the rest, which keeps the method and the body.

### 3.1. Log In

`POST /admin:`, with a body `application/x-www-form-urlencoded` or `multipart/form-data` of 4 KiB at most. Its parameters are only read from the body: `u`, the username, and `p`, the password.

| Code | Body | When |
|---|---|---|
| 200 | `ok<token>` | Right credentials. The token has 64 hexadecimal characters, and the session cookie is set too. A browser (a request with `Sec-Fetch-Site` or `Origin`) gets `ok` alone |
| 400 | | `u` or `p` is missing, or the body is malformed |
| 403 | Empty | Wrong credentials |
| 403 | A message | The default password from another machine, with `X-Turbo-Login: local-only` |
| 403 | | A browser says that the login comes from another origin (as for the cookie, [§1.2]). It doesn't count as a failure |
| 413 | | The body is larger than 4 KiB |
| 429 | | Too many failures. `Retry-After` has the seconds |
| 503 | | The password couldn't be checked within 2 seconds: too many checks. `Retry-After: 2` |

**The default password**, `Admin` (user `Turbo`), only logs in from the machine itself: from a loopback address, to a `Host` that is `localhost`, a loopback address or a host of `PA`, and without a header of a proxy (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP`, `Via`, `CF-Connecting-IP`, `True-Client-IP`). A script of a site with a user of its own can't use it either ([§8.5]). An SSH tunnel to port 80 works. Or set `TURBO_PASSWORD`.

**Failed logins** are counted for 10 minutes. The limit blocks every login, also with the right password, for 1 minute, then 2, 4, 8 and 15 at most:

| Who is counted | Failures |
|---|---|
| An IPv4 address or an IPv6 /64 | 5 |
| An IPv6 /48 | 20, among all its /64 |
| Every new client together, once 100,000 are counted (`*`) | 20 |

- The logins being checked count too: those beyond the limit get 429 with `Retry-After: 2`.
- A right login clears the count of its client (not that of its /48) and trusts it for 12 hours: the count of its /48 no longer stops it, and one of the simultaneous checks of passwords is kept for the trusted clients and the open sessions.
- Behind a proxy or a shared NAT, everyone has the same address, and so the same count.

### 3.2. Log Out

`POST /admin:signout:`, with the cookie (from the panel's own origin; otherwise 403) or the header `ok`. It closes this session only and expires its cookie. A `GET` doesn't log out. The answer is 200 with:

```html
<meta http-equiv='refresh' content='0; URL=/admin:'/>
```

### 3.3. Close Every Session

`POST /admin:inside:closeSessions`, with the current password in `b`. It closes every session, also the one that asks, and opens a new one for it ([§1.2]). Answer: 200 `"Every session closed: this one goes on with a new token"`.

---

## 4. Query and State Retrieval API (Data Retrieval)

They return the configuration in use as JSON, and only need the session.

### 4.1. Get Global Server State

`POST /admin:inside:sites`, without parameters:

```json
{
  "site1.com": { "!": { "S": "1", "C": "1", "R": "0", "W": "0", "E": "admin%40site1.com", "A": "", "Z": "0",
                        "D": "", "U": "tb-3f9a1c7e5b2d4a60", "UI": "", "UK": "0" } },
  "~": { "old-site.com": ["", "www"] },
  "_": { ";": { "f": "-.-" }, "#": { "f": "-,-" }, "&": { "f": "-_-" } },
  "@": { "192.168.1.50": "1798761600" },
  "#": { "0": { "f": "OKZGN Turbo\\n{TURBO_RESPONSE_CODE}" }, "404": "Page not found: {TURBO_RESPONSE_CODE}" },
  ".": { "M": "/home/server/", "PA": "", "RT": "5s", "RHT": "1s", "WT": "10s", "WFT": "0s", "IT": "2s",
         "MUB": "1000", "MHB": "5000", "MBB": "1048576", "CIL": "10000", "CIS": "1000", "CII": "100",
         "CGL": "0", "CGP": "0", "BT": "1m0s", "BR": "1024", "PCC": false, "ISO": "1", "DEF": "0" }
}
```

| Key | Content |
|---|---|
| A site | Its settings, in `!` ([§4.2]); `{}` for a domain that only has subdomains |
| `~` | The sites whose folder isn't there, and their subdomains in the same case (`""` is the site itself). Turbo keeps their settings until the folder comes back, or `delSite` forgets them ([§6.2]) |
| `_` | Character replacements ([§7.3]) |
| `@` | Denied IPs, with the UNIX date until which they are ([§7.1]) |
| `#` | Templates of the error pages ([§7.2]) |
| `.` | Global settings ([§5]), without the credentials. `PCC` is the state of the panel's certificate; `PCE` and `PCA`, its e-mail and adapter, come when they are set ([§8.2]). `CAA`, `CAH`, `CAU`, `PMM`, `PMS` and `PMU` are of the automatic certificates ([§8.6]). `ISO` is `1` if the scripts of each site run with a user of its own ([§8.5]); if not, the notice that says why. `DEF` is `1` while the panel has the default password |

An entry that can't be deleted comes as `{"f": <value>}`.

### 4.2. Get List of Subdomains for a Site

`POST /admin:inside:subdomains`, with the site in `s`. The key `""` is the site itself, with its aliases in `&`. Without the site, 400 `"Site not found"`.

```json
{
  "": { "&": { "example.org": "" },
        "!": { "S": "1", "C": "1", "R": "0", "W": "1", "E": "contact%40example.com", "A": "", "Z": "0",
               "D": "uploads%2Cdata%2Fcache", "U": "tb-example", "UI": "", "UK": "1",
               "MM": "auto", "MS": "active", "MU": "2027-04-01", "MH": "1" } },
  "api": { "!": { "S": "1", "C": "1", "R": "0", "W": "0", "E": "api%40example.com", "A": "dns-route53", "Z": "0",
                  "D": "", "U": "tb-example", "UI": "example.com", "UK": "1",
                  "MM": "manual", "MS": "", "MU": "", "MH": "0" } },
  "*.dev": { "!": { "S": "0", "C": "0", "R": "0", "W": "0", "E": "", "A": "", "Z": "0",
                    "D": "", "U": "tb-dev", "UI": "", "UK": "0",
                    "MM": "manual", "MS": "", "MU": "", "MH": "0" } }
}
```

| `!` | Setting | Value | Changed by |
|---|---|---|---|
| `S` | HTTPS | `1` or `0` | `cfgS` |
| `C` | Certificate | `1` if the one of the site's folder can be loaded and isn't due for its renewal ([§8.1]), `0` if not, or the error of Certbot's last attempt, URL-encoded | `cfgC` |
| `R` | Redirect `www.<site>` to `<site>` | `1` or `0` | `cfgR` |
| `W` | Redirect `<site>` to `www.<site>` | `1` or `0` | `cfgW` |
| `E` | E-mail for Certbot | URL-encoded (`%40` for `@`) | `cfgE` |
| `A` | Adapter of Certbot | `dns-<provider>`, or empty for webroot | `cfgA` |
| `Z` | Precompressed files | `1` or `0` | `cfgZ` |
| `D` | Folders in which the scripts can write | Between commas, URL-encoded; `/` is the whole `@` | `cfgD` |
| `U` | User that runs the scripts | Its name, URL-encoded. Empty, there is none, or it is still being made | `cfgU` |
| `UI` | Which site that user is of | Empty if it is its own; if not, the site, URL-encoded | `cfgU` |
| `UK` | Whether it can be used with a password | `1` or `0` | `cfgK` |
| `M` | Mode chosen for its certificate | `auto` or `manual`. Without one, it isn't there | `cfgM` |
| `MM` | Mode that its certificate has | `auto` or `manual` ([§8.6]) | `cfgM`, `cfgAC` |
| `MS`, `MU` | State of its automatic certificate, and its date | See [§8.6] | |
| `MH` | Whether its own name has HTTPS in the automatic mode, whatever happens to its aliases | `1` or `0` | |

`U`, `UI`, `UK`, `MM`, `MS`, `MU` and `MH` are only in the queries, not in `turbo.config`.

### 4.3. Get Detailed Data for a Subdomain

`POST /admin:inside:subdomainData`, with the site in `s` and the subdomain in `d` (empty for the site itself). If it doesn't exist, 400 `"Subdomain not found"`.

```json
{
  "=": { "/old-path": "/new-path" },
  "$": { "png": "image/png" },
  ".": { "Cache-Control": "max-age=3600" },
  "?": { "php": "/usr/bin/php-cgi" },
  "-": { "index.html": "1", "index.php": "2" },
  "&": { "alias.com": "" },
  "!": { "S": "1", "C": "1", "R": "0", "W": "0", "E": "", "A": "", "Z": "0", "D": "uploads", "U": "tb-example", "UI": "", "UK": "0" }
}
```

| Key | Content |
|---|---|
| `=` | Rewrites and [proxies](#proxies): source and target |
| `$` | MIME types, by extension |
| `.` | Headers |
| `?` | Preprocessors, by extension |
| `-` | Indexes, with their position: the order in which they are tried |
| `&` | Aliases |
| `!` | Settings ([§4.2]) |

---

## 5. General Configuration API (`set<KEY>`)

`POST /admin:inside:set<KEY>`, always with the value in `a` and the current password in `b`. A change is applied at once, but only in memory: `setC` saves it in `turbo.config`. A value equal to the one in use gets 400 (`"Value unchanged"`, `"User unchanged"`, `"Password unchanged"`, `"Sites directory unchanged"`), and one that isn't a number or a time, or is out of range, 400 with the reason.

| Endpoint | `a` | What it does |
|---|---|---|
| `setU` | 1 to 24 bytes | Changes the username, and replaces the sessions ([§1.2]) |
| `setP` | 12 to 64 bytes; otherwise `"The password must have 12 to 64 bytes"` | Changes the password, and replaces the sessions. A shorter one already in use goes on working |
| `setPA` | Hosts and CIDR networks between commas, 32 and 1,024 bytes at most; empty or `*` alone for no restriction | [Where the panel answers](#12-headers-and-security). An IP address without `/` is a host (`[::1]` or `::1`): use `/32` or `/128` to limit the client's. Wildcards are refused, and so is a value that leaves out the very request that sets it. Answers: `"Panel hosts and networks saved"`, `"Panel reachable from any host"`; 400 `"The panel host <host> serves the site <site>: …"` |
| `setM` | A directory | [Changes the sites directory](#the-sites-directory-setm) |
| `setC` | Anything, or `overwrite` | [Saves the configuration](#saving-setc) |

A letter such as `ñ` counts as 2 bytes. If `TURBO_USER` or `TURBO_PASSWORD` is set, `setU` or `setP` gets 400: change the variable and restart Turbo.

| Endpoint | Default | Range | What it limits |
|---|---|---|---|
| `setMUB` | 1000 | 40 to 10,240 bytes | The URI. A longer one gets 414 |
| `setMHB` | 5000 | 600 to 20,480 bytes | The headers, with the URI. Beyond it, or with more than 500 headers, 431 |
| `setMBB` | 1048576 | 1 to 104,857,600 bytes (`setMBB`, from 1,024) | The body, also of an upload ([§9]). A larger one gets 413 |
| `setCIL` | 10000 | 1,000 to 800,000 ms | The [requests of each client](#requests-of-each-client): when their count starts again |
| `setCIS` | 1000 | 10 to 50,000 ms, from `CII` to 66 × `CII` | Its window |
| `setCII` | 100 | 1 to `CIS`, with `CIS`/`CII` ≤ 66 | The requests in each window |
| `setCGL` | 0 (no limit) | 0, or 10 to 1,000,000 | The requests per second of the whole server. Beyond it, 503 with `Retry-After: 1` |
| `setCGP` | 0 (4 per CPU, 16 at least) | 0, or 1 to 100,000 | The [scripts that run at a time](#scripts-at-a-time) |
| `setRT` | `5s` | `0s` (no limit), or 100 ms to 15 min, at least 2 × `RHT` | The time for a whole request to arrive, body included |
| `setRHT` | `1s` | `0s` (uses `RT`), or 50 ms to 7.5 min, at most `RT` / 2 | The time for its headers |
| `setWT` | `10s` | `0s` (no limit), or 100 ms to 30 min | The time of a response, and of a script |
| `setWFT` | `0s` (uses `WT`) | `0s`, or 100 ms to 24 h | The time to send a file, for large downloads |
| `setIT` | `2s` | `0s` (uses `RT`), or 100 ms to 5 min | The time that an idle connection is kept |
| `setBT` | `1m` | `0s` (no limit), or 1 s to 24 h | How long a request of a [proxy](#proxies) may go without a byte in either direction |
| `setBR` | 1024 | 16 to 10,000 | The [requests at a time to each backend](#requests-to-a-backend) of a proxy |

- Times are written with their unit: `500ms`, `10s`, `5m`.
- `CIS`/`CII` and `RT`/`RHT` depend on each other: a change of either that breaks the condition gets 400.
- A browser sends some 1,200 bytes of headers, plus the cookies, and over HTTP/2 each one counts 32 bytes more: leave `MHB` 2,048 bytes above `MUB` at least. Otherwise the answer, also 200, says how much is enough.
- `setMHB` can't go below the headers of the very request that sets it plus 1,024 bytes, nor `setMBB` below 1,024: the panel could no longer undo it.
- `WT` counts from the headers of the request; for a script, from when it starts, with its body whole and its turn; for an action of the panel, from its answer.

#### Requests of Each Client

- A client is an IPv4 address or an IPv6 /64. It may make `CII` requests per `CIS` window on average: after `t` ms, `CII` × (⌊`t`/`CIS`⌋ + 1) in all, so it can use later what it didn't in a window. The count starts again at the end of the window in which `CIL` is over.
- One request more gets 429 and blocks the client for 5 seconds, closing its new connections. `Retry-After` says when a request will get through.
- Turbo counts 200,000 clients. Beyond them, a new one shares the count of its network: a /24 or /48 (25,000 of them), then a /16 or /32 (3,125), then a single one, `*`. A shared count answers 429 but closes no connection, and `turbo.denials` names the network.
- `CGL` counts fixed seconds: a burst between two may reach twice its value.

#### Scripts at a Time

- A request that gets no turn within 2 seconds gets 503 with `Retry-After: 2`. Turns are given in order of arrival, but while others wait a client may hold a quarter of them, and an IPv6 /48 half.
- A CGI gives its turn back when it ends, not when its client has received the answer, which waits in memory and in temporary files. If they, or the client's share of them, are full, the CGI waits for its client with its turn. A client may have a quarter of the turns like that (a /48, half): beyond, the response is cut.
- The bodies of the requests wait there too: one that doesn't fit gets 503 with `Retry-After: 2`. A client may take a quarter of the space, and a /48 half.

#### Requests to a Backend

- A backend is a host and a port, however they are written, and whatever the proxies and the sites that lead to it. A client may hold a quarter of `BR`, and an IPv6 /48 half.
- One more waits up to 2 seconds for its place, in order of arrival, and then gets 503 with `Retry-After: 2`. So does, at once, one that finds 1,024 waiting for the same backend, 256 of its client or 512 of its /48.
- A WebSocket and an open answer (events, a long wait) hold their place until they end: raise `BR` if many visitors keep one open. They go on when their proxy is changed or deleted, until Turbo stops.

#### The Sites Directory (`setM`)

The path may be relative to the working directory or use `{TURBO_CURRENT_DIR}`, and is saved as written.

- **If the directory has a `turbo.config`**, it applies whole, and the answer says what it changes of `PA` and of the credentials. If its `M` leads to another directory, that is the one set, and the answer names it. Turbo follows two directories at most, counted from the one where it starts.
- **If it has none**, the settings, the credentials and the lists in use (`@`, `_`, `#`) stay, and the next `setC` writes them there.

| Answer | When (nothing changes with a 400) |
|---|---|
| 200 `"Sites directory set"`, and what follows | It is changed |
| 400 `"Sites directory not found"` | It doesn't exist |
| 400 `"Sites directory can't be read"` | It can't be listed |
| 400 `"Sites directory unchanged"` | It is the one in use, maybe written another way |
| 400 `"The sites directory is not changed. …"`, or where the error is | Its `turbo.config` can't be used, or its `M` leads nowhere or back |

#### Saving (`setC`)

It writes `turbo.config`, with a hash of the password, never the password. Answers: `"Configuration saved"` or, with 400, `"Error saving"`, which gives the reason if the disk of the sites is away ([§6.2]).

- If the file is from a later version of Turbo, saving loses its new settings: 400, unless `a=overwrite`.
- If the sites directory isn't the one where Turbo starts, that one also gets a `turbo.config` that only points to it.

| Copy made before writing, next to the file | Of |
|---|---|
| `turbo.config.v<schema>.bak` | A file of another schema |
| `turbo.config.<date>.bak` | A file changed outside Turbo and not applied |
| `turbo.config.invalid.<date>.bak` | A file that isn't valid JSON |

#### The File `turbo.config`

```json
{
  "^": { "v": "2" },
  ".": { "M": "{TURBO_CURRENT_DIR}", "U": "admin", "PH": "pbkdf2-sha256$…", "PA": "admin.example.com", "WFT": "10m" },
  "example.com": {
    "": {
      "!": { "S": "1", "E": "me%40example.com", "D": "uploads" },
      "=": { "/old/": "/new/{REWRITE_COMPLEMENT}", "/api/": "proxy>http://127.0.0.1:3000" },
      "$": { "webmanifest": "application/manifest+json" },
      ".": { "Cache-Control": "=EXT in ['css', 'js'] ? 'max-age=31536000' : 'no-cache'" },
      "?": { "php": "/usr/bin/php-cgi", "lua": "dx>/opt/turbo-dx/dx-lua" },
      "-": { "index.php": "1", "index.html": "2" },
      "&": { "example.org": "" }
    },
    "api": { "!": { "S": "1", "D": "" }, "-": { "index.html": "1" } }
  },
  "_": { "+": "-p-" },
  "@": { "203.0.113.7": "1798761600" },
  "#": { "404": "Not found" }
}
```

| Key | Content |
|---|---|
| `^` | `v`, the schema: `2`. Without it, the file is of schema 1 |
| `.` | The settings of the tables above, by the name after `set`; `U`, the username; `PH`, the hash of the password; `PCE` and `PCA` ([§8.2]); `CM`, `CE`, `CT` and `PCM` ([§8.6]). A `P` with a password in plain text (1 to 64 bytes) is read if there is no `PH`, and saved as a hash |
| A site | Its subdomains, `""` for the site itself, with the lists of [§4.3]. In `!`, `E`, `A` and `D` are URL-encoded. `*` is written as such in the names, and as `#` in the folders |
| `_`, `@`, `#` | The lists of [§4.1], as `"key": "value"` |

Numbers may be written with or without quotes, and the settings of `!` also as `true` and `false`.

- **Turbo looks at the file every 30 seconds** and, if it changed, applies it whole: what it no longer has stops applying, and so do the changes that weren't saved. If it can't be read, it is tried again.
- **An entry that can't be used** is dropped, with a warning in the log. A preprocessor or an expression is kept instead, and what it covers answers 500, so that no script is served as text and no header is missing.
- **A setting out of range** takes its default. If `CIS`/`CII` or `RT`/`RHT` don't fit together, `CII` or `RHT` takes its default first, and then `CIS` its own, or `RHT` `0s`.
- **Without `D`,** a section with preprocessors is of a version before v2.7.0: its scripts can write in the whole `@`, as until then. One without preprocessors, in no folder.
- **The indexes** of a site or a subdomain are only those that its section lists. A site without `""` gets `index.html`. A site taken out of the file is still served, with the defaults, while its folder is there.
- **Without `U` or `PH`**, the ones in use stay until Turbo stops. The next start has the default ones.

**The file isn't valid**, and nothing of it applies, if it isn't a JSON object, an object repeats a key, a site or a list isn't an object, a list is outside a section or has an unknown name, the key of a site or a subdomain isn't a valid name in lower case (`Example.com`, `example.com.`), `PA`, `U`, `PH` or `P` can't be used, or `M` leads to a directory that doesn't exist or can't be listed. Turbo doesn't start with it; if it is running, it keeps the configuration in use.

---

## 6. Site Resource Management API (Add and Delete)

Every action takes the site in `s` and the subdomain in `d`, empty for the site itself. Send the wildcards with `*` (`*.example.com`). If a parameter isn't sent, even if empty, 400 `"Missing data"`; if the site isn't there, `"Site not found"` or `"Subdomain not found"`.

### 6.1. Add/Update Resources (`add<Type>`)

| Endpoint | `a` | `b` | Answers: 200, and 400 |
|---|---|---|---|
| `addSite` (only `s`) | | | `"Site added"`; `"Site already exists."` |
| `addSubdomain` | | | `"Subdomain added"`; `"Subdomain already exists"` |
| `addRewrite` | [Source](#rewrites) (`/old`) | Target (`/new`, `https://…`), a [proxy](#proxies) (`proxy>http://…`), or an expression (`=…`, [§6.3]) | `"Rewrite created"`, `"Rewrite changed"`; `"Rewrite unchanged"`, `"Invalid relative address"`, `"Relative address too long"`, `"Invalid rewrite"`, `"Rewrite too long"`. Of a proxy, `"Proxy created"`, `"Proxy changed"`; `"Proxy unchanged"`, or the reason |
| `addMIME` | [Extension](#mime-types-and-headers) (`png`) | Type, 4 to 128 bytes (`image/png`) | `"MIME created"`, `"MIME changed"`; `"MIME unchanged"`, `"Invalid MIME"`, `"MIME too long or too short"`, `"Invalid extension"`, `"Extension too long"` |
| `addHeader` | Name, 1 to 48 bytes: letters, digits, `-`, `.` | Value, 1 to 512 bytes, or an expression ([§6.3]) | `"Header created"`, `"Header changed"`; `"Header unchanged"`, `"Header reserved"`, `"Invalid header"`, `"Header too long or too short"`, `"Content too long or too short"` |
| `addPreprocessor` | Extension (`php`) | [Program](#preprocessors) (`/usr/bin/php-cgi`), or `dx>` and a worker ([§6.4]) | `"Preprocessor added"`, `"Preprocessor modified"`; `"Preprocessor unchanged"`, `"Preprocessor not found"`, `"Invalid preprocessor"` (a folder), `"Invalid preprocessor protocol."`, `"Preprocessor path too long or too short"` |
| `addIndex` | [File name](#indexes), 1 to 48 bytes | | `"Index assigned"`; `"Index unchanged"`, `"Invalid index file"`, `"Index file too long or too short"` |
| `addAlias` | Host | | `"Alias assigned"`; `"Alias unchanged"`, `"Alias already assigned"`, `"Wildcards not allowed"`, `"The alias is a site's host"` |

`addMIME`, `addHeader`, `addPreprocessor` and some `addRewrite` also need the current password in `c` ([§1.2]).

#### Sites, Subdomains and Aliases

- **A name** has lower-case letters, digits, `-` and `.`, 220 bytes at most and 63 in each label. `*` can only be its first label. Otherwise, `"Invalid address"`, `"Invalid characters"` or `"Too long"`.
- **The closest name serves a host:** the one that is the host whole, and then the wildcard with the most written after its `*`. With the subdomain `*.dev` in `example.com` and a site `*.example.com`, the first serves `x.dev.example.com` and the second `other.example.com` and `dev.example.com`.
- **What is under the name of a site is only that site's.** With a site `b.example.com`, `a.b.example.com` needs the subdomain `a` or `*` in it, or `a.b` or `*.b` in `example.com`. A `*` in `example.com` doesn't serve it: 404.
- **An alias** is a host, without wildcards, that falls under no site: `m.example.com` is refused if `example.com` is a site.

These are refused too, with 400 and the reason:

| Name | Answer |
|---|---|
| `turbo.dev`, `turbo.panel`, `turbo.certificates`, `turbo.config`, `turbo.visits`, `turbo.denials`; as a subdomain, `fullchain.pem`, `privkey.pem` and the same with `.new` | `"Name reserved by Turbo: …"` |
| The full name of another site: `app.example.com` and the subdomain `app` of `example.com` | `"The key app.example.com already belongs to another site (app.example.com)"` |
| The host of an alias | `"… is an alias of …: delete it first"` |
| An IP address, which only the site `*` serves | The reason |
| A site that Turbo keeps without its folder (`~`) | `"… is kept, with its settings…"`: see `delSite` ([§6.2]) |
| A host of the panel | The reason ([§1.2]) |

#### Rewrites

**The source** is a path that starts with `/`, 128 bytes at most, without `//` nor `..`. It is compared with the decoded path of the request (`/a b` takes `/a%20b`).

- One that ends in `/` takes everything inside, and the folder named without the `/`: `/private/` also takes `/private`. The exact path goes first, and then the longest folder.
- It takes every way of writing the path that opens the same file on the site's disk: `/PRIVATE/` on Windows and macOS, a letter with its accent apart, invisible characters. If the disk can't tell, it is applied.

**The target** has 512 bytes at most, without `..` nor, after its scheme, `//`:

| It starts with | The answer |
|---|---|
| `/` | That path of the site, without changing the visitor's URL. One that leaves the site, or that couldn't be a request (`\`, an encoded `/` or `\`, `%00`, control characters, invalid UTF-8, a segment that ends in `.` or a space), gets 404. A fragment (`#…`) is dropped |
| `http://`, `https://` | A 302 there. If it is written as a domain alone, the original URI is added to it; to send to its home page, write a `/` after it |

| Source | Target | Request | Answer |
|---|---|---|---|
| `/blog/` | `/new/{REWRITE_COMPLEMENT}` | `/blog/a/b?x=1` | The file of `/new/a/b?x=1` |
| `/shop/` | `https://shop.example` | `/shop/a?x=1` | 302 to `https://shop.example/shop/a?x=1` |
| `/legacy/` | `https://app.example/#{REWRITE_COMPLEMENT}` | `/legacy/a/b?x=1` | 302 to `https://app.example/#a/b?x=1` |

**The keywords** of a target, which are also the variables of the expressions. Another one gets 400 `"Unknown keyword: {X}"`.

| Keyword | Value |
|---|---|
| `{DOMAIN}`, `{SUBDOMAIN}`, `{SITE}` | The domain of the host served, the labels before it (nothing in the site itself) and both together. Through an alias, those of its site or, if it is a wildcard, the alias |
| `{FIRST_DOMAIN}`, `{FIRST_SUBDOMAIN}`, `{FIRST_SITE}` | The same of the host as it was asked for, only through an alias or a wildcard domain; otherwise, nothing |
| `{WILDCARD_DOMAIN}`, `{WILDCARD_SUBDOMAIN}`, `{WILDCARD_SITE}` | The same of the name of the site, with its `*` |
| `{FIRST_REQUEST}`, `{FIRST_QUERY}` | The path asked for, decoded, and its query |
| `{DIR}`, `{FILE}`, `{EXT}` | The folder of that path (nothing for `/`), its file and its extension, in lower case |
| `{REWRITE}`, `{REWRITE_COMPLEMENT}` | The source, and what follows it in the path, with the request's query |

Each value is encoded for where it goes: in the path and the fragment, each segment, keeping `/`; in the query, as one value. The query that `{REWRITE_COMPLEMENT}` brings is added to the target's, or goes at the end of the fragment. [More about the keywords](https://turbo-server.github.io/#so-2).

**The host of a redirection** can never be one that the visitor chooses:

- Only `{DOMAIN}`, `{SITE}`, `{FIRST_DOMAIN}`, `{FIRST_SITE}` and the `{WILDCARD_…}` may be in it.
- `{SUBDOMAIN}` and `{FIRST_SUBDOMAIN}`, which the visitor chooses under a wildcard, may only start it, with a `.` and a domain of yours after them: `https://{SUBDOMAIN}.example.org/`. With one label only (`https://{SUBDOMAIN}.com/`) the visitor would choose the whole domain, and the log warns of it.
- It can't be empty, have a `\` or start with `/`, `?` or `#`: 400 `"The target needs a host"`, or the reason. If a keyword gives nothing and leaves it empty, starting with `.` or with `..`, that request gets 500: `https://{SUBDOMAIN}.example.org/` in the site itself, or `https://{SUBDOMAIN}.{FIRST_DOMAIN}/` without an alias.
- `{TURBO_CURRENT_DIR}`, a folder of the server, can't be in a target.

**The parameters of a target's query win** over the request's in a script: `/x` → `/app.cgi?role=user`, asked for as `/x?role=admin&z=1`, gives it `z=1&role=user` in `QUERY_STRING` and `/x?z=1` in `REQUEST_URI`. Other spellings that PHP takes for the same name (`user.role` for `user_role`, `role[]` for `role`) are taken out too. The script gets 1000 parameters at most, the target's always among them: don't lower PHP's `max_input_vars` below that.

#### Proxies

A proxy is a rewrite whose answer Turbo asks another server for, the **backend**: a program of the same machine, or a server of another one. The visitor only sees the site.

In the panel they are under **Add proxy**, apart from the rewrites, and their target is only the address: `http://127.0.0.1:3000`. In `turbo.config` and in `addRewrite`, which have both in the same list, `proxy>` before the target says that it is a proxy and not a redirection: `"/api/": "proxy>http://127.0.0.1:3000"`.

**The endpoint** is the [source](#rewrites) of a rewrite: `/api/` takes `/api` and everything inside, for every method but `CONNECT` (400), and `/`, the whole site. A longer source wins, so `/api/private/` → `/404.html` covers a part of the backend, and a rewrite to a page of the site leaves it out of a proxy of `/`. As that is what closes it, adding or deleting any rewrite in the endpoint of a proxy, or inside it, in any capitals, needs the current password ([§1.2]).

What covers a part of a backend covers it however the request writes it, as some backends take different spellings for the same. A request that a proxy would get gets 404 if such a rewrite would take it when these didn't count: capitals, accents, letters that stand for others (`ﬁ` for `fi`), a final `/`, the dots and spaces that end a name, what follows a `;` in it, and the `::$DATA` of Windows.

- A redirection to another spelling of its own source, such as `/blog` → `https://{SITE}/blog/`, covers nothing.
- Turbo doesn't know which other names a backend gives to the same thing, such as the short ones of Windows (`PRIVAT~1`): what has to be closed, close it there too.

**The target** starts with `http://` or `https://` and has a host, without a user or a password, and maybe a port:

| Endpoint | Target | Request | The backend is asked for |
|---|---|---|---|
| `/api/` | `http://127.0.0.1:3000` | `/api/users?x=1` | `/api/users?x=1`, as it was written |
| `/api/` | `http://127.0.0.1:3000/{REWRITE_COMPLEMENT}` | `/api/users?x=1` | `/users?x=1` |
| `/api/` | `http://127.0.0.1:3000/v2/{REWRITE_COMPLEMENT}?key=7` | `/api/users?x=1&key=1` | `/v2/users?key=7&x=1` |
| `/api/` | `http://127.0.0.1:3000/` | `/api/users?x=1` | `/`, always: the log warns of it |

- The keywords may go in the path and in the query, never in the host. The parameters of the target win, as in a script.
- **An expression** ([§6.3]) can choose the backend, or who gets in: `proxy>=IP == '203.0.113.7' ? 'http://127.0.0.1:3000' : ''`. The host is always written in it.
- A request that goes above its folder (`..`, also followed by a `;`, which some servers drop), or has a `\` or `%00`, gets 404. One with `%2F` arrives as it was written, or gets 404 if the target has a path.
- With HTTPS, the certificate of the backend has to be valid for its name, by the authorities that the system trusts.

**The `Host` that the backend gets** depends on how its address is written:

| The host of the target | `Host` | For |
|---|---|---|
| An IP address, `localhost` or a name without dots (`app`) | The one that the visitor asked for, with its port | Programs of yours, which make their links with it |
| A domain (`api.example.net`) | The domain, with the port of the target | Services that choose the site by it |

`X-Forwarded-Host` always has the visitor's. To send the visitor's to a server that has a domain, write its IP address, or a name without dots that leads to it in the `hosts` file of the machine. Under a wildcard, the visitor chooses the subdomain of that `Host`.

**What else the backend gets:**

- `X-Forwarded-For` with the IP of the client, and `X-Forwarded-Proto` with `http` or `https`. Those that a client sends are dropped; those of another proxy in front, on the same machine, are kept, with the address of that proxy added.
- `Forwarded`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL` and every header with `_` in its name never arrive.
- The other headers and the body, as they come and while they come, up to `MBB`. The panel's session cookies and the header `ok` never go out.
- HTTP/1.1 always, whatever the visitor uses.

**Its answer** goes out as it comes, whole, with its status, also if it is an error. The [headers of the site](#mime-types-and-headers) replace those of the same name, but for a `Content-Security-Policy`, which goes with the backend's: browsers apply both. `Server` is Turbo's. Neither the MIME types, the indexes, the error pages nor the precompressed files of the site apply. Events (`text/event-stream`) and **WebSockets** work, these asked with a `GET` of HTTP/1.1 without a body, as browsers do: any other request goes on without asking for the change.

**Its time** isn't limited by `WT` nor `WFT`, but by [`BT`](#5-general-configuration-api-setkey): how long it may go without a byte in either direction. A program that is silent for longer has to send something now and then: a WebSocket, a ping. The body of the request has to arrive within `RT`, as that of a script: raise it, with `MBB`, for large uploads.

| When | The visitor gets |
|---|---|
| Their body is malformed or doesn't arrive within `RT`, or passes `MBB` | 400, or 413 |
| The backend isn't there, its certificate isn't valid or it breaks the protocol | 502 |
| It is silent for `BT` before its answer | 504 |
| It has its [`BR`](#requests-to-a-backend) requests | 503 with `Retry-After: 2` |
| The backend is Turbo itself, directly or through another server | 508 |
| It ends halfway, or is silent for `BT` then | What came, and the connection is cut |

A backend that asks Turbo for something mustn't send it the `Cdn-Loop` that it got, or the request gets 508.

The page of those errors is the one of [§7.2], without the reason, which is in the log once a minute at most. The limits of each client, the denied IPs, HTTPS and the log of visits are those of the rest of the site.

**Close the port of the backend** to the network: whoever reaches it without Turbo skips the limits, the denied IPs and what a rewrite covers, and can write `X-Forwarded-For`. The best is that it only listens on `127.0.0.1`.

#### MIME Types and Headers

- **An extension** is what follows the last dot of the name: `php`, not `blade.php`. It has 12 bytes at most: letters, digits and `-`, in any case. An empty one is that of the files without an extension.
- **A header** goes with the files of the site and the answers of its scripts, and replaces the one of the same name, in any case. HTTP's own are refused: `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer` and `Upgrade`.
- **In the errors of Turbo** for a file or a script (412, 413, 416, 500, 503, 504), the site's headers go too, except those that say how to keep or decode a body, so that no cache keeps the error: `Cache-Control`, `Expires`, `Surrogate-Control`, `X-Accel-Expires`, `ETag`, `Last-Modified`, `Content-Encoding`, `Content-Disposition` and those that end in `-Cache-Control`.

#### Preprocessors

The program runs the files of an extension: `cgi>`, the default, starts it for each request; `dx>` keeps it running ([§6.4]). Its path has 128 bytes at most, may use `{TURBO_CURRENT_DIR}` and must exist. It runs in its own folder, without arguments, with the user of the site ([§8.5]). If that user can't reach the program, the answer of `addPreprocessor` says so, with the order that solves it.

| The script gets | Value |
|---|---|
| `SCRIPT_FILENAME`, `DOCUMENT_ROOT` | The file, and the `@` of the site |
| `SCRIPT_NAME`, `PATH_INFO` | The path of the script, after the rewrite, and nothing |
| `REQUEST_URI`, `QUERY_STRING` | What the client asked for, and its query, with [the parameters of the rewrite](#rewrites) |
| `HTTP_*` | The headers, but those with `_` in their name, the panel's session cookies and the header `ok` |
| `HOME`, `TMPDIR`, `TEMP`, `TMP` | The home folder of the user of the site, which only that user reads ([§8.5]). On Windows, `USERPROFILE`, `TEMP` and `TMP` |

**Its answer**, in both modes:

- A CGI gives its status in a header `Status`. The headers of the connection (`Transfer-Encoding`, `Connection`, `Keep-Alive`, `Trailer`, `Upgrade`…), a `Content-Length` written twice and a value with control characters are dropped.
- It goes out whole when the script ends. If the script is quiet for 100 ms, what it wrote goes out, and from then on everything does at once. The headers don't go alone with a 204, a 304, a redirect or a `Content-Length: 0`, to a `HEAD`, without a `Content-Type` or over HTTP/1.0.
- No more bytes go out than `Content-Length` declares, and none with a 204 or a 304. With fewer, the connection is cut, so that the answer never looks complete.
- A script ends when its client goes away or when `WT` is over: 504 if it hadn't answered.
- Its standard error goes to Turbo's log, where equal messages are grouped once a minute.

**In `turbo.config`**, a preprocessor that can't be used is kept, with a warning, and the files of its extension answer 500, unless another entry serves them. A key such as `"php "`, `"*.PHP"` or `"blade.php"` counts for `php`.

#### Indexes

- They are tried in the order in which they were added. One that is there but can't be read answers 503: the next one isn't served in its place.
- A new site has `index.html`.
- The name is a single file, valid on every system by the rules of the uploads ([§9]).

### 6.2. Delete Resources (`del<Type>`)

| Endpoint | `a` | `b` | Answers: 200, and 400 |
|---|---|---|---|
| `delSite` | | Password | `"Site deleted"`, `"Subdomain deleted"`; `"Site not found"`, `"Subdomain not found"` |
| `delRewrite` | Source | Password, if it is a proxy or in the endpoint of one | `"Rewrite deleted"`, `"Proxy deleted"`; `"Rewrite not found"` |
| `delMIME` | Extension | Password | `"MIME deleted"`; `"MIME not found"` |
| `delHeader` | Name, in any case | Password | `"Header deleted"`; `"Header not found"` |
| `delPreprocessor` | Extension. Its files are then served as text, with their source | Password | `"Preprocessor deleted"`; `"Preprocessor not found"` |
| `delIndex` | File name | | `"Index deleted"`; `"Index not found"` |
| `delAlias` | Host | | `"Alias deleted"`; `"Alias not found"`, `"Alias of another site"` |

**`delSite`** deletes the folder of the site, with its subdomains, or that of the subdomain in `d`. Before that, it ends all that the scripts of what it deletes have running ([§8.5]), and empties the home folder of its account and takes away its password, unless it is the account of the site of a deleted subdomain, which stays as it is. The account stays: if the site comes back, it is the same one. While it does, they answer 503 with `Retry-After: 2`. If its client closes the connection while it waits, nothing is deleted.

| Answer | When |
|---|---|
| 200 `"Site deleted, but some of its files couldn't be. They aren't served: delete their folder by hand (<folder>)"` | Some files are of another user, for example. The folder is `.turbo-deleted-<random>`, and Turbo tries again when it starts, an hour later or more |
| 200 `"Site deleted: Turbo forgets the settings it kept for it (no folder is deleted)"` | It was in `~` ([§4.1]), without its folder. If the folder is there, or can't be looked at, 400 |
| 400 `"Error deleting: the folder of <name> can't be moved, as while a download, a script or another program has something of it open: nothing is deleted. Try again later"` | On Windows, after waiting some 10 seconds |
| 400 `"Without b.example.com, the site *.example.com would serve panel.b.example.com, where the panel answers: use another host for the panel (PA) first. Nothing is deleted"` | Another site would take a host of the panel |

#### While the Disk of the Sites Is Away

It is away while the sites directory isn't there or can't be listed, or while another one is in its place, with neither its `turbo.config` nor the folder of any of its sites (an empty mount point). Then `addSite`, `addSubdomain`, `delSite`, `setC`, and `cfgC` and `cfgPC` with `a=1`, get 400 with the reason, and nothing changes. A new, empty directory is used once it has the folder of a site, which Turbo sees within 30 seconds. When the disk is back, look at whether the changes that weren't saved are still there: its `turbo.config` may have applied again.

### 6.3. Expressions in Headers and Rewrites

The value of a header and the target of a rewrite or a [proxy](#proxies) can be computed for each request. A value that starts with `=` is an expression, also in `turbo.config`; the panel adds the `=` by itself. That of a proxy goes after its mark: `proxy>=…`. A fixed header that starts with `=` is written `='=text'`.

```text
Cache-Control                 =EXT in ['css', 'js'] ? 'public, max-age=31536000' : 'no-cache'
Access-Control-Allow-Origin   =oneOf(HEADER('Origin'), ['https://app.example', 'https://admin.example'])
Content-Disposition           =EXT == 'pdf' ? 'attachment; filename=' + quoted(FILE) : ''
/go  →                        ='https://' + oneOf(QUERY('to'), ['a.example', 'b.example']) + '/x'
```

**The language** is a subset of CEL (Common Expression Language), without loops:

| Element | Meaning |
|---|---|
| `'text'`, `"text"` | A text. Its only escapes are `\\`, `\"` and `\'`; it can't have line breaks |
| `a + b` | The two texts joined |
| `c ? a : b` | `a` if `c` is true, else `b` |
| `a == b`, `a != b` | Two texts, or two conditions, equal or not |
| `a in ['x', 'y']` | `a` is one of the texts of the list |
| `!c`, `c && d`, `c \|\| d`, `(…)` | Not, and, or, and grouping |

**The variables** are the [keywords of the rewrites](#rewrites), without their braces, and:

| Variable | Value |
|---|---|
| `IP` | The client's IP address |
| `HTTPS` | A condition: the request came by HTTPS |
| `METHOD` | The method of the request |
| `PATH` | Only in a header: the path of the file served |

In a header, `DIR`, `FILE`, `EXT` and `PATH` are those of the file served, after the rewrite and the index. In a rewrite, those of the path as it was written: a condition such as `FILE == 'a.txt'` misses `A.TXT` where the disk takes both for the same file. To close a file, use a rewrite of its own, or say which ones are open.

**The functions:**

| Function | Gives |
|---|---|
| `HEADER('Name')` | That header of the request, with its values joined by `, `. `HEADER('Host')` is the host that chose the site |
| `QUERY('name')` | That parameter of the query, decoded (`+` is a space). Only `&` separates parameters |
| `COOKIE('name')` | That cookie, as it came, without decoding it |
| `oneOf(v, ['x', 'y'])` | The text of the list that is equal to `v`, or `''` |
| `token(v)` | `v` if it has 1 to 128 characters of `A-Z a-z 0-9 . _ ~ -`, or `''` |
| `quoted(v)` | `v` between double quotes, with its `\` and `"` escaped. Not in `Set-Cookie`, `Content-Security-Policy`, `Content-Security-Policy-Report-Only` nor `Refresh`, where the quotes don't protect |
| `urlencode(v)` | `v` with everything but `A-Z a-z 0-9 . _ ~ -` as `%XX`. A target takes it as it is |
| `lower(v)`, `upper(v)` | `v` in lower or upper case (ASCII letters) |
| `v.startsWith(s)`, `v.endsWith(s)`, `v.contains(s)` | A condition |
| `v.matches('pattern')` | A condition: `v` matches the pattern (RE2 syntax) |

- The names and the patterns are written in the expression, between quotes.
- What isn't there gives `''`. So does a parameter or a cookie that the scripts could read in different ways (`dx-lua` and PHP): one repeated with another value, an array (`id[]`), another spelling that PHP takes for the same name (`id.x`, `id_x`), a cookie with `%XX`, quotes or spaces around it, or one after the first 1000.
- So let through what you recognize, `QUERY('id').matches('^[0-9]+$')`, instead of stopping it, `QUERY('role') != 'admin'`, which is also true for those `''`.
- The credentials can't be read: the headers `Cookie`, `Authorization`, `Proxy-Authorization` and `ok`, and the cookies `turbo_session` and `__Host-turbo_session`.

**What may go where.** It is checked when the expression is added (400 `"Expression: … (position N)"`) and again for each request:

- **A header** can't carry what the client sends as it came (`HEADER`, `QUERY`, `COOKIE`, `FIRST_REQUEST`, `FIRST_QUERY`, `DIR`, `FILE`, `EXT`, `PATH`, `REWRITE_COMPLEMENT`, `METHOD`): it goes through `oneOf`, `token`, `quoted` or `urlencode`. A condition may read anything.
- **`Refresh`, `Location` and `Content-Location`**, which a browser follows, can't carry `SUBDOMAIN` nor `FIRST_SUBDOMAIN` either, unless through `oneOf`: redirect with a rewrite. In other headers that name an origin (`Access-Control-Allow-Origin`, `Content-Security-Policy`, `Link`), write a `.` and a domain of yours after them.
- **A target** starts with a text of the expression: `/…`, `http://…` or `https://…`. It follows the rules of a [target written as a text](#rewrites), also those of the host of a redirection, which may be chosen with `oneOf`. What it gives for the request says whether it is a domain alone.
- **The target of a proxy** may be an address, `http://…` or `https://…`, a path of the site or `''`, one for each case. The host of the address, with its port, is written in the expression or chosen with `oneOf`: no variable can be in it.
- The log warns if a value that may give nothing would leave `//` or `..` in a target: `'/' + EXT + '/x'`, or `/{EXT}/x` as a text.

**The result:**

- `''` sends no header, or doesn't apply the rewrite or the proxy.
- The headers that an expression reads, and `Cookie` if it reads one, are added to `Vary`.
- If it fails for a request, the answer is 500, before the script runs, and the log says why. One of `turbo.config` that doesn't compile answers 500 until it is fixed: in the whole site if it is a header, in the paths of the source if it is a rewrite or a proxy.

| Limit | Value |
|---|---|
| The expression | 2048 bytes, 512 elements, 32 levels of parentheses, `!`, calls and `? :` |
| A list | 64 texts of 512 bytes |
| The patterns of `matches` | 256 bytes each, and 1000 steps in all once compiled (`\pL{1000}` has thousands) |
| The name that `HEADER`, `QUERY` or `COOKIE` reads | 128 bytes |
| A text while it is computed | 8 KiB |
| The result | 512 bytes in a header, without control characters; 2048 in a target |

### 6.4. The Mode dx: Workers That Turbo Keeps

A preprocessor `dx>` keeps its program running, a **worker**, and gives it the requests one after another through its standard input and output, instead of starting it for each one. In `turbo.config`: `"lua": "dx>/opt/turbo-dx/dx-lua"`. The worker for Lua, `dx-lua`, and the library for writing others are in [`dx/`](dx/README.md).

- **How many there are:** as many as requests of that program at a time, within `CGP`. The sites that name a program and have the same user ([§8.5]) share its workers. One idle for 60 seconds ends within the next minute, and so does the one that has been idle the longest when there are more than `CGP` among all the programs.
- **When one starts,** it has 5 seconds to write its greeting. If it fails, its program isn't started again for 1 second, then 2, 4… up to 30, and its requests get 500 meanwhile.
- **When one is used again:** only after an exchange that ended as the protocol says. Otherwise it is killed, with everything that it started.
- **If a worker had ended** when it is given a request, another gets the request, once: if nothing of it was sent, or if it can be repeated (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT` or `DELETE`, without a body) and there was no answer. A `POST` or a `PATCH` is never repeated.

The rest is as for a CGI ([§6.1](#preprocessors)): the variables, the turns, `MBB`, `WT` and the filters of the answer. Two things change: an error status without a body gets the site's template, without the worker's `Content-Encoding`, `Content-Range`, `Content-Disposition`, `ETag` and `Last-Modified`; and a header `Status` is one more header.

| What happens | Answer | The worker |
|---|---|---|
| It doesn't start or greet, ends or breaks the protocol, before its answer starts | 500 | Killed |
| `WT` is over before its answer starts | 504 | Killed |
| All the workers that `CGP` allows are in use or starting | 503 with `Retry-After: 2` | |
| It ends, breaks the protocol or runs out of `WT` once its answer started | The connection is cut | Killed |
| It sends less than its `Content-Length` | The connection is cut | Used again |
| The client goes away | | Killed |

The log says why, once a minute at most.

**The protocol DX 3** is the contract for whoever writes a worker. The integers are unsigned and little-endian: the id has 64 bits, the rest 32.

```text
worker, once, when it starts:  "DX3\n"
Turbo, a request:               u64 id, u32 M, M bytes of pairs, then the body (CONTENT_LENGTH bytes)
worker, its answer:             u64 id, u32 H, H bytes (u32 status, pairs of headers), then chunks: u32 n, n bytes … u32 0
pairs:                          u32 count, then for each: u32 length, name, u32 length, value
```

- The pairs of a request are the variables of a CGI, and `DX_TIMEOUT_MS`, the milliseconds that the worker has: what is left of `WT` less a tenth, 250 ms at most, so that it answers in time (0: no limit). `CONTENT_LENGTH` only comes with a body. `DX_GRANTS`, the accesses granted to the script, is reserved: Turbo doesn't send it yet.
- The answer repeats the id of its request. With another id, or if something was written before the request, the worker is killed and the request gets 500.
- The status goes from 200 to 599. The head has 64 KiB at most, and each chunk 1 MiB.
- The worker reads the whole request before it answers, writes only the protocol to its standard output (its messages go to the standard error, and so to the log), and ends when its input closes.
- It keeps nothing of a request for the next one, which may be of another site, and checks that `SCRIPT_FILENAME` is inside `DOCUMENT_ROOT` before it reads it.

---

## 7. Global Security and Interface API

### 7.1. Denied IP Control

A denied IP gets 429, with the seconds left in `Retry-After`, and its new connections are closed.

| Endpoint | `s` | `d` | `b` | Answers: 200, and 400 |
|---|---|---|---|---|
| `addDenied` | IPv4 address, or IPv6, which denies its whole /64 | UNIX date of the end; `0` or a past one deletes the denial | Password | `"Denied IP added"`, `"Denied IP modified"`, `"Denied IP removed"`; `"Denied IP unchanged"`, `"Invalid IP"`, `"Invalid UNIX date"`, `"Expired UNIX date"` |
| `delDenied` | The address | | | `"Denied IP removed"`; `"IP not found"` |

The address that asks (`"Current IP"`) and the loopback ones (`"Loopback IP"`), or one of the same /64, can't be denied.

### 7.2. HTTP Status Code Responses

The template of an error page, for every site. `{TURBO_RESPONSE_CODE}` is the code.

| Endpoint | `s` | `d` | `b` | Answers: 200, and 400 |
|---|---|---|---|---|
| `addHttpCodeResponse` | Code from 400 to 599, or `0` for those without their own | Template, 1 to 2,048 bytes, with line breaks if needed | Password | `"Response saved"`; `"Response unchanged"`, `"Invalid HTTP code"`, `"HTTP code out of range"`, `"Response too short or too long"` |
| `delHttpCodeResponse` | The code | | Password | `"HTTP code response removed"`; `"Response not found"`, `"Fixed response"` for `0` |

To get back the original text of `0`, take it out of `turbo.config`.

An error page carries the policy of [§1.2], and `sandbox`: it runs no scripts, doesn't redirect, sends no forms and loads no external styles, fonts or images. Inline styles and `data:` images work.

### 7.3. Global Character Replacement in URIs

They add to those of [§2.1], and are undone in the same parameters.

| Endpoint | `s` | `d` | `b` | Answers: 200, and 400 |
|---|---|---|---|---|
| `addCharsReplace` | The characters, 1 to 4 bytes, without letters or digits | Their token, 2 to 16 bytes | Password | `"Character replacement saved"`; `"Replacement unchanged"`, `"Fixed replacement"`, `"Letters and digits are never replaced"`, `"No character"`, `"Too many characters"`, `"Replacement too short or too long"` |
| `delCharsReplace` | The characters | | Password | `"Character replacement removed"`; `"Replacement not found"`, `"Fixed replacement"` |

A token can't have a replaced character, nor contain another token or be inside one: 400 with the reason.

---

## 8. SSL Certificate and Redirect API (`cfg<KEY>`)

`POST /admin:inside:cfg<KEY>`, with the site in `s` and the subdomain in `d` (empty for the site itself). `cfgPC`, `cfgAC`, `cfgPM` and `cfgPN` take neither.

| Endpoint | `a` | What it does | Answers: 200, and 400 |
|---|---|---|---|
| `cfgC` | `1` or `0` | Issues or deletes the certificate | See [§8.1] |
| `cfgPC` | `1` or `0` | The same with the panel's | See [§8.2] |
| `cfgAC`, `cfgM`, `cfgPM`, `cfgN`, `cfgPN` | A mode, or `1` or `0` | The automatic certificates | See [§8.6] |
| `cfgS` | `1` or `0`, exactly | Turns HTTPS on or off ([§8.3]) | `"HTTPS redirect enabled"`, `"HTTPS redirect disabled"`; `"HTTPS redirect already enabled"`, `"SSL certificates invalid or missing"`, `"Invalid value: 0 or 1"` |
| `cfgR` | `1` or `0` | Redirects `www.<site>` to `<site>` (301) | `"Redirect to root enabled"`, `"Redirect to root disabled"`; with `cfgW` on, `"Redirect to www enabled"` |
| `cfgW` | `1` or `0` | Redirects `<site>` to `www.<site>` (301) | `"Redirect to WWW enabled"`, `"Redirect to WWW disabled"`; with `cfgR` on, `"Redirect to root enabled"` |
| `cfgE` | E-mail, or empty to remove it | The e-mail for Certbot. Without it, the certificate stays but isn't renewed | `"E-mail saved"`, `"E-mail removed"`; `"E-mail unchanged"`, `"Invalid e-mail value"`, `"Invalid e-mail length"` |
| `cfgA` | `dns-<provider>` (`dns-route53`), or empty for webroot | How Certbot proves the domain. With a wrong one, the renewals fail | `"Adapter saved"`; `"Invalid adapter: dns-<provider> is accepted"` |
| `cfgZ` | `1` or `0` | Precompressed files ([§8.4]) | `"Precompressed files enabled"`, `"Precompressed files disabled"` |
| `cfgU`, `cfgK`, `cfgD` | A name, a password or folders | The user that runs the scripts, and where it can write | See [§8.5] |

- Some need the current password in `b` ([§1.2]). `d` is always sent, even if empty.
- `cfgR` and `cfgW` exclude each other. They are only for the site itself (`d` empty), and not for the site `*`: otherwise, 400 with the reason. They don't redirect the aliases of a wildcard site. `cfgR` isn't turned off if a wildcard site would then serve a host of the panel.
- An e-mail has 5 to 40 bytes, one `@`, a domain with a dot, and no spaces, `#`, `--` nor a leading `-`.

### 8.1. Operational Detail: Certificate Issuance (`cfgC`)

| Parameter | With `a` | Meaning |
|---|---|---|
| `z` | `1` or `0` | The e-mail, as in `cfgE`. It is saved, even if the action then fails |
| `y` | `1` or `0` | The adapter, as in `cfgA`. It is saved too. An empty one is ignored |
| `x` | `0` | `1`: also stops using the certificate. Without it (or with `0`), the one in use stays until another is installed or Turbo restarts |

**To issue it,** send `a=1`, and repeat the request while the answer is 202. The panel does it every 5 seconds, for 11 minutes at most.

| Code | Body | Meaning |
|---|---|---|
| 202 | `{"message":"Please wait, certificate in process","status":"WAIT"}` | It has just started |
| 202 | `{"message":"Please wait, certificate being processed","status":"WAIT"}` | Certbot is working. It has 3 minutes, or 10 with an adapter |
| 202 | `{"message":"Please wait, certificate busy on <domain>","status":"WAIT"}` | Certbot is working for another site. Turbo tries again every 30 seconds |
| 200 | `"SSL certificate active"` | The certificate is in place, and isn't due for its renewal: Certbot isn't run |
| 400 | `"E-mail required to create the certificate"` | No e-mail is saved or sent |
| 400 | The output of Certbot, `"Certbot is not installed"`, `"Certbot can't be run: …"`, `"Certbot didn't end within its time limit (3m0s) and was stopped"`… | The last attempt failed, also one of the automatic renewal. It is answered once: the next request tries again |
| 400 | `"The certificate wasn't asked for, as its files can't be written in their folder: …"` | The permissions of the site's folder |
| 400 | `"The certificate was issued, but by the clock of this system it is already due for its renewal: check the clock"` | It is in place. Asking again would issue another |

Certbot works in `turbo.certificates/<site>` or, on Windows as administrator, in `C:\ProgramData\Turbo\certificates\<site>`. On Windows it also reads `C:\Certbot\cli.ini`, whatever folders it is given: as administrator, Turbo makes `C:\Certbot` for the administrators only if it isn't there, and doesn't run Certbot while someone else can change that folder or that file. The new `fullchain.pem` and `privkey.pem` go to the folder of the site and are put in use at once; until then, the previous ones stay in use. Without an adapter, the site serves the files of the challenges as they are: without redirections, rewrites, preprocessors nor computed headers.

**To delete it,** send `a=0`:

| Code | Body | Meaning |
|---|---|---|
| 200 | `"SSL certificate deleted"` | Its files are deleted |
| 200 | `"SSL certificate deleted, and no longer in use"`, `"SSL certificate no longer in use"` | With `x=1`; the second one, if there were no files. The site keeps its setting `S`, but has no HTTPS until another certificate is installed |
| 400 | `"No certificate"` | There are no files |
| 400 | `"Error deleting the SSL files"` | One of them can't be deleted: neither is |
| 400 | `"The certificate is being issued or renewed: delete it once Certbot is done"` | Certbot works on it, or waits to |

**Automatic renewal.** When it starts and every 24 hours, Turbo renews the certificates that it issued, if the site has an e-mail and they are due: with 30 days left, or a third of their life if that is less (half, for one of less than ten days). If it fails, it tries again the next day: the error is in `C` and in the log. The certificates put by hand aren't renewed; the log warns before they expire.

### 8.2. The Panel's Own Certificate (`cfgPC`)

One certificate for all the host names of `PA`, in the folder `turbo.panel/` of the sites directory. It works as `cfgC`, with these differences:

| | |
|---|---|
| Parameters | `a`, `z`, `y` and `b`. `z` is saved as `PCE` and `y` as `PCA` in `.` of `turbo.config`. An empty `y` goes back to webroot, which is a change too: it needs the password |
| Success | `"Panel certificate active"`, `"Panel certificate deleted"` |
| 400 | `"PA has no host of its own for the panel: add one first"`, `"No panel certificate"`, `"Error deleting the panel certificate files"` |
| `a=0` | It also stops using it, and its answer over HTTPS sends `Strict-Transport-Security: max-age=0`, so that the browsers can reach the panel by HTTP again |
| State | `PCC` of `sites` ([§4.1]): `true`, in use and not due for its renewal; `"WAIT"`, Certbot is working; `false`, anything else |

One put by hand in `turbo.panel/` is used too, but not renewed. In webroot mode, Turbo answers the challenges (`/.well-known/acme-challenge/<token>`) from `turbo.panel/webroot`, only on the hosts of `PA`.

### 8.3. Operational Detail: Hot SSL Activation (`cfgS`)

- **With `a=1`**, Turbo loads `fullchain.pem` and `privkey.pem` from the folder of the site and opens port 443 (or `TURBO_HTTPS_ADDR`) if it was closed, without restarting. From then on, it redirects the site from HTTP to HTTPS (301), on the hosts that a certificate covers: an alias without one is still served by HTTP. In the automatic mode ([§8.6]), the files aren't needed: the site is redirected once it has a certificate.
- **With `a=0`**, it stops using the certificate. The files stay, and so does the port. The host still answers by HTTPS if another certificate in use covers it, such as a wildcard.
- In a TLS connection, each name gets the certificate that covers it. Without one, or without a name (access by IP), the connection is refused.

### 8.4. Operational Detail: Precompressed Files (`cfgZ`)

Turbo doesn't compress. With `cfgZ` at `1`, it serves the copies that a deployment leaves next to each file: `site.css.br` (Brotli) or `site.css.gz` (gzip) for `site.css`.

- **Who gets one:** a `GET` or `HEAD` whose `Accept-Encoding` accepts it. If it accepts both, the one with the higher `q`, and `br` if they are equal.
- **The answer** has `Content-Encoding`, the `Content-Type` of the file and an `ETag` of its own. Every file of the site has `Vary: Accept-Encoding`.
- **The file goes as it is** if there is no copy, or it is empty, a folder or can't be read; if the request has `Range`; if the URL ends in `/index.html`; if a preprocessor runs the file, or the site has one for `br` or `gz`; and if the site sets `Content-Encoding` or `ETag`.
- **The dates aren't compared:** whoever changes a file makes its copies again, or deletes them.

### 8.5. Operational Detail: The User of Each Site (`cfgU`, `cfgK`, `cfgD`)

On Linux as root, and on Windows as administrator, the scripts of each site run with an account of the system that Turbo makes for it. It reads the `@` of the site, writes in the folders of `D` and in its home folder, and reaches neither the other sites nor what is Turbo's. A subdomain uses that of its site until it is given one of its own.

| Endpoint | `a` | Answers: 200, and 400 |
|---|---|---|
| `cfgU` | The new name of the account: `tb-` and 1 to 17 lower-case letters, digits, `-` or `_`. Empty, the one that Turbo gave it or, in a subdomain, the account of its site again | `"User renamed"`, `"The subdomain has its own user now"`, `"The subdomain uses the user of its site"`; `"User name unchanged"`, `"User name taken"`, `"Invalid user name: …"`, `"The permissions of this site are still being set: try again"`, `"The @ of this site is that of …: change it there"` |
| `cfgK` | A password of 12 to 64 bytes, to use the account out of Turbo. Empty, none | `"Password saved. …"`, `"Password removed"`; `"The password must have 12 to 64 bytes, without control characters"`, `"The system refuses this password"`, `"This subdomain uses the user of its site: …"`, `"This user has no account in the system"`, `"The @ of this site is that of …: change it there"` |
| `cfgD` | The folders of the `@` in which the scripts can write, between commas; `/` for all of it, and empty for none | `"Writable folders saved"`; `"Folder not found: <folder>"`, `"Invalid folder: …"` |

- The three need the current password of the panel in `b`.
- **Without users** (`ISO` isn't `1`, [§4.1]), `cfgU` and `cfgK` answer 400 `"Per-user isolation is disabled"`. `cfgD` keeps the folders for when there are.
- **With another name,** the account keeps its number and its files, and the scripts in progress go on.
- **A subdomain that changes its account** answers 503 to its scripts while Turbo gives its files to the new one. When it goes back to that of its site, what its own has running ends, its home folder is emptied and it loses its password.
- **A password** isn't needed for the scripts, and no query returns it. On Linux it gives the account a shell, and lets it sign in over SSH if the server takes passwords: `DenyUsers tb-*` in `sshd_config` prevents it. On Windows it allows a local session, as `runas` starts; if it is changed out of Turbo, the scripts of the site don't run until it is written here too.
- **`cfgD` is saved with `setC`,** as the other settings. The other two are applied in the system at once, and aren't in `turbo.config`. The same value again in `cfgD` sets the permissions again.
- **If the permissions can't be set,** the answer 200 ends in `", but its scripts won't run for now: …"`, with the reason. Turbo tries again every 30 seconds, and the scripts answer 503 meanwhile.
- **Two sites whose `@` is the same folder,** or that have one inside the other, use the same account, which is changed in the one that `UI` says.
- **On Linux,** `turbo.config`, `turbo.visits`, `turbo.certificates`, `turbo.panel` and every `privkey*.pem` of the sites folder are closed to the sites every 30 seconds, also those put there by hand. What belongs to someone else can't be closed: the log says which, and the order that does.
- **The data folder** (`STATE_DIRECTORY`) keeps the accounts of the sites, with their numbers, names and passwords. Keep it in a container: without it, the sites get new accounts (on Linux, never with the number of an `@`), without the names and passwords that you gave.
- **On Windows, with `/` in `D`,** the `@` gets an empty file `turbo.keep`, which the scripts can't delete: an `@` that isn't empty can't be replaced with a link.
- **On Windows, what a script holds open** and doesn't let go of isn't waited for longer than 2 seconds: its page answers 503 with `Retry-After: 2`. To delete a site, what its scripts have running is ended first if it is in the way.

### 8.6. Operational Detail: Automatic Certificates (`cfgAC`, `cfgM`, `cfgPM`, `cfgN`, `cfgPN`)

In the automatic mode, Turbo asks an authority for the certificates and renews them by itself, without Certbot: Let's Encrypt, or that of `TURBO_ACME_CA`. In the manual one, they are those of [§8.1] and [§8.2]. Until the terms of the authority are accepted, every site is in the manual mode.

**The mode** of a site is the one chosen for it (`M`). Without one, it is the manual one if it has an adapter (`A`); if not, the global one (`CM`), automatic by default. A wildcard without aliases and a name that isn't public (`localhost`, `nas.lan`) are always manual. The hosts of `PA` that no site serves follow the same rule, with `PCM` and `PCA`. One that is manual for its adapter stays so when `cfgA`, or `cfgPC`, empties it.

| Endpoint | Parameters | What it does | Answers: 200, and 400 |
|---|---|---|---|
| `cfgAC` | `a`: `auto`, `manual` or empty. `z`, if it is sent: the e-mail for the authority, or empty for none. `t=1`: its terms are accepted. `b` | Sets the global mode, and forgets the one chosen for each site and for the panel. With `a=manual` and `t=1`, `cfgM` can then choose the automatic one for some sites. With `a` empty, it only changes the e-mail | `"Automatic certificates: on. Save the configuration to keep it"`, `"Automatic certificates: off. Save the configuration to keep it"`, `"Automatic certificates: only in the sites that you choose. Save the configuration to keep it"`, `"E-mail of the automatic certificates saved"`; `"The terms of the certificate authority must be accepted (t=1)"`, `"Invalid value: auto, manual or nothing"`, or what is wrong with the e-mail |
| `cfgM` | `s`, `d` and `a`: `auto`, `manual`, or empty for none chosen. `b`, unless `a` is `auto` | Chooses the mode of a site | `"Automatic certificate: on"`, `"Automatic certificate: off"`; `"No automatic certificate for \"<site>\": …"`, with the reason |
| `cfgPM` | `a` and `b`, as in `cfgM` | Chooses that of the panel's own hosts | `"Panel certificate: auto"`, `"Panel certificate: manual"`; `"The panel has no host of its own that can have a certificate"` |
| `cfgN` | `s`, `d` and `a`: `0`, or `1` to try again now what failed | Says how the certificate of a site is | `"Automatic certificate in use until <YYYY-MM-DD>"`; `"<name>: <reason>. Next try: <YYYY-MM-DD HH:MM> UTC"`, after `"The certificate in use expires on <YYYY-MM-DD>, and it couldn't be renewed: "` if there still is one, `"The automatic certificates are off here"` |
| `cfgPN` | `a`, as in `cfgN` | The same with the panel's | The same |

While it is being asked for, `cfgN` and `cfgPN` answer 202 `{"message":"Please wait, automatic certificate in process","status":"WAIT"}`: repeat the request with `a=0`. The panel does it every 5 seconds.

| Key of `.` | Value |
|---|---|
| `CM` | `manual`, if it is the global mode |
| `CE` | E-mail for the authority, if there is one. It isn't that of Certbot (`E`, `PCE`) |
| `CT` | `1`, if its terms were accepted |
| `PCM` | Mode chosen for the panel's own hosts, if there is one |
| `CAA` | `1` if the automatic mode works: the terms were accepted. Only in the queries, as the next ones |
| `CAH` | `0` if the address of HTTPS is only of this machine |
| `CAU` | Page of the authority with its terms |
| `PMM`, `PMS`, `PMU` | `MM`, `MS` and `MU` of the panel's own hosts |

| `MS` | Meaning | `MU` |
|---|---|---|
| `active` | Every name of the site has a certificate | Day that it expires |
| `working` | It is being asked for | Empty |
| `waiting` | It is its turn soon | Empty |
| `failed` | Some name has none: `cfgN` says why | Day of the next try |
| `ending` | There is a certificate, but it expires soon and it couldn't be renewed: `cfgN` says why | Day of the next try |
| Empty | The mode is the manual one | Empty |

- **The names** of a certificate are those of a domain, its subdomains and their aliases, with `www.<site>` if `cfgR` redirects it: up to 100, and the others in another one. Those of the panel have their own.
- **The validation** is HTTP-01 and, if it fails, TLS-ALPN-01, which Turbo answers from memory before the limits of requests. A name that fails is left out, and the others get their certificate.
- **What fails** is tried again after 15 minutes, 1, 3, 6, 12 and 24 hours; a name that isn't in the DNS, every 15 minutes. If the certificate in use is about to expire, the waits are shorter. When the authority says that the account has asked for too many, nothing new is asked for in an hour; when it says it of a domain, only that one waits.
- **The renewal** is when the authority says (ARI, RFC 9773) or, if it doesn't, as in [§8.1].
- **A valid certificate of a folder** goes first, until it is due for its renewal. If the automatic mode can't replace it, Certbot goes on renewing the ones that Turbo issued with it.
- **A site that goes back to the manual mode** keeps using its automatic certificate, if it has `S`, until it expires. If it had no e-mail (`E`), it gets that of `CE`, with which Certbot renews it; changing the mode by hand in `turbo.config`, write `E` too. Certbot doesn't cover its aliases nor its `www`: once the automatic one expires, they are served by HTTP.
- **The store** is `turbo.certificates/_auto` in the sites directory or, on Windows as administrator, `C:\ProgramData\Turbo\web\_auto`. It has the account, the certificates with their keys and what failed. Except in that last case, a copy of the sites folder takes it along. A Turbo that starts to run as administrator on Windows doesn't use the one that it had in the sites directory: it asks for the certificates again.

---

## 9. Physical File Management API (`hardUpload`)

`POST /admin:inside:hardUpload` replaces the whole `@` of a site with the files sent. It writes them apart, in `@.upload-<random>`, and changes the folder at once: if anything fails, `@` stays as it was. The folders in which the scripts can write ([§8.5]) are replaced too, and those that don't come are made empty: what the scripts had kept there is lost.

The body is `multipart/form-data`:

| Parameter | Content |
|---|---|
| `s`, `d` | The site and the subdomain (empty for the site itself), in the URL or in the body |
| `b` | The current password, only in the body and before the first file |
| `f` | A file, repeated for each one. The path in its `filename` is kept without its first folder: `site/img/logo.png` is `@/img/logo.png` |

```bash
curl "http://localhost/admin:inside:hardUpload?s=example.com&d=" -H "ok: $TOKEN" --form-string "b=$PASSWORD" \
  -F "f=@index.html;filename=site/index.html" -F "f=@logo.png;filename=site/img/logo.png"
```

**These names are discarded**, on every system:

- Those that leave `@`: with `..`, absolute or with `:`.
- Those that Windows treats in a special way: ending in `.` or a space, devices (`CON`, `NUL`, `COM1`…), `~` and a digit, or with `<`, `>`, `"`, `|`, `?`, `*` or control characters.
- Those of more than 255 bytes, or 1,024 in the whole path.
- Those already taken in the upload, by a file or a folder. On Windows and macOS, `README.md` and `readme.md` are the same.

**The limits:** `MBB` for the size, with some 600 bytes more for each file; 10,000 parts; 64 KiB for the fields before the files; and `RT` for the time to arrive. For a large site, raise `MBB` and `RT`.

| Code | Body | When |
|---|---|---|
| 200 | `"Data uploaded"` | It is done. If some were discarded, `"Data uploaded. Discarded: <name>, <name>"` |
| 413 | `"Maximum body size exceeded"` | It passes `MBB` or the 10,000 parts |
| 400 | `"The request took longer to arrive than \"Total request read\" (RT, 5s) allows: …"` | It passes `RT` |
| 400 | `"Missing data: the current password (b), before the files"`, `"The current password (b) must come before the files"` | The password is missing, comes late, or the fields before the files take more than 64 KiB |
| 400 | `"Invalid parameters"` | The body is malformed |
| 400 | `"No data"`, `"No valid file; nothing was changed. Discarded: …"` | There is no file, or every one was discarded |
| 400 | `"Site not found"`, `"The site is being deleted: nothing was replaced"`, `"The sites directory changed during the upload: nothing was replaced"` | The site is no longer there |
| 400 | `"The public directory could not be replaced (open files?); nothing was changed"` | On Windows, a file of `@` is open, after waiting some 10 seconds |
| 500 | `"Directory inaccessible"`, `"Error writing <file>; nothing was changed"` | The folder of the site can't be written |
| 500 | `"The public directory could not be replaced, nor left as it was: what the site is missing is in <folder>. Put it back in @"` | The disk failed halfway. The folder is `@.previous-<random>` |

- With a 413, a passed `RT` or a wrong password, the connection is closed without reading the rest: a client that only reads the answer at the end may find it cut.
- An upload that waits is given up if its client closes the connection, or if a later one takes its place.
- If Turbo stops while it changes the folders, the next start puts `@.previous-<random>` back. If there is also an `@`, it only warns: before deleting the old one, see that nothing is missing.

---

## 10. API HTTP Response Code Standard

The body of a 200 or a 400 is a message to show to the user, except in the queries ([§4]). A 429 and a 503 say in `Retry-After` how many seconds to wait.

| Code | When |
|---|---|
| `200` | Done |
| `202` | A certificate is being issued ([§8.1], [§8.6]) |
| `400` | Missing, invalid (`"Invalid parameters"`) or slow (`RT`) parameters, a resource that isn't there, or a wrong current password. Also an invalid `Host`, or a target that doesn't start with `/` |
| `403` | A failed login ([§3.1]), or a request with the cookie from another origin ([§1.2]) |
| `404` | The action doesn't exist, or the panel doesn't answer there (`PA`) |
| `413` | The body passes `MBB`, 10 MiB in a form, or 4 KiB in the login |
| `414`, `431` | The URI passes `MUB`, or the headers `MHB` ([§5]) |
| `429` | The client passed its limits ([§5]) or is denied ([§7.1]), or there were too many failed logins ([§3.1]) or passwords ([§1.2]) |
| `500` | An unexpected error; in a site, a preprocessor or an expression that fails, or a script that isn't run as the sites have no users ([§8.5]) |
| `502` | In a site, the backend of a [proxy](#proxies) can't be reached or doesn't answer as it should |
| `503` | The server passed `CGL`, a password couldn't be checked in time, a script got no turn or no room for its body, or a backend has all the requests that `BR` allows ([§5]). In a site, also while it is being deleted, if its file is there and can't be read (the log says which), or in a script while the permissions of the site are set |
| `504` | A script took longer than `WT`, or a backend was silent for `BT` |
| `508` | The backend of a proxy is Turbo itself |

---

## License

Turbo is under the GNU AGPL v3 or a commercial license, and `customNetHttp`, a modified copy of Go's `net/http`, under the BSD 3-Clause License. See the [README](./README.md#license).

Copyright (C) 2026 [OKZGN](https://okzgn.com)

[§1.2]: #12-headers-and-security
[§2.1]: #21-immutable-fixed-substitutions
[§3.1]: #31-log-in
[§3.2]: #32-log-out
[§4]: #4-query-and-state-retrieval-api-data-retrieval
[§4.1]: #41-get-global-server-state
[§4.2]: #42-get-list-of-subdomains-for-a-site
[§4.3]: #43-get-detailed-data-for-a-subdomain
[§5]: #5-general-configuration-api-setkey
[§6.2]: #62-delete-resources-deltype
[§6.3]: #63-expressions-in-headers-and-rewrites
[§6.4]: #64-the-mode-dx-workers-that-turbo-keeps
[§7.1]: #71-denied-ip-control
[§7.2]: #72-http-status-code-responses
[§7.3]: #73-global-character-replacement-in-uris
[§8.1]: #81-operational-detail-certificate-issuance-cfgc
[§8.2]: #82-the-panels-own-certificate-cfgpc
[§8.3]: #83-operational-detail-hot-ssl-activation-cfgs
[§8.4]: #84-operational-detail-precompressed-files-cfgz
[§8.5]: #85-operational-detail-the-user-of-each-site-cfgu-cfgk-cfgd
[§8.6]: #86-operational-detail-automatic-certificates-cfgac-cfgm-cfgpm-cfgn-cfgpn
[§9]: #9-physical-file-management-api-hardupload
