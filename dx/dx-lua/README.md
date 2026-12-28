# dx-lua

A worker of Turbo's mode dx that runs Lua scripts with LuaJIT (Lua 5.1) in a sandbox. To build it and use it, see [dx](../README.md). Examples: [`examples/www`](../examples/www).

## A script

It returns its answer:

| It returns | The answer |
|---|---|
| a text | 200, `text/html; charset=utf-8` if it starts with `<`, else `text/plain; charset=utf-8` |
| `nil`, `false` or `""` | 204 |
| a number from 200 to 599 | that status, without a body: from 400, with the site's template (`return 404`) |
| `{ status = 201, headers = { ... }, body = "..." }` | each one optional. A header may have several values: `["Set-Cookie"] = { "a=1", "b=2" }` |

Anything else, or an error, is a 500 with the site's template. The text of the error goes to Turbo's log, never to the client.

- **Escape what comes from the request** with `turbox.html_escape`, or return a table with its `Content-Type`: a text that starts with `<` is a page, also if it was the client who sent it.
- Numbers are written with 14 digits at most. For a large integer, `string.format("%d", n)`.

## What it gets

`REQUEST`:

| Field | What it has |
|---|---|
| `method`, `uri`, `query` | As they came: `GET`, `/a%20b?x=1`, `x=1` |
| `path` | The path asked for, decoded: `/a b`. That of the script is `vars.SCRIPT_NAME` |
| `host`, `remote_addr` | The `Host` of the request and the client's IP |
| `params`, `cookies` | The query, decoded, and the cookies, as they came. The first of a repeated name wins |
| `headers` | By their names in lower case: `REQUEST.headers["user-agent"]` |
| `form` | The fields of a form, `application/x-www-form-urlencoded` or `multipart/form-data` |
| `files` | The files of a `multipart/form-data`: a list of `{ field, filename, content_type, size, data }` |
| `body` | The body; empty for a `multipart/form-data` |
| `vars` | Every variable of a CGI, and `DX_TIMEOUT_MS` |

`METHOD`, `URI`, `QUERY` and `BODY` are short names for those fields.

`turbox` has `urldecode(text)`, `parse_query(text)`, `html_escape(text)`, `json_escape(text)` (without the quotes) and `now_ms()`.

## The sandbox

- **A new Lua state for each request:** nothing of one reaches another.
- **Only the language:** `table`, `string`, `math`, `bit` and the basic functions. There is no `io`, `os`, `require`, `load`, `loadstring`, `dofile`, `loadfile`, `debug`, `ffi`, `jit`, `package`, `coroutine`, `module`, `newproxy`, `gcinfo`, `setfenv` or `getfenv`. LuaJIT's compiler is off, so that the time of a script can be watched.
- **`print`** writes to Turbo's log, 64 KiB for each request at most.
- **`math.random`** isn't a secure source: never use it for tokens or passwords.
- **Scripts:** text, not bytecode, of 64 KiB at most, in a file inside the folder of the site once links are resolved.

| Limit | |
|---|---|
| Memory of a request, with its body, form and files | 16 MiB |
| Body | 8 MiB (413 beyond) |
| Pairs of a query, a form or the cookies | 1000 |
| Headers of an answer | 64 KiB |
| Time | Turbo's `WT`. The script is stopped with a 500, which `pcall` can't avoid. One held inside a single call (a pattern that backtracks, a sort) is ended by Turbo with a 504 |
| Depth of the calls | LuaJIT's: beyond it, the error `stack overflow` |

## Not yet

Writing the answer as it is made, and capabilities (a database, files of the site): the script returns its answer whole, and Turbo grants none.
