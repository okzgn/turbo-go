# dx

The workers of Turbo's preprocessor mode **dx** ([§6.4 of the API](../API_SPECIFICATION.md#64-the-mode-dx-workers-that-turbo-keeps)): programs that Turbo starts once and keeps running, and that answer the requests of a site's scripts through their standard input and output.

| Crate | What it is |
|---|---|
| [`dx-lua`](dx-lua/README.md) | A worker that runs Lua scripts (LuaJIT) in a sandbox: no files, no network, no system. |
| [`dx-core`](dx-core/README.md) | The library to write a worker for another language, and the capabilities that scripts may get. |

## Build

With Rust 1.88 or later and a C compiler (MSVC on Windows; `cc` and `make` elsewhere), **from this folder**:

```bash
cd dx
cargo build --locked --release
```

It leaves `dx/target/release/dx-lua` (`dx-lua.exe` on Windows). Install it where Turbo's user can't change it: under the reference systemd unit, owned by root, `0755` and outside `/home`, such as `/opt/turbo-dx/dx-lua`. Releases of Turbo don't include it: build it again when one changes `dx/`. `dx-lua --version` says the commit that it was built from.

- **On Windows,** the build needs the options of `.cargo/config.toml`, which `RUSTFLAGS` replaces. If it fails with `"minilua" is not recognized`, take `NoDefaultCurrentDirectoryInExePath` out of the environment.
- **To give the program to others** without the paths of your computer in it: `RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"`, and the notices of LuaJIT and mlua (MIT) with it.

## Use it in Turbo

In the panel, **Add preprocessor** in the site: the extension `lua`, the mode **DX** and the path of `dx-lua`. Or in `turbo.config`:

```json
"?": { "lua": "dx>/opt/turbo-dx/dx-lua" }
```

Turbo starts workers as the requests need them, up to `CGP`, and ends those that have been idle for a minute. A new version of the program is used once the old workers end, or when Turbo restarts. The limits of a CGI apply: `MBB`, `CGP` and `WT`.

Each worker of `dx-lua` reserves 256 MiB of stack, which only counts as memory as far as a script uses it, except on Linux with `vm.overcommit_memory=2`.

## The protocol DX 3

For whoever writes a worker without `dx-core`. Integers are unsigned and little-endian: the id has 64 bits, the rest 32.

```text
worker, once, when it starts:  "DX3\n"
Turbo, a request:               u64 id, u32 M, M bytes of pairs, then the body (CONTENT_LENGTH bytes)
worker, its answer:             u64 id, u32 H, H bytes (u32 status, pairs of headers), then chunks: u32 n, n bytes … u32 0
pairs:                          u32 count, then for each: u32 length, name, u32 length, value
```

- **Request:** its pairs are the variables of a CGI, with the same names, and `DX_TIMEOUT_MS`, the milliseconds that the worker has (0: no limit). `CONTENT_LENGTH` is absent without a body. `DX_GRANTS`, the capabilities granted, is reserved: Turbo doesn't send it yet.
- **Answer:** the id of its request, a status from 200 to 599, a head of 64 KiB at most and chunks of 1 MiB at most. `Content-Length` is optional; with it, no more bytes than it declares go out. An error status without a body gets the site's template.
- What the worker writes goes out when it pauses for 100 ms, or when it ends the answer.
- A worker that breaks the protocol, writes out of turn, doesn't answer within `WT` or loses its client is killed. Its client gets a 500 (504 for `WT`), or a cut answer if it had started.

A worker must:

- read the whole request before answering, and write only the protocol to its standard output: its messages, and the text of its errors, go to its standard error, which Turbo logs;
- keep nothing of a request for the next one, as every site that names the program shares it;
- check that `SCRIPT_FILENAME`, resolved, is inside `DOCUMENT_ROOT`, resolved, and answer 404 otherwise;
- end when its input closes, and not before.

## Tests

`cargo test`, in this folder. Those of Turbo with the real `dx-lua`, from the root of the repository:

```bash
TURBO_DX_LUA="$PWD/dx/target/release/dx-lua" go test -count=1 -run 'TestDXLua' ./server
```

## License

AGPL-3.0-or-later, as Turbo.
