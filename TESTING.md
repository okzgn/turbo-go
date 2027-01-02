# Testing and Publishing Turbo

## Running the Tests

```bash
go test -count=1 -timeout 30m ./...
```

They need only the Go of `go.mod` and its modules, which Go downloads the first time: no other network, no ports of the system and no Certbot.

- **Some of them:** `go test -count=1 -run 'Certificate' ./server`.
- **Race detector:** `go test -race -count=1 -timeout 60m ./...`, some three times longer. It needs cgo and a C compiler: use Linux or WSL.
- **Random order:** `go test -count=1 -shuffle=on -timeout 30m ./...`. No test may depend on another.
- **Fuzzing:** `go test -run '^$' -fuzz '^FuzzHost$' -fuzztime 1m ./server`, one target at a time. The seeds run in every test run.
- **Benchmarks:** `go test -run '^$' -bench ResolveRequest -benchtime 2s ./server`.
- **Proxies:** `go test -count=1 -run 'Proxy' ./server`, with backends of the tests on `127.0.0.1`.
- **Automatic certificates:** `go test -count=1 ./internal/autocert` and `go test -count=1 -run Automatic ./server`, with an authority of the tests (`internal/testtools/fakeacme`) in the same process.
- **The panel:** `go test -count=1 -run 'Panel|ThePage' ./server`. What its modules do is checked in Node.js (22 or later), which needs no packages: `node --test server/testdata/panel/`. Without Node.js, that part is skipped.
- **PHP and Lua:** the tests with a real PHP run where `php-cgi` is installed, and those of `dx-lua` where `TURBO_DX_LUA` names it or it is in the `PATH`. Elsewhere they are skipped.
- **As root, on Linux:** the tests of the two processes that Turbo then is, and of the users of the sites, are skipped without root: `sudo env "PATH=$PATH" go test -count=1 -run 'Root|BothProcesses|InheritedCapabilities|Giv(e|ing)|SitesAreIsolated|WithUsers|FromAScript|ScriptsEnd|AccountsOfSites|SiteAccount' ./server`. They make accounts only in a private copy of `/etc`.
- **As administrator, on Windows:** the tests of its two processes, of the users of the sites and of the service make accounts, rights and a service in the machine, and delete them. They are skipped unless you set `TURBO_TEST_ADMINISTRATOR=1` in a console opened with "Run as administrator": `go test -count=1 -run Administrator ./server`. The others start Turbo without those rights, also from such a console.
- **On Windows,** if you set `TOOLS_BIN` (the folder of the helper tools that the tests build), use a short path: Turbo refuses programs with a path of more than 128 bytes.

What the panel's pages do in a browser, and Certbot and the automatic certificates against a real authority, are checked by hand.

For the pages of the automatic certificates, `go run ./internal/testtools/fakeca 127.0.0.1:8080 127.0.0.1:8443 ca.txt` is an authority for an hour, which writes its address in `ca.txt`. Start Turbo with that address in `TURBO_ACME_CA`, and with those two in `TURBO_HTTP_ADDR` and `TURBO_HTTPS_ADDR`. The names of the sites have to be in the DNS (`example.com`), but only Turbo is asked. For a real one, use the test directory of Let's Encrypt ([README](./README.md#environment-variables)).

### How Long They Take

It depends on the machine, its system and what else it is doing: from 7 to 10 minutes in the continuous integration, and some 15 on a Windows PC in use, measuring the coverage. With the race detector, some 27 minutes in the continuous integration. Nearly all of it is the package `server`, whose tests run one after another.

- **Keep `-timeout`:** without it, Go ends a package at 10 minutes with `panic: test timed out`, which on a slow machine isn't a failure of Turbo. Raise it if yours needs more.
- **Leave the machine idle:** some tests measure times, and `TestP06_Throughput` can fail on a busy one. Run by itself what failed before looking for a bug.

## Writing a Test

The tests are in `server/`, next to the code, in `turbo_<subject>_test.go`; those of the expressions, in `internal/expr`; those of the orders of certificates, in `internal/autocert`; those of the fork of `net/http`, in `customNetHttp` and `server/turbo_patches_test.go`. What they share is in [`turbo_harness_test.go`](./server/turbo_harness_test.go).

- Start with `initForTest(t)`, which leaves Turbo as it starts, with a temporary sites directory. `startServer(t)` gives a server on a free port, and `useFakeCertbot(t, mode)` a simulated Certbot.
- Name the test for what it checks. A fix comes with a test that fails without it.
- Put back with `t.Cleanup` every variable of Turbo that you change: the harness fails a test that doesn't.
- Change the state of the sites as Turbo does, through a validator or with `withGlobalLock`: the harness compares what Turbo keeps in memory with the state, and fails if it was changed without the lock.
- Wait for what must happen, with a limit, instead of sleeping. The tests of `server` don't run in parallel.

Codes such as `TestR255_B24_` in the names of the older tests are those of the reviews that they come from, whose notes aren't in the repository. The comment above each test says what it checks.

## Checks Before Publishing

The continuous integration runs them on each push: [`ci.yml`](./.github/workflows/ci.yml) on Linux and Windows, and [`macos.yml`](./.github/workflows/macos.yml) on macOS, launched again by [`macos-again.yml`](./.github/workflows/macos-again.yml) when GitHub has no machine for it. When one fails, an annotation of the run says why. [`upstream.yml`](./.github/workflows/upstream.yml) looks every week for new versions of Go, mlua and LuaJIT, and for known vulnerabilities.

By hand, from the root of the repository:

```bash
gofmt -l .                                   # no output (on Windows, check the files without CR)
go vet ./...
staticcheck ./...                            # no warnings outside customNetHttp
govulncheck ./...
gosec . ./server ./internal/expr ./internal/autocert
go run ./customNetHttp/regenerate -check     # customNetHttp is Go plus the patches
go test -count=1 -timeout 30m ./...          # on Windows and on Linux
go test -race -count=1 -timeout 60m ./...    # on Linux
# and those of the users of the sites, as root on Linux and as administrator on Windows ("Running the Tests")
for d in server internal/expr; do for f in $(grep -ho '^func Fuzz[A-Za-z0-9_]*' $d/*_test.go | cut -c6-); do go test -run '^$' -fuzz "^$f\$" -fuzztime 1m ./$d; done; done
(cd dx && cargo fmt --all -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo build --locked --release)
(cd dx && cargo deny check advisories)
TURBO_DX_LUA="$PWD/dx/target/release/dx-lua" go test -count=1 -run TestDXLua ./server   # dx-lua.exe on Windows
```

And on a real Linux:

- [`deploy/real-ports-test.sh`](./deploy/real-ports-test.sh): a build on ports 80 and 443. It needs them free, and `sudo -n setcap`. `TURBO_BIN=<binary>` tests that one.
- [`deploy/systemd-test.sh`](./deploy/systemd-test.sh): the reference unit, and the users of the sites with it. It needs root and a system with systemd and without Turbo, whose accounts it adds and deletes.
- [`deploy/upgrade-test.sh`](./deploy/upgrade-test.sh): upgrading from an earlier version, and going back.

## Publishing a Release

```bash
git tag v2.7.0 && bash release.sh v2.7.0
```

[`release.sh`](./release.sh) builds the binaries of each system in `dist/<version>`, with their `SHA256SUMS`. It needs a clean tree, the tag on `HEAD`, `govulncheck` and the Go of `go.mod` first in the `PATH` (`PATH="$(go env GOROOT)/bin:$PATH"`), and deletes `dist/<version>` if a check fails.
