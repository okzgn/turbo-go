# Security policy

## Supported versions

Only the latest release gets security fixes. To upgrade, follow [CHANGELOG.md](CHANGELOG.md).

The first line that Turbo writes when it starts says which version you run (under systemd, `journalctl -u turbo | grep msg=Starting`):

```
level=INFO msg=Starting server="OKZGN Turbo" version=v2.5.6 commit=<hash> go=go1.27.5
```

A binary built from the source says `version=development`.

## The workers of the mode dx

`dx-lua` isn't in the releases: a fix to `dx/` reaches your server when you build it and install it again ([dx/README.md](dx/README.md)). `dx-lua --version` gives its version and its commit, to compare with an advisory:

```
dx-lua 0.3.4 (commit <hash>, protocol DX 3, LuaJIT 2.1.1794386141)
```

A script that gets out of its sandbox (that reads a file, the network, the system or another request, or goes beyond its limits of memory or time) is a vulnerability: report it.

## Checking a download

In the folder of the download, with the `SHA256SUMS` of the release:

```
sha256sum -c --ignore-missing SHA256SUMS
```

The releases aren't signed yet. When they are, they will have a `SHA256SUMS.sig` (`ssh-keygen -Y sign`, namespace `file`), and the public key will be here.

## Reporting a vulnerability

Report it privately, never in a public issue, and wait for our response before disclosing anything:

- On GitHub: *Security* tab, **Report a vulnerability**.
- Or at https://okzgn.com/#contact or https://okzgn.github.io/#contact

Include the steps to reproduce it, what you expected, the version of Turbo, your system and, if it matters, the relevant part of `turbo.config`, without the password hash.

Fixed vulnerabilities are published in *Security → Advisories*, with the release that fixes them.
