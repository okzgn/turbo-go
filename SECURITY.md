# Security policy

## Supported versions

Only the latest release gets security fixes. To upgrade, follow [CHANGELOG.md](CHANGELOG.md).

The first line that Turbo writes when it starts says which version you run (under systemd, `journalctl -u turbo | grep msg=Starting`):

```
level=INFO msg=Starting server="OKZGN Turbo" version=v2.7.0 commit=<hash> go=go1.27.5
```

A binary built from the source says `version=development`.

## The users of the sites

On Linux as root, and on Windows as administrator, the scripts of each site run with a system user of its own ([README](README.md#users-of-the-sites)). These are vulnerabilities: a script that reads or changes another site with another user, `turbo.config`, the keys of the certificates or the folder of data; one that writes in its own site out of its writable folders; one that gets the rights of Turbo; and a request that makes the process with privileges do something that the panel doesn't allow.

These aren't: what a site and the subdomains with its user do to each other, and what a script does with `TURBO_SCRIPTS_WITHOUT_ISOLATION=1` or without privileges, where there is no isolation.

## The proxies

These are vulnerabilities: a visitor that makes Turbo ask for something to a host or a port that no proxy of the site names; one that gets through a proxy what a rewrite covers, or a path that isn't in its endpoint; one that makes the backend believe another IP in `X-Forwarded-For`; and a backend that gets the session of the panel.

These aren't: what the backend does with the paths that it is given, such as another name of its own for what a rewrite covers ([API](API_SPECIFICATION.md#proxies)), and what can be done with its port when it is open to the network ([README](README.md#proxies)).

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
