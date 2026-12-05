# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Project

**ProxyDNS Manager** – creates a local DNS record in **Pi-hole v6** (`domain → NPM IP`) and the
matching proxy host in **Nginx Proxy Manager** in one step (with rollback of the DNS record if NPM
fails). One Go codebase, two front-ends:

- **Server mode** (`cmd/proxydns`) – web UI, used in Docker; optional OIDC.
- **Desktop mode** (`cmd/proxydns-desktop`, build tag `desktop`) – Wails window; the HTTP
  handler is served through the WebView asset server, **no network port**, bearer-token auth, no OIDC,
  no setup code.

Status: **ALPHA**. Current version is in `VERSION` (single source of truth).

## Working with the user

- Communicate in **German**. UI texts exist in German and English; code, comments and commit
  messages are English.
- The user is security-conscious: **ask before making design decisions** (architecture, security
  defaults, UX behaviour). Pure implementation details can be decided, but mention notable ones.
- Do not create commits, tags or pushes unless asked.

## Build & test

Go is **not installed locally** – everything runs in Docker:

```bash
scripts/build.sh test      # go vet + go test
scripts/build.sh server    # dist/ headless binaries (linux, windows)
scripts/build.sh desktop   # dist/ desktop binaries (linux via WebKitGTK builder image, windows cross)
scripts/build.sh docker    # image proxydns:latest
```

Ad-hoc Go commands: run them in `golang:1.26-alpine` with the project mounted at `/src` and the
cache volumes `proxydns-gomod` (as `GOPATH=/gopath`) and `proxydns-gocache` (as `GOCACHE`), see `run()` in
`scripts/build.sh`. The desktop package needs CGO + GTK and only builds in `proxydns-desktop-builder`
(`build/desktop-linux.Dockerfile`); `go vet` of that package fails in alpine – that is expected.

Frontend checks (Node is installed locally): `node --check internal/web/static/app.js`.
After changing UI texts, make sure every key exists in **both** `i18n/de.json` and `i18n/en.json`.

## Layout

```
internal/secure   Argon2id password hashing, AES-256-GCM Box (context-bound), master key (keyfile | passphrase)
internal/store    SQLite (modernc, no CGO): users, sessions (token hashes), settings (+encrypted secrets), HMAC-chained audit log
internal/provider neutral DNS / Proxy interfaces and types implemented by the backend clients
internal/pihole   Pi-hole v6 client (dns.hosts only)
internal/npm      NPM client (proxy hosts, certificates, access lists)
internal/httpx    hardened HTTP client: https only, cert verification always on, optional CA PEM, no redirects
internal/server   HTTP API, auth/session/CSRF, TOTP, OIDC, validation, handlers
internal/web      embedded frontend (vanilla JS, no build step)
```

## Security rules (do not weaken)

- Secrets (API passwords, client secret, TOTP seeds) are stored **only** via `store.SaveSettings` /
  `SealUserSecret` (AES-GCM with a context string). Never return them to the client, never log them.
- Backend URLs must be `https://`; never add an "insecure skip verify" option (user decision).
- A stored backend password is only used with the stored URL and CA certificate, the OIDC client secret only
  with the stored issuer; changing one of these requires entering the secret again.
  On save, the connection data of providers that are no longer selected is deleted.
- Every state-changing API call needs header `X-ProxyDNS-Request: 1`; authenticated ones additionally the
  session `X-CSRF-Token` (server mode).
- Validation returns stable **error codes** (`writeError(w, status, "code", detail)`); each code needs
  a translation `err.<code>` in both i18n files.
- New audit actions need `audit.action.<name>` translations.
- Frontend: build DOM only with `h()` / `mount()` and `textContent` – **no `innerHTML`**, no inline
  scripts or styles (strict CSP). Use `mount(el, …)` instead of `el.replaceChildren(…)` when children
  can be `null`/arrays.
- Raw nginx config (`advancedConfig`) is admin-only.
- JSON lists sent to the frontend must be non-nil slices (`[]`, never `null`).
- The release is gated by `govulncheck`, `gosec` and Trivy (see `release.yml`). Fix gosec findings; only
  real false positives get `// #nosec Gxxx -- reason` on the reported line. Never disable a rule globally.

## Backend quirks (learned in testing)

- Pi-hole v6: an app password works only after clicking **"Enable new app password"**; creating
  records with an app password requires `webserver.api.app_sudo = true`. A failed login returns 401
  with the reason in `session.message`, not `error.message`.
- Pi-hole v6 re-reads `dns.hosts` on change but keeps its DNS cache. A name queried before it
  existed keeps the cached upstream NXDOMAIN (SOA minimum TTL, e.g. 30 min): A comes from the new
  record, AAAA stays NXDOMAIN, and systemd-resolved then rejects the whole name. Hence
  `FlushCache` (`POST /api/action/restartdns`, `provider.CacheFlusher`) after a record change, but
  only if the setting `dns.flush_cache` is on (user decision: off by default), because the API
  action **restarts FTL** (DNS down for seconds); the CLI `pihole reloaddns` only sends a signal and
  has no API equivalent. A failed flush is only a warning.
- NPM: older versions return booleans as `0/1` and IDs as strings → use `npm.Bool` / `npm.Int`.
  API users must not have 2FA (`requires_2fa`).

## Adding a provider

Providers are listed in `internal/server/providers.go`. Entries without an `open*` function appear as
"coming soon" tabs in the setup wizard and are rejected by the API. To enable one: implement
`provider.DNS` / `provider.Proxy`, set its field refs and `open*` function, extend `settingsUpdate` (incl.
`normalize`, `plain`, `secrets`, secret validation) and `settingsDTO`, add its fields to `PROVIDER_FORMS` in
`app.js` and the `err.<id>_not_configured|auth_failed|2fa_enabled|error` texts. The wizard, the connection check
and the settings page then pick it up. Wizard input is only stored on "finish".

## Release

1. Set the new version in `VERSION` (e.g. `0.0.2-alpha`). In `CHANGELOG.md` replace "unreleased" of that
   version with the release date and point its compare link to `v<previous>...v<VERSION>`; add a
   new "unreleased" section for the next version once work on it starts. Keep the changelog updated
   with every user-visible change.
2. Commit and push to `main` → `.github/workflows/release.yml` runs because `VERSION` changed. If tag
   `v<VERSION>` does not exist yet, it runs tests, builds all binaries + `SHA256SUMS`, pushes
   `ghcr.io/<owner>/proxydns:<version>`, then creates the tag and the GitHub release. Never tag by hand.
   Before anything is built, the security scans must pass (results in the GitHub Security tab).
3. Versions with a suffix (`-alpha`, `-beta`, …) become a **pre-release** and do not update `latest`.

## Open ToDos

- [x] Translate the comments in `docker-compose.yml` and `.env.example` into English (or make them bilingual).
- [x] Add security scanners to CI: `gosec`, `govulncheck`, and Trivy for the Docker image.
- [ ] Support AdGuard Home as an alternative to Pi-hole.
- [ ] Support NPMplus as an alternative to Nginx Proxy Manager.
- [ ] Support Zoraxy as an alternative to Nginx Proxy Manager.
- [ ] Support Technitium as an alternative to Pi-Hole