# Changelog

All notable changes to ProxyDNS Manager are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow
[Semantic Versioning](https://semver.org/). All versions so far are **alpha** releases: features,
UI and data format may still change.

## [0.0.3-alpha] – unreleased

### Added
- Entries list is split into pages: 10 (default), 25, 50, 100 or all entries per page. The
  choice is remembered in the browser. Range and previous/next buttons are shown above and below
  the table.
- Security gate in the release pipeline: `govulncheck`, `gosec` and Trivy (Docker image) must pass
  before anything is built or published. Results appear in the repository's Security tab.

### Changed
- Desktop app: links (e.g. a domain in the entries list) open in the system's default browser
  instead of a separate app window.
- The Docker healthcheck now verifies the server's own TLS certificate when TLS is enabled
  instead of skipping verification. An expired or unreadable certificate marks the container
  as unhealthy.
- The English README is now the default (`README.md`), the German one is `README.de.md`.

### Security
- Updated `go-jose` to v4.1.9 (fixes three denial-of-service vulnerabilities in JWK/JWE
  parsing, used by the OIDC login).

## [0.0.2-alpha] – 2026-11-30

### Added
- Setup wizard on first start: choose and configure the DNS and proxy backends, test the
  connection, then save. It can be restarted from the settings.
- Connection check for the selected backends without saving.
- Preparation for further backends: AdGuard Home, Technitium, NPMplus and Zoraxy are announced
  as "coming soon" (only Pi-hole and Nginx Proxy Manager can be selected for now).
- Issue templates for bug reports and feature requests; security issues are routed to private
  security advisories.

### Changed
- `docker-compose.yml` was renamed to `compose.yaml`; the comments in it and in `.env.example`
  are now in English. It uses the published image from ghcr.io.
- New screenshots in the README, including the setup wizard.

### Security
- Changing a backend URL or CA certificate requires entering its password again; changing the
  OIDC issuer requires entering the client secret again. A stored secret is never sent to a
  different server.
- Stored credentials of backends that are no longer selected are deleted.

### Fixed
- Empty `proxydns.log` in the Windows desktop app.

## [0.0.1-alpha] – 2026-11-22

First public test release.

### Added
- Creates a local DNS record in **Pi-hole v6** and the matching proxy host in
  **Nginx Proxy Manager** in one step; if NPM fails, the DNS record is removed again.
- Overview of all entries with a status per domain (e.g. "DNS does not point to NPM",
  "Proxy only").
- Form for new entries with the NPM options: certificates, Force SSL, HTTP/2, HSTS, WebSockets,
  exploit blocking, caching, access lists, custom locations and advanced nginx configuration
  (admins only).
- Two ways to run it: **Docker** (web UI on the LAN, optional OIDC/SSO) and a **desktop app**
  for Windows and Linux (own window, no open network port).
- Users with the roles admin and user, optional TOTP two-factor authentication.
- Cryptographically chained audit log.
- UI in German and English, light and dark theme.
- Encrypted storage of all credentials (AES-256-GCM), Argon2id password hashing, login rate
  limiting, CSRF protection, strict Content Security Policy, `https://`-only backend
  connections with certificate verification.
- Automatic releases: changing `VERSION` on `main` builds the binaries and the Docker image and
  publishes a GitHub release.

[0.0.3-alpha]: https://github.com/dockercraft-yt/proxydns/compare/v0.0.2-alpha...Development
[0.0.2-alpha]: https://github.com/dockercraft-yt/proxydns/compare/v0.0.1-alpha...v0.0.2-alpha
[0.0.1-alpha]: https://github.com/dockercraft-yt/proxydns/releases/tag/v0.0.1-alpha
