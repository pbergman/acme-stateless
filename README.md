# acme-stateless

**ACME Account & Stateless Challenge Manager**

`acme-stateless` lets any server obtain, renew, and manage its own TLS certificates **without running an HTTP server, opening port 80, or configuring special challenge routing on that server**.

---

## Architecture: Split Edge & Backend Renewal

Traditional HTTP-01 clients require each server to either run a built-in web server on port 80, share a filesystem webroot, or configure custom reverse-proxy forwarding rules per domain.

Because HTTP-01 validation only requires returning `<TOKEN>.<ACCOUNT_THUMBPRINT>` at `/.well-known/acme-challenge/<TOKEN>`, a single edge reverse proxy can answer all ACME challenges statically in memory—while internal or backend servers (mail servers, DNS resolvers, databases, internal APIs) independently obtain and renew their own TLS certificates with **zero HTTP services and zero special routing on the host**:

```text
                       ┌────────────────────────────────────┐
                       │         ACME CA (Let's Encrypt)     │
                       └──────────┬──────────────▲──────────┘
                                  │              │
         1. HTTP-01 Challenge     │              │ 2. Order & Finalize
            GET /.well-known/...  │              │    (Stateless Solver)
                                  ▼              │
┌──────────────────────────────────────┐    ┌────┴──────────────────────────────┐
│           Edge Reverse Proxy         │    │   Backend Node (Mail / Unbound)   │
│      (Caddy / Nginx / Apache)        │    │                                   │
│                                      │    │  No port 80, no web server,       │
│  Replies in memory:                  │    │  no special proxy routing rules.  │
│  "<TOKEN>.<ACCOUNT_THUMBPRINT>"      │    │                                   │
└──────────────────────────────────────┘    │  acme-stateless certificate:*     │
                                            │   ├── Saves bundle to --storage   │
                                            │   ├── Exports fullchain/privkey   │
                                            │   └── Runs --reload-cmd           │
                                            └───────────────────────────────────┘
```

### Why This Works
1. **Zero HTTP Services or Special Routing on Backend Servers:** Backend hosts (Postfix/Dovecot, Unbound, internal services) never expose port 80, never run a temporary HTTP listener, and never need reverse-proxy forwarding rules for `/.well-known/acme-challenge/*`.
2. **One Static Edge Rule for Every Domain:** Caddy, Nginx, or Apache answers every challenge deterministically in memory using your ACME account's RFC 7638 JWK thumbprint.
3. **Self-Contained Persistent Storage:** Both ACME accounts and TLS certificate bundles (metadata, PKCS#8 private key, and full X.509 chain) live as self-contained multi-block PEM records in a unified storage backend (`file://`, `mysql://`, `memory://`, or `stdin`/`stdout` pipes).
4. **Smart-Sleep Renewal Daemon:** `acme-stateless certificate:daemon` monitors stored certificates, calculates the earliest renewal deadline (`NotAfter - --renew-before`), and sleeps dynamically until renewal is due.

---

## Installation & Build Tags

`acme-stateless` uses Go build tags so you only compile the storage drivers you actually deploy. By default, only local filesystem storage (`file://`) is compiled in—keeping binaries lightweight (`CGO_ENABLED=0`) and free of unused database dependencies.

### Available Storage Backends

| Backend | Scheme | Build Tag | Default | Example DSN |
| :--- | :--- | :--- | :--- | :--- |
| **Filesystem** | `file://` | `no_file` *(opt-out)* | **Included** | `file://~/.local/share/acme` |
| **In-Memory** | `memory://` | `memory` *(opt-in)* | Excluded | `memory://` |
| **MySQL / MariaDB** | `mysql://` | `mysql` *(opt-in)* | Excluded | `mysql://user:pass@tcp(db:3306)/acme?table=acme_storage` |

### Build Examples

```bash
# Default build (includes file:// only)
CGO_ENABLED=0 go build -o acme-stateless .

# Build with MySQL/MariaDB support alongside file://
CGO_ENABLED=0 go build -tags mysql -o acme-stateless .

# Stateless container build using only MySQL/MariaDB (excludes file://)
CGO_ENABLED=0 go build -tags "no_file mysql" -o acme-stateless .

# Full build with all storage backends enabled
CGO_ENABLED=0 go build -tags "memory mysql" -o acme-stateless .
```

Verify available commands and compiled build tags:

```bash
acme-stateless --help
acme-stateless version
```

---

## Quick Start Guide

### 1. Register an ACME Account

If using `mysql://`, initialize the storage table once first:

```bash
acme-stateless -S "mysql://acme:secret@tcp(127.0.0.1:3306)/acme" storage:mysql:schema
```

Register a new account with Let's Encrypt (defaults to Let's Encrypt Production; pass `-d / --directory` for Staging or ZeroSSL):

```bash
# Let's Encrypt Production
acme-stateless account:register \
  --agree-tos \
  -e admin@example.com \
  -t "env=prod,ca=letsencrypt"
```

For CAs requiring External Account Binding (such as ZeroSSL or Google Trust Services):

```bash
acme-stateless account:register \
  --agree-tos \
  -d https://zerossl.com \
  --eab-kid "<YOUR_EAB_KID>" \
  --eab-hmac "<YOUR_BASE64URL_HMAC_KEY>" \
  -t "env=prod,ca=zerossl"
```

### 2. Configure Your Edge Web Server (`proxy:template`)

Generate a ready-to-use stateless HTTP-01 responder snippet for your edge proxy:

```bash
# Caddyfile snippet
acme-stateless proxy:template caddyfile -t "env=prod"

# Caddy JSON route (for Caddy Admin API)
acme-stateless proxy:template caddy-json -t "env=prod"

# Nginx snippet
acme-stateless proxy:template nginx -t "env=prod" -o /etc/nginx/snippets/acme-stateless.conf

# Apache snippet
acme-stateless proxy:template apache -t "env=prod"
```

Example generated **Caddyfile** snippet:

```caddyfile
handle /.well-known/acme-challenge/* {
	header Content-Type "text/plain; charset=utf-8"
	respond "{http.request.uri.path.file}.<ACCOUNT_THUMBPRINT>" 200
}
```

### 3. Deploy the Account to Backend Nodes

Share the account across servers either by pointing `-S / --storage` (or `ACME_STORAGE_DSN`) to a shared MySQL/MariaDB database, or by piping the portable PEM directly over SSH:

```bash
# Pipe portable account PEM from local storage to a remote mail server
acme-stateless account:export -t "env=prod" \
  | ssh https://example.com 'acme-stateless account:import -'

# Or import a legacy raw private key from Certbot/Lego and enrich it from the CA
acme-stateless account:import /path/to/legacy-key.pem \
  -d https://letsencrypt.org \
  -t "env=prod"
```

### 4. Register & Renew Certificates on Backend Services

#### Mail Server (Postfix + Dovecot)
```bash
acme-stateless certificate:register https://example.com https://example.com https://example.com \
  -A "env=prod" \
  -t "env=prod,service=mail" \
  --cert-file /etc/ssl/mail/fullchain.pem \
  --key-file /etc/ssl/mail/privkey.pem \
  --reload-cmd "systemctl reload postfix" \
  --reload-cmd "systemctl reload dovecot"
```

#### DNS Resolver (Unbound DNS-over-TLS)
```bash
acme-stateless certificate:register https://example.com \
  -A "env=prod" \
  -t "env=prod,service=dns" \
  --cert-file /etc/unbound/unbound_server.pem \
  --key-file /etc/unbound/unbound_server.key \
  --reload-cmd "chown unbound:unbound /etc/unbound/unbound_server.* && unbound-control reload"
```

#### Storage-Aware Background Daemon
Once domains are registered in storage, `certificate:daemon` monitors them (optionally filtered by `-t / --tags`), renews any certificate inside `--renew-before`, writes updated PEM files, and executes `--reload-cmd`:

```bash
# Start daemon watching all 'env=prod' certificates in storage
acme-stateless certificate:daemon \
  -t "env=prod" \
  --out-dir /etc/ssl/acme \
  --reload-cmd "systemctl reload nginx"
```

---

## Systemd Service Setup

Install `acme-stateless` as a background renewal daemon on backend servers (Postfix/Dovecot, Unbound, HAProxy, etc.).

### 1. Install the `.deb` Package (Debian / Ubuntu)

Download the `.deb` package matching your target architecture (`amd64` or `arm64`) and storage needs from [GitHub Releases](https://github.com/pbergman/acme-stateless/releases):

* `acme-stateless_<version>_linux_<arch>.deb` — Local filesystem storage (`file://`)
* `acme-stateless-mysql_<version>_linux_<arch>.deb` — MySQL / MariaDB storage (`mysql://`)
* `acme-stateless-all_<version>_linux_<arch>.deb` — All storage backends (`file://`, `mysql://`, `memory://`)

```bash
sudo dpkg -i acme-stateless_<version>_linux_amd64.deb
```

This installs `/usr/bin/acme-stateless`, `/lib/systemd/system/acme-stateless.service`, and `/etc/default/acme-stateless`.

### 2. Configure Storage DSN Secrets (systemd-creds)

When using a remote database DSN (`mysql://user:pass@...`), avoid storing plaintext passwords in `/etc/default/acme-stateless`. Encrypt the DSN with systemd-creds and add a systemd drop-in override so the secret is mounted read-only (`0400`) inside `$CREDENTIALS_DIRECTORY/storage-dsn`

#### 1. Create the encrypted credential file
```bash
# Create the encrypted credential store directory
sudo install -d -m 700 /etc/credstore.encrypted
printf 'mysql://acme:secret@tcp(db.internal:3306)/acme' \
  | sudo systemd-creds encrypt - /etc/credstore.encrypted/acme-stateless.storage-dsn
```
#### 2. Add a systemd unit drop-in (sudo systemctl edit acme-stateless.service)
```ini
[Service]
LoadCredentialEncrypted=storage-dsn:/etc/credstore.encrypted/acme-stateless.storage-dsn
Environment="ACME_STORAGE_DSN=%d/storage-dsn"
```


### 3. Configure `/etc/default/acme-stateless`

#### Example: Mail Server (Postfix + Dovecot with Encrypted MySQL Credential)
```bash
# ACME_STORAGE_DSN is loaded from /etc/credstore.encrypted/acme-stateless.storage-dsn
ACME_CERT_TAGS="env=prod,service=mail"
ACME_OUT_DIR="/var/lib/acme-stateless/exported"
ACME_RENEW_BEFORE="720h"
ACME_RELOAD_CMD="systemctl reload postfix && systemctl reload dovecot"
```

#### Example: Unbound DNS-over-TLS Server (Local Filesystem Storage)
```bash
ACME_STORAGE_DSN="file:///var/lib/acme-stateless"
ACME_CERT_TAGS="env=prod,service=dns"
ACME_OUT_DIR="/var/lib/acme-stateless/exported"
ACME_RENEW_BEFORE="720h"
ACME_RELOAD_CMD="chown -R unbound:unbound /var/lib/acme-stateless/exported && unbound-control reload"
```

### 4. Register Initial Domain & Start the Service

```bash
# 1. Register your initial domain certificate in storage
sudo acme-stateless --storage "file:///var/lib/acme-stateless" \
  certificate:register https://example.com \
  -A "env=prod" \
  -t "env=prod,service=mail" \
  --out-dir /var/lib/acme-stateless/exported

# 2. Enable and start the daemon
sudo systemctl enable --now acme-stateless.service

# 3. Monitor renewal logs
sudo journalctl -u acme-stateless.service -f
```

---

## Command Reference

### Account Commands

| Command | Description |
| :--- | :--- |
| `account:register` | Generate a private key (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-4096`) and register a new ACME account. |
| `account:import <file\|->` | Import a portable account PEM or enrich an existing raw private key via the CA (`--dump` for dry-run). |
| `account:export` | Export a portable two-block account PEM to `stdout` or `--out` (`0600` permissions). |
| `account:inspect [file\|-]` | Display `KID`, `Directory`, `Status`, `Thumbprint`, `Tags`, and timestamps (supports `--json` and `--format`). |
| `account:update` | Update ACME account contacts, perform an RFC 8555 key rollover (`--rollover-key`), or modify local tags. |
| `account:delete` | Remove stored account records and optionally deactivate them permanently at the CA (`--deactivate`). |

### Certificate Commands

| Command | Description |
| :--- | :--- |
| `certificate:register <domain>...` | Register a domain (and SANs) bound to an ACME account, issue its initial certificate, and save to storage. |
| `certificate:renew [domain]...` | Check stored certificates (all or filtered by domain/`--tags`) and renew any within `--renew-before`. |
| `certificate:daemon [domain]...` | Smart-sleep background renewal loop monitoring stored certificates and waking when renewals are due. |
| `certificate:inspect [domain]...` | Display `DOMAIN`, `SANS`, `EXPIRES`, `ACCOUNT KID`, and `TAGS` from storage or `--file` (supports `--json` and `--format`). |
| `certificate:export [domain]...` | Export a portable certificate PEM bundle or materialize split `fullchain.pem` and `privkey.pem` files on disk. |
| `certificate:import [file\|-]` | Import a portable certificate bundle or migrate existing `--cert-file` and `--key-file` files into storage. |
| `certificate:revoke [domain]...` | Revoke a certificate at the CA (using the bound account key or `--use-cert-key`) and optionally `--delete` from storage. |
| `certificate:delete [domain]...` | Remove stored certificate records from storage without revoking them at the CA. |

### Proxy, Storage & Utility Commands

| Command | Description |
| :--- | :--- |
| `proxy:template <format>` | Generate stateless HTTP-01 challenge responder configs (`caddyfile`, `caddy-json`, `nginx`, `apache`). |
| `storage:mysql:schema` | Create, drop, or dump the MySQL/MariaDB storage table schema (available when built with `-tags mysql`). |
| `version` | Print binary version, VCS commit, build timestamp, Go toolchain, platform, and compiled build tags. |

### Global Flags

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-S, --storage` | `ACME_STORAGE_DSN` | `file://~/.local/share/acme` | Storage backend DSN or path (`file://`, `memory://`, `mysql://`). |
| `-v, --verbose` | — | `0` | Increase log verbosity (`-v` warn, `-vv` info, `-vvv` debug + shell hook traces). |
| `--debug-http` | — | `false` | Dump raw ACME HTTP wire requests and responses to stderr for debugging. |

---

## Testing

End-to-end integration tests run completely offline against a local Pebble ACME server and ephemeral MariaDB container:

```bash
# Run account, certificate, and MySQL end-to-end tests
make test-all
```

