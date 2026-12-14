internal-acme-relay
===================

An ACME server for the internal network that hands out publicly trusted
certificates. Internal clients (certbot, acme.sh, lego, Caddy, Traefik,
cert-manager, ...) talk ordinary ACME to it and prove control of their hostname
*on the internal network*, with `http-01`, `tls-alpn-01` or `dns-01` in the
internal DNS view. The server then
obtains the real certificate from Let's Encrypt with `DNS-01`, writing the TXT
record into a separate, delegated DNS zone. Internal hosts never need to be
reachable from the internet, and the client's private key never leaves it.

This repository is configuration only: the ACME server is
[acme2certifier](https://github.com/grindsa/acme2certifier) with its
`acme_ca_handler`, and the DNS updates are done by
[acme.sh](https://github.com/acmesh-official/acme.sh) DNS plugins.

```text
internal host                acme2certifier                         Let's Encrypt
(any ACME client)            (this compose setup)

newAccount / newOrder ─────► own token per authorization
answer challenge      ─────► GET http://<host>/.well-known/acme-challenge/<token>
                             (internal DNS and network)
finalize (CSR)        ─────► new upstream order with the same CSR ─────────►
                             TXT <host>.<ALIAS_ZONE>  (via scripts/dns_alias.sh)
                             upstream validates _acme-challenge.<host> ◄────
                               ─ CNAME → <host>.<ALIAS_ZONE>
poll / download       ◄───── full chain
```

Requirements
------------

- Docker Engine 28.1 or newer with Compose v2.24 or newer (the acme.sh image is
  mounted as an `image` volume).
- A DNS zone dedicated to ACME challenges (`ALIAS_ZONE`), managed by any DNS
  provider acme.sh supports. With Cloudflare this has to be a zone of its own,
  e.g. a separate cheap domain, unless your plan supports subdomain zones.
- Internal DNS that lets the server resolve internal hostnames to the internal
  hosts, and outbound HTTPS to Let's Encrypt and the DNS provider's API.

Per hostname
------------

Every hostname that may receive a certificate needs one record in its public
DNS zone:

```dns
_acme-challenge.app.corp.example.com.  CNAME  app.corp.example.com.example-acme.net.
```

That CNAME is also the outer limit of what this server can obtain: if it is
compromised, it can only get certificates for names pointing into its zone.
Narrow it down further with `allowed_domainlist` (see below).

A wildcard certificate for `*.corp.example.com` is validated on the base name,
so it needs the CNAME for `_acme-challenge.corp.example.com`.

Setup
-----

1. Copy `.env.example` to `.env` and `dns-credentials.env.example` to
   `dns-credentials.env`, and fill them in. For Cloudflare: an API token with
   *Zone → DNS → Edit* on the delegated zone only, plus that zone's ID.
2. Create the CNAME for `ACME_SERVER_NAME` itself.
3. Adjust `config/acme_srv.cfg` (upstream CA, allowed hostnames) and
   `config/nginx-allowlist.conf` (client subnets).
4. Start it and obtain the server's own TLS certificate:

   ```bash
   ./scripts/bootstrap-tls.sh
   ```

   The `tls` service renews that certificate and reloads nginx afterwards.

Clients then use `https://<ACME_SERVER_NAME>/directory` as their ACME server,
for example:

```bash
certbot certonly --standalone --server https://acme.corp.example.com/directory \
  -d app.corp.example.com
acme.sh --issue --standalone --server https://acme.corp.example.com/directory \
  -d app.corp.example.com
```

Going to production
-------------------

Everything starts against Let's Encrypt **staging**. To switch:

| Setting                          | Staging                                        | Production                             |
|----------------------------------|------------------------------------------------|----------------------------------------|
| `acme_url` in `acme_srv.cfg`     | `https://acme-staging-v02.api.letsencrypt.org` | `https://acme-v02.api.letsencrypt.org` |
| `acme_keyfile` in `acme_srv.cfg` | `.../letsencrypt-staging-account.json`         | e.g. `.../letsencrypt-account.json`    |
| `UPSTREAM_CA` in `.env`          | `letsencrypt_test`                             | `letsencrypt`                          |

Then run `docker compose restart acme2certifier`. For the server's own
certificate, remove the old acme.sh state and bootstrap again:

```bash
docker compose rm -sf tls
docker volume rm internal-acme-relay_tls-state
./scripts/bootstrap-tls.sh
```

Restrictions
------------

| What                  | Where                          | Default                            |
|-----------------------|--------------------------------|------------------------------------|
| Allowed hostnames     | `[Order] allowed_domainlist`   | anything with the CNAME            |
| Client subnets        | `config/nginx-allowlist.conf`  | `0.0.0.0/0` and `::/0`             |
| Wildcard certificates | `wildcard_certificate_disable` | allowed (`dns-01` only)            |
| Challenge types       | `[Challenge] *_support`        | `http-01`, `tls-alpn-01`, `dns-01` |

`allowed_domainlist: ["*.corp.example.com"]` matches every name below
`corp.example.com` at any depth, wildcards included, but not
`corp.example.com` itself: list that separately if needed.

Internal dns-01 (split-horizon DNS)
-----------------------------------

Internal clients can also validate with `dns-01`, which is the only way to get
a wildcard certificate. This needs split-horizon DNS for the internal names:

| View     | `_acme-challenge.<host>`                       | Written by                     |
|----------|------------------------------------------------|--------------------------------|
| Internal | TXT, on the internal authoritative DNS server  | the internal ACME client       |
| External | CNAME to `<host>.<ALIAS_ZONE>`                 | once, when adding the hostname |

- The internal view must **not** contain that CNAME: a CNAME cannot coexist
  with the client's TXT record at the same name.
- The client's DNS credentials are its authorization. Restrict each key to its
  own `_acme-challenge` names (a BIND/Knot `update-policy` per TSIG key,
  PowerDNS per-record API rights, or one acme-dns account per host). A key for
  the whole internal zone lets its holder get certificates for every name in it.
- Set `dns_server_list` in `acme_srv.cfg` to the internal authoritative servers,
  so validation does not hit a cache that still remembers the record as
  missing.

The trust model is the same as for `http-01`: whoever controls a name in the
internal network, through its A record or its TXT record, can get a
certificate for it.

Things to know
--------------

- Every issued hostname ends up in the public Certificate Transparency logs.
- Let's Encrypt rate limits apply per registered domain; many internal hosts
  under one domain share them. Repeat orders for the same names are mostly
  exempt, see below.
- Upstream issuance takes at least 20 seconds per hostname (a fixed wait in
  acme2certifier). Clients get `processing` from finalize and poll meanwhile.
- `acme_srv.cfg`, `scripts/dns_alias.sh` and `handlers/` are mounted
  read-only: write access to any of them amounts to code execution in the
  container.
- State lives in the `a2c-data` volume (SQLite database, upstream account key,
  TLS certificate) and the `tls-state` volume (acme.sh for the server
  certificate).

Reinstalls and rate limits (ARI)
--------------------------------

Let's Encrypt allows at most 5 certificates per exact set of names per 7 days,
and that limit also applies to plain renewals. A host that is reinstalled more
often than that, and requests the same names each time, would hit it.

`handlers/ari_acme_ca_handler.py` extends acme2certifier's `acme_ca_handler`:
when an order has exactly the same set of names as a certificate this server
obtained before and that has not expired, the upstream order names that
certificate in the ARI `replaces` field (RFC 9773). Let's Encrypt exempts such
orders from all rate limits, provided the old certificate was not already
replaced that way. Each new certificate becomes the one the next order
replaces, so a chain of reinstalls keeps qualifying.

If Let's Encrypt rejects the order with `replaces` (for example after switching
between staging and production), the handler retries it as a normal order and
logs a warning. Different name sets, such as one extra SAN, are normal orders.

Let's Encrypt designed this exemption for renewals. Using it for a reinstall
fits its wording, but stretches its intent.

The tests run against the real acme2certifier code, with the library versions
of the image:

```bash
uv run --no-project --with acme2certifier==0.47.2 --with acme==4.0.0 \
  --with josepy==2.2.0 --with cryptography==46.0.5 --with pytest pytest tests
```

Files
-----

| File                              | Purpose                                                        |
|-----------------------------------|----------------------------------------------------------------|
| `docker-compose.yml`              | acme2certifier, plus the `tls` service for its own certificate |
| `config/acme_srv.cfg`             | acme2certifier configuration                                   |
| `config/nginx-allowlist.conf`     | client subnet allowlist                                        |
| `handlers/ari_acme_ca_handler.py` | `acme_ca_handler` with ARI `replaces` towards Let's Encrypt    |
| `scripts/dns_alias.sh`            | acme.sh DNS plugin wrapper that writes into `ALIAS_ZONE`       |
| `scripts/bootstrap-tls.sh`        | first issuance of the server's own certificate                 |
| `tests/`                          | tests for the ARI handler                                      |
| `.env.example`                    | names, zone, versions                                          |
| `dns-credentials.env.example`     | DNS provider credentials                                       |
