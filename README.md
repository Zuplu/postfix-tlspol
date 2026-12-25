# postfix-tlspol

[![GitHub Release](https://img.shields.io/github/v/release/Zuplu/postfix-tlspol)](https://github.com/Zuplu/postfix-tlspol/releases/latest) [![GitHub License](https://img.shields.io/github/license/Zuplu/postfix-tlspol)](https://github.com/Zuplu/postfix-tlspol/blob/main/LICENSE) [![CodeQL Badge](https://github.com/Zuplu/postfix-tlspol/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/Zuplu/postfix-tlspol/actions/workflows/github-code-scanning/codeql/) [![Codacy Badge](https://app.codacy.com/project/badge/Grade/98f114fa07ac4daa89495e5248d4c76b)](https://app.codacy.com/gh/Zuplu/postfix-tlspol/dashboard?utm_source=gh&utm_medium=referral&utm_content=&utm_campaign=Badge_grade) [![Automated Docker Build](https://img.shields.io/github/actions/workflow/status/Zuplu/postfix-tlspol/build-docker.yaml?branch=main&logo=docker&logoColor=white&label=Docker&color=%232496ED)](https://hub.docker.com/r/zuplu/postfix-tlspol/tags) [![Dependabot Badge](https://img.shields.io/badge/dependabot-enabled-0366D6?logo=dependabot&logoColor=white)](https://github.com/Zuplu/postfix-tlspol/actions/workflows/dependabot/dependabot-updates)

[<img src="https://zuplu.com/mascot.svg" width="140em" align="right" alt="Gopher Mascot" />](#)

A lightweight and highly performant MTA-STS + DANE/TLSA resolver and TLS policy socketmap server for Postfix that complies with the applicable standards and prioritizes DANE where possible.

## New: Prometheus Metrics & Grafana Dashboard

[![postfix-tlspol Grafana dashboard with production-like synthetic data](assets/postfix-tlspol-dashboard.png)](assets/postfix-tlspol-dashboard.png)

The socketmap listener auto-detects HTTP and exposes `/metrics` on the same Unix/TCP socket. Metrics include Go runtime state, policy outcomes, cache hit/miss and occupancy data, and prefetch success/failure/discard counters. All metric labels use fixed value sets. You can also set `server.metrics-address` for a separate HTTP-only metrics endpoint that does not expose the socketmap protocol. The bundled dashboard is available at [`assets/grafana-postfix-tlspol-dashboard.json`](assets/grafana-postfix-tlspol-dashboard.json).

# Logic

- Simultaneously checks for MTA-STS and DANE for a queried domain.

- **For DANE:**
  - Apply the authenticated implicit-MX rule when a DNSSEC-authenticated MX query returns NOERROR without MX records, while keeping NXDOMAIN and Null MX responses distinct, as required by [RFC 7672, Section 2.2.2](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2.2).
  - Bound negative DNS cache lifetimes by the smaller SOA TTL and SOA MINIMUM value, following [RFC 2308, Section 5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5).
  - Resolve each MX host's A/AAAA records before querying TLSA. Hosts without address records are unreachable, and only DNSSEC-authenticated address paths proceed to TLSA discovery, as required by [RFC 7672, Section 2.2.2](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2.2). Independent MX lookups run with bounded concurrency.
  - If an MX host's address lookup fails, continue with other hosts that have addresses. A failed domain MX lookup, address failures with no usable hosts remaining, or a TLSA lookup failure still returns a temporary error. Partial address-lookup results apply only to the current request and are not cached; a surviving DANE policy uses `dane` rather than inferring `dane-only` from an incomplete set of hosts.
  - Verify TLSA records for correctness and supported parameters, only then the `dane-only` policy (Mandatory DANE) will be returned.
  - In case of unsupported parameters or malformed TLSA records, `dane` (Opportunistic DANE) is returned.
  - In those edge cases, Postfix will try to enforce DANE if the TLSA records are usable. If they are not (despite valid DNSSEC signatures, e. g. malformed record set by the legitimate domain administrator or unsupported parameters), it will fall back to *mandatory* but unauthenticated TLS (thus `encrypt` at worst).
  - If the TLSA records are usable but invalid (e. g. key fingerprint mismatch), the mail will be deferred (for both `dane` and `dane-only`), even if there is a valid MTA-STS policy (in conformance with [RFC 8461, 2](https://www.rfc-editor.org/rfc/rfc8461#section-2)).

- **For MTA-STS:**
  - Check for an existing MTA-STS record over DNS, and if found, fetch the policy via HTTPS.
  - DANE is authoritative when fresh and usable. MTA-STS only takes effect when the addressable MX hosts have no applicable DANE policy.
  - Temporary DANE failures do not downgrade to MTA-STS. MTA-STS can apply when the addressable MX hosts have no DANE policy; hosts with failed address lookups are skipped for that request. TLSA lookup failures on addressable hosts still block this fallback.
  - MTA-STS and DANE state are cached independently, so a later refreshed DANE result immediately overrides a still-fresh MTA-STS policy.
  - A temporary or unavailable policy refresh does not erase an unexpired cached MTA-STS policy. A successfully fetched `mode: none` policy still replaces the cached policy immediately.
  - MTA-STS returns a `secure` policy with explicit `match=` constraints from the policy's MX patterns.

- DANE and MTA-STS branches are cached by `minimum TTL of all DNSSEC/DANE queries` and for no longer than the MTA-STS `max_age`, respectively. The served result is derived from the fresh branch state on every cache hit, with mandatory DANE (`dane-only`) taking precedence.

It is recommended to still set the default TLS policy to `dane` (Opportunistic DANE) in Postfix (see below).

# Install packaged version

List of repositories serving prebuilt and packaged versions of postfix-tlspol:

[![Packaging status](https://repology.org/badge/vertical-allrepos/postfix-tlspol.svg?exclude_sources=modules,site)](#)

# Install via Docker

The prebuilt image includes a validating Unbound DNS resolver and the UPKI cache updater. The programs live in `/tlspol-bin` on the container's `PATH`. This avoids a conflict with host AppArmor profiles attached to `/usr/sbin/unbound` on some rootless Docker installations.

A single volume mounted at `/data` holds the policy cache, instance identifier, UPKI data and Unbound's DNSSEC trust anchor.

```sh
docker volume create postfix-tlspol-data
docker run -d \
    -v postfix-tlspol-data:/data \
    -p 127.0.0.1:8642:8642 \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 256 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
    --stop-timeout 30 \
    --restart unless-stopped \
    --name postfix-tlspol \
    zuplu/postfix-tlspol:latest
```

The image health check verifies both the local validating resolver and the policy server. The entrypoint supervises both processes and exits if either one fails, allowing the restart policy to recover the complete service.

To disable prefetching, pass `-e TLSPOL_PREFETCH=0` to `docker run`. See *Postfix configuration* to integrate the socketmap server.

## Upgrade an existing container

Always reuse your existing `/data` volume. If you also have a volume at `/var/lib/unbound`, **keep it mounted for the first start of the new image**. A read-only mount works. The entrypoint warns about the old mount and copies its DNSSEC trust anchor to `/data/unbound/trusted-key.key` before starting Unbound. It preserves any nonempty anchor already in `/data` and leaves the old volume untouched.

For `docker run`, check the current mounts before replacing the container. Pull the new image, stop and remove the old container, then repeat the run command above with your original options. For a two-volume installation, include the old mount for this first run, for example `-v postfix-tlspol-unbound:/var/lib/unbound:ro`.

```sh
docker inspect --format '{{range .Mounts}}{{println .Destination .Name .Source}}{{end}}' postfix-tlspol
docker pull zuplu/postfix-tlspol:latest
docker stop postfix-tlspol
docker rm postfix-tlspol
```

For Compose, keep the same project name and existing mounts while running `docker compose pull` and `docker compose up -d`. If you build from this repository, run `scripts/build.sh docker` **before removing the old container**. The installer detects its Unbound mount and imports the trust anchor before switching to the new Compose file.

Once the container is healthy and `docker exec postfix-tlspol sh -c 'test -s /data/unbound/trusted-key.key'` succeeds, you can drop the old mount when recreating the container. Keep the old volume for rollback. Avoid `docker compose down -v`, which removes volumes.

# Offline certificate revocation checks

postfix-tlspol checks the HTTPS server certificate for MTA-STS policy downloads and DNS-over-HTTPS version checks against a local [UPKI](https://github.com/rustls/upki) cache. Postfix continues to verify SMTP certificates. Standard certificate and hostname verification always applies.

A confirmed revocation (`upki=revoked`) or a cache processing error (`upki=check_failed`) fails the request. A failed MTA-STS refresh leaves an unexpired policy in force until its original expiry, even if the endpoint would have returned `mode: none`. A failed version check affects only version reporting. If no cache is accessible, the certificate lacks embedded Signed Certificate Timestamps (SCTs), or the filters have insufficient coverage, the connection can proceed.

On Linux the first available index wins. The search starts in `$XDG_CACHE_HOME/upki/revocation` (by default `$HOME/.cache/upki/revocation`) and then checks `/var/cache/upki/revocation`. The directory contains `index.bin` and its filters. New handshakes pick up cache rotations without a restart.

Go 1.27.5 builds use the vendored pure-Go checker. Builds with Go 1.28rc1 or later use native `crypto/tls` discovery, which can be disabled with `GODEBUG=tlsupki=0`. Neither backend fetches revocation data.

## Docker cache updates

The container sets `XDG_CACHE_HOME=/data`. Once Unbound is ready, the entrypoint runs `upki fetch` in the background on every start and then [about every two hours](https://github.com/rustls/upki/blob/main/PACKAGING.md). It reuses `/data/upki/revocation` across restarts and upgrades. A failed refresh logs a warning and leaves the service running with the available data. On a first start, checks can proceed without revocation coverage until the first successful fetch.

To keep using a host-managed cache, mount the whole directory with `--mount type=bind,src=/var/cache/upki,dst=/var/cache/upki,readonly`. This mount takes precedence over the local cache and disables the bundled fetch job. The container runs as UID 1000 and needs read access to the files. To disable only scheduled and startup downloads while keeping the local cache, use `-e TLSPOL_UPKI_FETCH=0`.

## Standalone UPKI cache updates

Install the UPKI CLI separately and schedule regular updates with your system's timer or scheduler. For a system cache, run the following as an updater with write access to `/var/cache/upki`, using the CLI's default configuration.

```sh
XDG_CACHE_HOME=/var/cache upki fetch
```

The bundled systemd unit uses `DynamicUser=yes` and `ProtectHome=yes`. Give the service read access to the system cache files and search permission on the directories. Only the updater needs write access.

# Version checks and active installations count

By default, postfix-tlspol checks the latest published stable version at startup and once a day. Each attempt randomly selects Cloudflare, Google or Quad9 and sends a DNS-over-HTTPS TXT query to `tlspol.zuplu.net`. Failed checks get up to three retries, 30 minutes apart. They never interrupt mail policy service, and updates are not installed automatically.

The query contains a randomly generated UUIDv7, stored locally in Base32 form beside the cache as `<cache-file>.instance-id`. This pseudonym identifies an installation without including its hostname, mail domains or IP address. Queries reach Zuplu through the public recursive resolver, so Zuplu receives the resolver's address — not the IP or hostname of your server. EDNS client-subnet forwarding is explicitly disabled. The DoH provider can still see your connection IP; Zuplu receives a pseudonymous identifier that does not encode your server's IP address or hostname.

These statistics help estimate how many postfix-tlspol instances are in active use, understand the project's reach and importance, and support research and continued development.

To disable version checking and participation in the active installations count, set this in your YAML configuration:

```yaml
server:
  version-check: false
```

Alternatively, set `TLSPOL_VERSION_CHECK=0` (for Docker, add `-e TLSPOL_VERSION_CHECK=0`). When disabled, no check is sent and no instance identifier is created.

# Install from source

## Build a Docker container from source

The Docker build compiles the UPKI CLI for the selected platform, including separate x86-64, x86-64-v2 and x86-64-v3 variants. The runtime image includes only the matching UPKI executable, its licenses and version metadata. Cargo and Rust stay in the build stage.

```sh
git clone https://github.com/Zuplu/postfix-tlspol
cd postfix-tlspol
scripts/build.sh
```
Press _d_ for Docker when prompted or select it if a terminal UI appears.

## Standalone

### Requirements

These requirements only apply if you use the non-Docker variant for installation, i. e. as a systemd service unit.

- Postfix
- Go 1.27.5 or newer
- Optional: a C compiler and linker, such as GCC, for PIE builds. Without one, the build warns and falls back to a static executable.
- DNSSEC-validating DNS server (preferably on localhost)

### Build and install

```sh
git clone https://github.com/Zuplu/postfix-tlspol
cd postfix-tlspol
scripts/build.sh
```
Press _s_ for systemd when prompted or select it if a terminal UI appears.

Edit `/etc/postfix-tlspol/config.yaml` as needed. After any change, a restart is required:
```sh
service postfix-tlspol restart
```

# Postfix configuration

In `/etc/postfix/main.cf`:

### Before Postfix 3.10

```conf
smtp_dns_support_level = dnssec
smtp_tls_security_level = dane
smtp_tls_dane_insecure_mx_policy = dane
smtp_tls_policy_maps = socketmap:inet:127.0.0.1:8642:QUERY
```

<details>
  <summary><b>Explanation for <code>smtp_tls_dane_insecure_mx_policy</code></b></summary>

  This bug has been fixed in [Postfix stable release 3.10.0](https://www.postfix.org/announcements/postfix-3.10.0.html), as well as in [Postfix legacy releases 3.9.2, 3.8.8, 3.7.13, and 3.6.17](https://www.postfix.org/announcements/postfix-3.9.2.html) and all subsequent newer releases. *You do not need to manually set this, if you use one of these or more recent versions.*

  Explicitly setting <code>smtp_tls_dane_insecure_mx_policy</code> to <code>dane</code> is a workaround for a bug that only matters in case you change the recommended default <code>smtp_tls_security_level</code> to something different than <code>dane</code>.

  postfix-tlspol returns <code>dane</code> (opportunistic DANE) only for domains where <code>dane-only</code> (mandatory DANE) is not possible (because the MX lookup is unsigned, but the MX server itself supports DANE). Not setting this would render <code>dane</code> ineffective and only honor <code>dane-only</code>, if your <code>smtp_tls_security_level</code> is not <code>dane</code>. So even when postfix-tlspol explicitly requests opportunistic DANE for a domain, Postfix would ignore it before the fix.
</details>

### For Postfix 3.10 and later

```conf
smtp_dns_support_level = dnssec
smtp_tls_security_level = dane
smtp_tls_policy_maps = socketmap:inet:127.0.0.1:8642:QUERYwithTLSRPT
```

Note the `QUERYwithTLSRPT` that enables TLSRPT support for Postfix 3.10+. Use this even if you disable TLSRPT in Postfix, as postfix-tlspol will provide Postfix with additional information to [harden MTA-STS MX hostname enforcement](https://www.postfix.org/postconf.5.html#smtp_tls_enforce_sts_mx_patterns).

### Reload

After changing the Postfix configuration, do:
```sh
postfix reload
```

# Update (from source)

You can update postfix-tlspol (both the Docker container and the systemd service variant), by simply doing:
```sh
git pull
scripts/build.sh
```

# Configuration

The YAML configuration below is for standalone/systemd installations. The Docker image supplies its own configuration; use the documented environment variables for container options.

Configuration example for `/etc/postfix-tlspol/config.yaml`:
```yaml
server:
  # server:port to listen as a socketmap server
  # or unix:/run/postfix-tlspol/tlspol.sock for Unix Domain Socket
  # may be empty when systemd socket activation supplies all listeners
  address: 127.0.0.1:8642

  # optional HTTP-only metrics endpoint, e.g. 127.0.0.1:9642
  # or unix:/run/postfix-tlspol/metrics.sock
  # unset by default because /metrics is also autodetected on the socketmap listener
  #metrics-address:

  # socket file permissions if Unix Domain Sockets are used
  socket-permissions: 0666

  # prefetch when TTL is about to expire (default true)
  prefetch: true

  # cache file (default /var/lib/postfix-tlspol/cache.db)
  # in-memory entries are bounded to 50,000 and pruned to 45,000 in batches
  cache-file: /var/lib/postfix-tlspol/cache.db

dns:
  # must support DNSSEC, uses /etc/resolv.conf if unset
  #address: 127.0.0.53:53
```

# Prefetching

Prefetching is enabled by default and refreshes cached policies shortly before they expire. Fresh DANE policies take priority, so MTA-STS is refreshed only when needed. Temporary refresh failures preserve valid cached policies.

MTA-STS policies with a `max_age` below five minutes are fetched on demand. Background refresh stops after 14 days without a query for that domain and resumes when it is used again.

To disable prefetching, set `prefetch: false` under `server` in the YAML configuration, or set `TLSPOL_PREFETCH=0`.
