<!--
Copyright (c) 2024-2026 Zuplu
SPDX-License-Identifier: MIT
-->

# Cache management and monitoring

[Overview](../README.md) · [Docker settings](docker.md#optional-settings) · [systemd configuration](systemd.md#configuration)

## Prefetching

Prefetching is enabled by default. The service refreshes policies for active domains shortly before expiry and continues to serve valid cached results during the refresh.

- A valid DANE policy takes precedence. The service refreshes MTA-STS only when needed.
- MTA-STS policies with a `max_age` below five minutes are fetched on demand.
- After 14 days without a lookup, prefetching for that domain pauses until the next query.
- A failed refresh leaves the existing policy and its expiry unchanged.

The in-memory cache holds up to 50,000 entries. At capacity, the service prunes the cache in batches to 45,000 entries.

To disable prefetching, set `prefetch: false` under `server` in the YAML configuration or set `TLSPOL_PREFETCH=0` in the environment. [UPKI filter updates](docker.md#upki-cache-updates) run independently.

## Version checks and privacy

By default, postfix-tlspol checks for a newer stable release at startup and every 24 hours. Failed checks trigger up to three retries at 30-minute intervals. Version checks have no effect on mail policy and never install updates.

The project estimates active installations using a pseudonymous identifier. Each installation stores a Base32-encoded UUIDv7 in `<cache-file>.instance-id`. The identifier contains no hostname, mail domain or IP address.

Each attempt sends a DNS-over-HTTPS TXT query for `<identifier>.tlspol.zuplu.net` to a randomly selected resolver operated by Cloudflare, Google or Quad9. The request asks the resolver to omit the client subnet.

| Recipient | Data visible to the recipient |
| --- | --- |
| DNS-over-HTTPS provider | Query name and source IP address of the HTTPS connection |
| Zuplu | Installation identifier and IP address of the recursive resolver |

### Disable version checks

For systemd, update the `server` section of `/etc/postfix-tlspol/config.yaml` and restart the service.

```yaml
server:
  version-check: false
```

The equivalent environment setting is `TLSPOL_VERSION_CHECK=0`. For Docker, pass `-e TLSPOL_VERSION_CHECK=0` to [`docker run`](docker.md#start-the-container). Disabling checks before the first start prevents creation of an instance ID.

## Metrics

The socketmap listener also serves Prometheus metrics at `GET /metrics`. Query the default TCP endpoint locally.

```sh
curl -fsS http://127.0.0.1:8642/metrics
```

For a Unix socket deployment, specify the configured socket path.

```sh
curl -fsS --unix-socket /run/postfix-tlspol/tlspol.sock http://localhost/metrics
```

To expose a separate HTTP-only endpoint, set `server.metrics-address` to a TCP address such as `127.0.0.1:9642` or a Unix socket such as `unix:/run/postfix-tlspol/metrics.sock`. The socketmap listener continues to serve both protocols.

Metrics cover policy decisions, cache hits and misses, cache occupancy, prefetch outcomes and Go runtime activity. Label values come from fixed sets.

[Configure Prometheus](../assets/README.md#prometheus-scrape) · [Import the Grafana dashboard](../assets/README.md#import)
