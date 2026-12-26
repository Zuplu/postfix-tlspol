<!--
Copyright (c) 2024-2026 Zuplu
SPDX-License-Identifier: MIT
-->

# TLS policy selection

[Overview](../README.md) · [Socketmap verification](postfix.md#test-a-lookup) · [Cache settings](operations.md#prefetching)

postfix-tlspol evaluates DANE and MTA-STS in parallel and caches the results independently. **DANE takes precedence** as soon as an applicable policy is available, even if a cached MTA-STS policy remains valid. Postfix performs SMTP negotiation and certificate verification.

| Mechanism | Policy source | Validation |
| --- | --- | --- |
| DANE | TLSA records for individual MX hosts | DNSSEC authenticates the records. Postfix checks the certificate or public key against them. |
| MTA-STS | A policy advertised by a DNS TXT record and published over HTTPS | postfix-tlspol verifies the HTTPS endpoint. Postfix enforces the policy’s MX patterns and certificate requirements. |

## DANE

The resolver processes MX hosts concurrently, resolving A and AAAA records before querying TLSA records. Only DNSSEC-authenticated address paths qualify for TLSA discovery.

- **Mandatory DANE (`dane-only`)** requires a complete result with usable TLSA records for all applicable MX hosts.
- **Opportunistic DANE (`dane`)** can apply when DANE coverage is partial or the authenticated TLSA records are unusable. If a host has authenticated TLSA records but all have malformed or unsupported parameters, Postfix still requires encryption.

If usable TLSA records exist but none matches the certificate or public key, Postfix defers delivery. MTA-STS cannot override a certificate mismatch.

### DNS lookup failures

| DNS result | Policy decision |
| --- | --- |
| MX lookup failure or address lookup failures with no usable hosts remaining | Return a temporary error. |
| Address lookup failure with other addressable MX hosts | Evaluate the remaining hosts without caching the partial result. The strongest possible DANE policy is `dane`. |
| TLSA lookup failure for an addressable MX host | Return a temporary error even if MTA-STS is available. |
| No applicable DANE policy for any addressable MX host | Evaluate MTA-STS. |

A DNSSEC-authenticated `NOERROR` response without MX records triggers the [implicit MX rule](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2.2). The destination domain itself becomes the MX host. This rule excludes `NXDOMAIN` and Null MX responses.

The shortest relevant DNS TTL limits the DANE cache entry. Negative answers use the smaller of the SOA record’s TTL and MINIMUM values under [RFC 2308, section 5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5).

## MTA-STS

An MTA-STS policy in `mode: enforce` produces a `secure` response. The `match=` attribute contains the MX patterns permitted by the policy.

The policy’s `max_age` sets its maximum cache lifetime. A failed refresh preserves the cached policy until its original expiry. A verified `mode: none` policy replaces it immediately. See [RFC 8461, section 3.3](https://www.rfc-editor.org/rfc/rfc8461.html#section-3.3).

## Offline certificate revocation checks

For MTA-STS downloads and [version checks](operations.md#version-checks-and-privacy), postfix-tlspol checks HTTPS certificates against local UPKI filters. Revocation checks require no network access. Standard certificate chain and hostname verification remain in effect.

| UPKI result | Effect on the HTTPS request |
| --- | --- |
| Confirmed revocation (`upki=revoked`) | Reject the connection. |
| Corrupt data or a processing error (`upki=check_failed`) | Fail the request. |
| Cache unavailable, no embedded Signed Certificate Timestamps (SCTs), or insufficient filter coverage | Continue if standard TLS verification succeeds. |

If the HTTPS certificate is revoked, postfix-tlspol rejects the policy download before applying any changes, including `mode: none`. A failed version check affects only version reporting.

### Cache discovery

On Linux, postfix-tlspol uses the first available `index.bin` and its associated filters. It searches `$XDG_CACHE_HOME/upki/revocation` (normally `$HOME/.cache/upki/revocation`) before `/var/cache/upki/revocation`.

New handshakes use updated filters without a restart. See [system cache provisioning](../README.md#standalone-upki-cache-updates) and [Docker cache updates](docker.md#upki-cache-updates).

Go 1.27.5 builds use the vendored pure-Go checker. Go 1.28rc1 and later use native `crypto/tls` support. Setting `GODEBUG=tlsupki=0` disables native UPKI discovery. Neither checker downloads filters.
