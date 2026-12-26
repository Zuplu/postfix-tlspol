<!--
Copyright (c) 2024-2026 Zuplu
SPDX-License-Identifier: MIT
-->

# Postfix integration

[Overview](../README.md) · [Docker](docker.md) · [systemd](systemd.md)

Postfix queries postfix-tlspol through `smtp_tls_policy_maps`. The examples below assume the default TCP listener at `127.0.0.1:8642`. Start the service before enabling the map.

## Choose the socketmap

Run `postconf mail_version` and apply the corresponding settings in `/etc/postfix/main.cf`. If other policy maps are already configured, review their lookup order before adding the socketmap.

### Postfix 3.10 and later

```ini
smtp_dns_support_level = dnssec
smtp_tls_security_level = dane
smtp_tls_policy_maps = socketmap:inet:127.0.0.1:8642:QUERYwithTLSRPT
```

Use `QUERYwithTLSRPT` even when TLS reporting is disabled. The additional policy metadata allows Postfix to [enforce MTA-STS MX patterns](https://www.postfix.org/postconf.5.html#smtp_tls_enforce_sts_mx_patterns).

### Before Postfix 3.10

```ini
smtp_dns_support_level = dnssec
smtp_tls_security_level = dane
smtp_tls_dane_insecure_mx_policy = dane
smtp_tls_policy_maps = socketmap:inet:127.0.0.1:8642:QUERY
```

<details>
<summary>Compatibility note for <code>smtp_tls_dane_insecure_mx_policy</code></summary>

With unsigned MX records and a default TLS level other than `dane`, some older Postfix releases could ignore a per-domain `dane` policy. Mandatory `dane-only` policies were unaffected.

The explicit setting is optional with the recommended `smtp_tls_security_level = dane`. Postfix restored the default in [3.6.17, 3.7.13, 3.8.8 and 3.9.2](https://www.postfix.org/announcements/postfix-3.9.2.html) and [3.10.0](https://www.postfix.org/announcements/postfix-3.10.0.html).

</details>

### Using a Unix socket

For a [Unix socket listener](systemd.md#change-the-listening-address), specify the path as seen by the Postfix SMTP client. The following example assumes Postfix 3.10 or later.

```ini
smtp_tls_policy_maps = socketmap:unix:/run/postfix-tlspol/tlspol.sock:QUERYwithTLSRPT
```

## Test a lookup

Use `postmap -q` to verify policy resolution without submitting mail. Match the endpoint and query name to `smtp_tls_policy_maps` in `main.cf`.

```sh
postmap -q gmail.com socketmap:inet:127.0.0.1:8642:QUERYwithTLSRPT
```

### Read the reply

For a successful lookup, `postmap` prints the TLS security level followed by any policy attributes. `NOTFOUND` and `TEMP` are socketmap status codes.

| Result | Postfix behavior |
| --- | --- |
| `secure` | Require TLS and verify the server certificate against the names in `match=`. |
| `dane-only` | Require DANE authentication. |
| `dane` | Apply opportunistic DANE. |
| `NOTFOUND` | No policy in this map. Postfix uses the next map or its default TLS policy. `postmap -q` returns no output. |
| `TEMP` | Temporary lookup failure. Check the service logs and DNS resolver. |

See [policy selection and DNS errors](policies.md) for the conditions that produce each response.

## Reload Postfix

After verifying the socketmap, reload Postfix to apply the `main.cf` changes.

```sh
sudo postfix reload
```
