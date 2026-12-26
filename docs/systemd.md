<!--
Copyright (c) 2024-2026 Zuplu
SPDX-License-Identifier: MIT
-->

# systemd installation and configuration

[Overview](../README.md) · [Docker installation](docker.md) · [Postfix integration](postfix.md)

Standalone installations require a DNSSEC-validating resolver, preferably on the mail host. The [Docker image](docker.md) includes its own resolver.

## Install a package

Repology tracks distribution packages. Installation paths and unit defaults may vary by distribution.

[![Distribution packages listed by Repology](https://repology.org/badge/vertical-allrepos/postfix-tlspol.svg?exclude_sources=modules,site)](https://repology.org/project/postfix-tlspol/versions)

## Build from source

The source installer requires Postfix, Git and Go 1.27.5 or later. It builds a position-independent executable (PIE) when a suitable C compiler and linker are available. Otherwise, it falls back to a static executable.

```sh
git clone https://github.com/Zuplu/postfix-tlspol
cd postfix-tlspol
sudo scripts/build.sh systemd
```

The script installs both systemd units and starts postfix-tlspol. Omit the `systemd` argument for interactive installation.

Verify the service and socket state.

```sh
systemctl status postfix-tlspol.service postfix-tlspol.socket
```

See [UPKI cache provisioning](../README.md#standalone-upki-cache-updates) and [Postfix integration](postfix.md).

## Configuration

The service reads `/etc/postfix-tlspol/config.yaml`. The following excerpt covers the main settings. See the [default configuration](../configs/config.default.yaml) for the full list.

```yaml
server:
  address: 127.0.0.1:8642
  # metrics-address: 127.0.0.1:9642
  socket-permissions: 0666
  prefetch: true
  version-check: true
  cache-file: /var/lib/postfix-tlspol/cache.db

# dns:
#   address: 127.0.0.53:53
```

| Setting | Scope and defaults |
| --- | --- |
| `dns.address` | Resolver address and port. Defaults to the servers in `/etc/resolv.conf`. |
| `server.address` | TCP address or Unix socket path prefixed with `unix:`. May be empty when systemd supplies all listeners. |
| `server.socket-permissions` | File mode for Unix sockets created by the daemon. For systemd-managed sockets, set `SocketMode` in the socket unit. |
| `server.metrics-address` | Optional [HTTP-only listener for Prometheus](operations.md#metrics). |
| `server.prefetch` | Enables [background policy refresh](operations.md#prefetching) by default. |
| `server.version-check` | Enables [daily version checks and the installation count](operations.md#version-checks-and-privacy) by default. |

Restart the service after editing the YAML file.

```sh
sudo systemctl restart postfix-tlspol.service
```

### Change the listening address

With socket activation, the listener defined in `postfix-tlspol.socket` takes precedence over `server.address`.

To switch to a Unix socket, run `sudo systemctl edit postfix-tlspol.socket` and add the following override. The empty `ListenStream=` resets the default TCP listener.

```ini
[Socket]
ListenStream=
ListenStream=/run/postfix-tlspol/tlspol.sock
```

Verify that the Postfix SMTP client can access the socket from its chroot, if applicable. Update the [Postfix socketmap address](postfix.md#using-a-unix-socket) and restart both units.

```sh
sudo systemctl restart postfix-tlspol.socket postfix-tlspol.service
```

### UPKI access

The supplied service unit uses `DynamicUser=yes` and `ProtectHome=yes`. Store the [system cache](../README.md#standalone-upki-cache-updates) under `/var/cache/upki` so the service can read the filters without access to the updater’s home directory.

The installer and daemon each log an informational message if both the `upki` command and cache index are absent. An externally provisioned index is sufficient to suppress the message.

## Update from source

From the source checkout, update the repository and rerun the installer.

```sh
git pull
sudo scripts/build.sh systemd
```

Upgrades preserve the YAML configuration and replace the unit templates. Maintain local overrides with `systemctl edit` and [verify the socketmap](postfix.md#test-a-lookup) after each upgrade.
