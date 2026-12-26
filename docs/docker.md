<!--
Copyright (c) 2024-2026 Zuplu
SPDX-License-Identifier: MIT
-->

# Docker deployment

[Overview](../README.md) · [Upgrades and migration](#upgrade-an-existing-container) · [Postfix integration](postfix.md)

The image includes a DNSSEC-validating Unbound resolver and the UPKI cache updater. The deployment below exposes the socketmap on the Postfix host’s loopback interface.

## Start the container

Mount a single persistent volume at `/data` for the policy cache, instance ID, UPKI filters and Unbound’s DNSSEC trust anchor.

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

The health check covers DNS resolution and the policy server. Confirm that `docker ps --filter name=postfix-tlspol` reports `healthy` before [configuring Postfix](postfix.md).

If either process exits unexpectedly, the container exits and Docker applies the restart policy. For repeated restarts, inspect `docker logs postfix-tlspol` and verify outbound DNS access over UDP and TCP.

The image includes `/tlspol-bin` in `PATH`. Installing Unbound there avoids conflicts with host AppArmor profiles attached to `/usr/sbin/unbound` under rootless Docker.

## Optional settings

The image supplies its own configuration. Pass environment overrides before the image name in `docker run`.

| Flag | Effect |
| --- | --- |
| `-e TLSPOL_PREFETCH=0` | Disable [background policy refresh](operations.md#prefetching). |
| `-e TLSPOL_VERSION_CHECK=0` | Disable [version checks and the installation count](operations.md#version-checks-and-privacy). |
| `-e TLSPOL_UPKI_FETCH=0` | Disable automatic UPKI downloads. Existing filters remain in use. |

## UPKI cache updates

On each start, the container runs `upki fetch` in the background once Unbound is ready. Subsequent refreshes run [about every two hours](https://github.com/rustls/upki/blob/main/PACKAGING.md). A failed refresh produces a warning and leaves the service running with the available filters.

The image sets `XDG_CACHE_HOME=/data` and reuses `/data/upki/revocation` across restarts. On an empty volume, [revocation coverage](policies.md#offline-certificate-revocation-checks) begins with the first successful download. Verify the cache with the bundled CLI.

```sh
docker exec postfix-tlspol upki verify
```

To use a [host-managed cache](../README.md#standalone-upki-cache-updates), add a read-only bind mount to `docker run`.

```sh
--mount type=bind,src=/var/cache/upki,dst=/var/cache/upki,readonly
```

The host cache takes precedence over the volume cache and disables the bundled updater. The files must be readable by UID 1000 inside the container.

## Upgrade an existing container

**Preserve the existing `/data` volume.** Record the current mounts and runtime options before replacing the container.

```sh
docker inspect --format '{{range .Mounts}}{{println .Destination .Name .Source}}{{end}}' postfix-tlspol
```

| Current mounts | First start after upgrading |
| --- | --- |
| `/data` | Reuse the existing volume by name. |
| `/data` and `/var/lib/unbound` | Retain both mounts for the initial migration. The legacy Unbound volume may be read-only. |

### Docker run

```sh
docker pull zuplu/postfix-tlspol:latest
docker stop postfix-tlspol
docker rm postfix-tlspol
```

Recreate the container with the [original run options](#start-the-container). For a legacy volume named `postfix-tlspol-unbound`, include `-v postfix-tlspol-unbound:/var/lib/unbound:ro` on the first start.

### Docker Compose

Retain the Compose project name and volume mappings. For a prebuilt image, run `docker compose pull` followed by `docker compose up -d`. Avoid `docker compose down -v`, which removes volumes.

For a source build, run `git pull` and `scripts/build.sh docker` **before removing the existing container**. The installer inspects its mounts and imports the trust anchor before replacement.

### Check the migration

On detecting the legacy mount, the entrypoint logs a warning and copies the trust anchor to `/data/unbound`. It preserves any nonempty anchor at the destination and leaves the source volume intact.

Once the container is healthy, verify the migrated trust anchor.

```sh
docker exec postfix-tlspol sh -c 'test -s /data/unbound/trusted-key.key' && echo "Trust anchor present"
```

After verification, omit the legacy mount on the next deployment. Retain the old volume for rollback.

## Build from source

Source builds require Git and Docker with the Compose plugin.

```sh
git clone https://github.com/Zuplu/postfix-tlspol
cd postfix-tlspol
scripts/build.sh docker
```

The [Compose file](../deployments/docker-compose.yaml) defines one data volume. The build compiles UPKI for each target, including separate x86-64, x86-64-v2 and x86-64-v3 variants. The runtime image contains the matching executable, licenses and version metadata. Cargo and Rust remain in the build stage.

After deployment, [verify the Postfix socketmap](postfix.md#test-a-lookup).
