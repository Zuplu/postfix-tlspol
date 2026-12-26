<!--
Copyright (c) 2024-2026 Zuplu
SPDX-License-Identifier: MIT
-->

# Docker deployment

[Overview](../README.md) · [Upgrades](#upgrade-an-existing-container) · [Postfix integration](postfix.md)

The image includes Unbound for DNSSEC validation and an automatic UPKI updater.

## Start the container

Mount one persistent volume at `/data`. The example binds the socketmap to `127.0.0.1:8642` on the Postfix host.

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

Wait for `docker ps --filter name=postfix-tlspol` to report `healthy` before [configuring Postfix](postfix.md). If the container keeps restarting, check `docker logs postfix-tlspol` and outbound DNS access over UDP and TCP.

## Optional settings

The image supplies its own configuration. Pass environment overrides before the image name in `docker run`.

| Flag | Effect |
| --- | --- |
| `-e TLSPOL_PREFETCH=0` | Disable [background policy refresh](operations.md#prefetching). |
| `-e TLSPOL_VERSION_CHECK=0` | Disable [version checks and the installation count](operations.md#version-checks-and-privacy). |
| `-e TLSPOL_UPKI_FETCH=0` | Disable automatic UPKI downloads. Existing filters remain in use. |

## UPKI cache updates

The container refreshes UPKI filters at startup and [about every two hours](https://github.com/rustls/upki/blob/main/PACKAGING.md). If a refresh fails, the service keeps using the filters stored in `/data`.

[Revocation checks](policies.md#offline-certificate-revocation-checks) begin after the first successful download. Verify the cache with the following command.

```sh
docker exec postfix-tlspol upki verify
```

To use a [host-managed cache](../README.md#standalone-upki-cache-updates), add a read-only bind mount to `docker run`.

```sh
--mount type=bind,src=/var/cache/upki,dst=/var/cache/upki,readonly
```

The host cache takes precedence over the volume cache and disables the bundled updater. The files must be readable by UID 1000 inside the container.

## Upgrade an existing container

**Keep the existing `/data` volume.** Remove any separate `/var/lib/unbound` mount from `docker run` or Compose. Unbound initializes its state in `/data` automatically.

### Docker run

Check which volume or host directory is mounted at `/data` before replacing the container.

```sh
docker inspect --format '{{range .Mounts}}{{println .Destination .Name .Source}}{{end}}' postfix-tlspol
docker pull zuplu/postfix-tlspol:latest
docker stop postfix-tlspol
docker rm postfix-tlspol
```

Recreate the container with [`docker run`](#start-the-container), using the same volume or directory and your existing runtime options.

### Docker Compose

Keep the Compose project name and `/data` mapping. Avoid `docker compose down -v`, which removes volumes.

For a prebuilt image, run `docker compose pull` followed by `docker compose up -d`. For a source build, run `git pull` followed by `scripts/build.sh docker`.

## Build from source

The installer uses [Docker Compose](../deployments/docker-compose.yaml). Install Git, Docker and the Compose plugin first.

```sh
git clone https://github.com/Zuplu/postfix-tlspol
cd postfix-tlspol
scripts/build.sh docker
```

After deployment, [verify the Postfix socketmap](postfix.md#test-a-lookup).
