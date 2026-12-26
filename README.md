<!--
Copyright (c) 2024-2026 Zuplu
SPDX-License-Identifier: MIT
-->

# postfix-tlspol

[![GitHub Release](https://img.shields.io/github/v/release/Zuplu/postfix-tlspol)](https://github.com/Zuplu/postfix-tlspol/releases/latest) [![GitHub License](https://img.shields.io/github/license/Zuplu/postfix-tlspol)](https://github.com/Zuplu/postfix-tlspol/blob/main/LICENSE) [![CodeQL Badge](https://github.com/Zuplu/postfix-tlspol/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/Zuplu/postfix-tlspol/actions/workflows/github-code-scanning/codeql/) [![Codacy Badge](https://app.codacy.com/project/badge/Grade/98f114fa07ac4daa89495e5248d4c76b)](https://app.codacy.com/gh/Zuplu/postfix-tlspol/dashboard?utm_source=gh&utm_medium=referral&utm_content=&utm_campaign=Badge_grade) [![Automated Docker Build](https://img.shields.io/github/actions/workflow/status/Zuplu/postfix-tlspol/build-docker.yaml?branch=main&logo=docker&logoColor=white&label=Docker&color=%232496ED)](https://hub.docker.com/r/zuplu/postfix-tlspol/tags) [![Dependabot Badge](https://img.shields.io/badge/dependabot-enabled-0366D6?logo=dependabot&logoColor=white)](https://github.com/Zuplu/postfix-tlspol/actions/workflows/dependabot/dependabot-updates)

<img src="https://zuplu.com/mascot.svg" width="140" align="right" alt="Gopher mascot" />

postfix-tlspol is a TLS policy service for outbound mail. It evaluates [DANE and MTA-STS](docs/policies.md) for each destination domain and returns the policy to Postfix via socketmap. DANE takes precedence over MTA-STS. Postfix enforces the policy and verifies the SMTP server’s certificate.

## Installation

- **[Docker](docs/docker.md)** includes Unbound for DNSSEC validation and updates the UPKI cache automatically.
- **[systemd](docs/systemd.md)** uses the host’s DNSSEC-validating resolver and a separately maintained UPKI cache.

Both deployments bind to `127.0.0.1:8642` by default. Restrict access to the local mail system. Apply the [Postfix configuration](docs/postfix.md) for your version and [verify the socketmap](docs/postfix.md#test-a-lookup) before reloading Postfix.

## Administration

| Area | Documentation |
| --- | --- |
| Upgrades | [Docker volume migration](docs/docker.md#upgrade-an-existing-container) · [systemd updates](docs/systemd.md#update-from-source) |
| Configuration | [Resolver and listeners](docs/systemd.md#configuration) · [Postfix socketmaps](docs/postfix.md#choose-the-socketmap) |
| TLS policy | [Socketmap responses](docs/postfix.md#read-the-reply) · [Policy selection](docs/policies.md) |
| Certificate revocation | [Standalone UPKI setup](#standalone-upki-cache-updates) · [Docker cache options](docs/docker.md#upki-cache-updates) |
| Background tasks | [Policy prefetching](docs/operations.md#prefetching) · [Version checks and privacy](docs/operations.md#version-checks-and-privacy) |
| Monitoring | [Prometheus metrics](docs/operations.md#metrics) · [Grafana dashboard](assets/README.md) |

## Standalone UPKI cache updates

postfix-tlspol uses the host’s UPKI cache for [HTTPS certificate revocation checks](docs/policies.md#offline-certificate-revocation-checks). The systemd service needs only read access to `/var/cache/upki/revocation` and picks up updated filters without a restart.

See the [UPKI documentation](https://github.com/rustls/upki) for installation and the [deployment FAQ](https://github.com/rustls/upki/blob/main/FAQ.md#deployment-and-operations) for cache updates.

## Monitoring

[![Grafana dashboard showing policy results, cache activity and service health with sample data](assets/postfix-tlspol-dashboard.png)](assets/README.md#import)

[Download the dashboard](assets/grafana-postfix-tlspol-dashboard.json) · [Configure Prometheus](assets/README.md#prometheus-scrape) · [View releases](https://github.com/Zuplu/postfix-tlspol/releases)

## License

postfix-tlspol is licensed under the [MIT License](LICENSE). See [third-party notices](THIRD_PARTY_LICENSES) for bundled components.
