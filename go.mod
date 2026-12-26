// Copyright (c) 2024-2026 Zuplu
// SPDX-License-Identifier: MIT

module github.com/Zuplu/postfix-tlspol

go 1.27.5

godebug multipathtcp=0

require (
	codeberg.org/miekg/dns v0.6.158
	github.com/cpu/go-upki v0.0.0-20261210202408-c227b1c27118
	go.yaml.in/yaml/v4 v4.0.0
	golang.org/x/sync v0.25.0
	golang.org/x/sys v0.51.0
)

require (
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
)
