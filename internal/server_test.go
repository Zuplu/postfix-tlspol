/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func init() {
	address := "8.8.8.8:53"
	config = Config{
		Server: ServerConfig{},
		Dns: DnsConfig{
			Address: &address,
		},
	}
}

func TestDuplicateStartPreservesUnixListener(t *testing.T) {
	path := filepath.Join(t.TempDir(), "map.sock")
	active, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := listenConfiguredAddress("unix:"+path, 0600)
	if err == nil {
		duplicate.Close()
		t.Fatal("duplicate startup replaced a live socket")
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("duplicate startup: %v", err)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatalf("live socket changed: %v", err)
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestListenRecoversStaleUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stale.sock")
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := listenConfiguredAddress("unix:"+path, 0660)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0660 {
		t.Fatalf("recovered socket: %v, %v", info, err)
	}
}

func TestListenLeavesNonSocketsUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path + ".link", path} {
		if listener, err := listenConfiguredAddress("unix:"+name, 0600); err == nil {
			listener.Close()
			t.Fatalf("replaced %s", name)
		}
		if data, err := os.ReadFile(name); err != nil || string(data) != "keep" {
			t.Fatalf("changed %s: %v", name, err)
		}
	}
}

func TestDaneOverMtaSts(t *testing.T) {
	requireLiveNetworkTests(t)
	t.Parallel()
	domains := []string{"zuplu.com", "mailbox.org", "protonmail.com"}
	passedOnce := false
	for _, domain := range domains {
		func(domain string) {
			t.Run(fmt.Sprintf("Domain=%q", domain), func(t *testing.T) {
				if passedOnce && testing.Short() {
					t.SkipNow()
					return
				}
				result := queryDomain(domain)
				if result.Policy != "dane-only" {
					t.Skipf("Expected DANE for %q, but not detected", domain)
				} else if !passedOnce {
					passedOnce = true
				}
			})
		}(domain)
	}
	if !passedOnce {
		t.Error("All tests failed.")
	}
}

func requireLiveNetworkTests(t *testing.T) {
	t.Helper()
	if !liveNetworkTestsEnabled() {
		t.Skip("live network tests disabled by TLSPOL_LIVE_TESTS=0")
	}
}

func liveNetworkTestsEnabled() bool {
	return os.Getenv("TLSPOL_LIVE_TESTS") != "0"
}

func TestLiveNetworkTestsEnabled(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  bool
	}{
		{name: "default", want: true},
		{name: "enabled", value: "1", want: true},
		{name: "disabled", value: "0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TLSPOL_LIVE_TESTS", test.value)
			if got := liveNetworkTestsEnabled(); got != test.want {
				t.Fatalf("liveNetworkTestsEnabled() = %v, want %v", got, test.want)
			}
		})
	}
}
