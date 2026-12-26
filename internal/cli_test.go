/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCliRejectsAccidentalStartup(t *testing.T) {
	if os.Getenv("TLSPOL_TEST_CLI") == "1" {
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		if err := StartDaemon("test", ""); err != nil {
			t.Fatal(err)
		}
		return
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "test.yaml")
	// No direct listener, even if an invalid invocation reaches daemon startup.
	data := "server:\n  address: ''\n  log-level: info\n  log-format: text\n  cache-file: " + filepath.Join(dir, "test.db") + "\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		args []string
		tty  bool
		want string
	}{
		{"bare query", []string{"query", "example.test"}, false, "-query DOMAIN"},
		{"extra argument", []string{"-query", "example.test", "extra"}, false, "-query DOMAIN"},
		{"interactive daemon", nil, true, "refusing to start the daemon"},
		{"service", nil, false, "server.address must not be empty"},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []string{"-test.run=^TestCliRejectsAccidentalStartup$", "--", "-config", path}
			cmd := exec.Command(os.Args[0], append(args, test.args...)...)
			cmd.Env = []string{"TLSPOL_TEST_CLI=1", "TLSPOL_VERSION_CHECK=0", "TLSPOL_PREFETCH=0"}
			if test.tty {
				tty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer tty.Close()
				cmd.Stdin = tty
			}
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), test.want) {
				t.Fatalf("want failure containing %q, got %v, %s", test.want, err, out)
			}
		})
	}
}

func TestCliSocketmapSkipsMetrics(t *testing.T) {
	const socket = "/run/postfix-tlspol/tlspol.sock"
	unix := dialTarget{"unix", socket}
	tcp := dialTarget{"tcp", "127.0.0.1:8642"}
	local := dialTarget{"tcp", "localhost:8642"}
	for _, test := range []struct {
		address string
		metrics string
		want    []dialTarget
	}{
		{"unix:" + socket, tcp.address, []dialTarget{unix}},
		{"unix:" + socket, local.address, []dialTarget{unix}},
		{"", "0.0.0.0:8642", []dialTarget{unix}},
		{tcp.address, "[::]:8642", []dialTarget{unix}},
		{tcp.address, "unix:" + socket, []dialTarget{tcp, local}},
		{tcp.address, "127.0.0.2:8642", []dialTarget{tcp, unix}},
		{"", "localhost:9642", []dialTarget{unix, tcp, local}},
		{tcp.address, "", []dialTarget{tcp, unix, local}},
	} {
		got := socketmapTargets(ServerConfig{Address: test.address, MetricsAddress: test.metrics})
		if !slices.Equal(got, test.want) {
			t.Errorf("socketmap %q, metrics %q: got %v, want %v", test.address, test.metrics, got, test.want)
		}
	}
}

func TestCliQueryHTTPResponse(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		if _, err := server.Read(make([]byte, 128)); err == nil {
			_, _ = io.WriteString(server, "HTTP/1.1 400 Bad Request\r\n")
		}
	}()
	err := cliQuery(client, "example.com")
	if err == nil || !strings.Contains(err.Error(), "HTTP") || !strings.Contains(err.Error(), "server.address") {
		t.Fatalf("unexpected query error: %v", err)
	}
}

func TestCliCommandsReturnWriteErrors(t *testing.T) {
	for _, test := range []struct {
		name string
		run  func() error
	}{
		{name: "query", run: func() error {
			return cliQuery(&partialWriteConn{writeErr: io.ErrClosedPipe}, "example.com")
		}},
		{name: "export", run: func() error {
			return cliDump(&partialWriteConn{writeErr: io.ErrClosedPipe}, true)
		}},
		{name: "purge", run: func() error {
			return cliPurge(&partialWriteConn{writeErr: io.ErrClosedPipe})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("command error = %v, want closed pipe", err)
			}
		})
	}
}

func TestPagerCancellationOnlyAcceptsInterrupt(t *testing.T) {
	interruptErr := exec.Command("sh", "-c", "kill -INT $$").Run()
	if interruptErr == nil || !isPagerCancellation(interruptErr) {
		t.Fatalf("interrupt error = %v, want pager cancellation", interruptErr)
	}

	exitErr := exec.Command("sh", "-c", "exit 7").Run()
	if exitErr == nil || isPagerCancellation(exitErr) {
		t.Fatalf("ordinary exit error = %v, want real pager failure", exitErr)
	}
	if isPagerCancellation(io.ErrClosedPipe) {
		t.Fatal("non-process error must not be treated as pager cancellation")
	}
}

func TestRecordCliErrorPreservesFirstFailure(t *testing.T) {
	original := cliErr
	cliErr = nil
	t.Cleanup(func() { cliErr = original })
	first := errors.New("first")
	recordCliError(first)
	recordCliError(errors.New("second"))
	recordCliError(nil)
	if !errors.Is(cliErr, first) {
		t.Fatalf("recorded CLI error = %v, want first failure", cliErr)
	}
}
