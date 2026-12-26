/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Zuplu/postfix-tlspol/internal/utils/netstring"
	"github.com/Zuplu/postfix-tlspol/internal/utils/valid"
)

type dialTarget struct {
	network string
	address string
}

var cliErr error

func recordCliError(err error) {
	if cliErr == nil && err != nil {
		cliErr = err
	}
}

func socketmapTargets(server ServerConfig) []dialTarget {
	// Socket activation can override server.address. Probe the usual defaults,
	// excluding the dedicated HTTP listener even when it uses the default port.
	targets := make([]dialTarget, 0, 4)
	for _, address := range []string{server.Address, "unix:/run/postfix-tlspol/tlspol.sock", "127.0.0.1:8642", "localhost:8642"} {
		if address == "" || address == server.MetricsAddress {
			continue
		}
		target := dialTarget{"tcp", address}
		if path, ok := strings.CutPrefix(address, "unix:"); ok {
			target = dialTarget{"unix", path}
		} else if matchesMetricsTCP(address, server.MetricsAddress) {
			continue
		}
		if !slices.Contains(targets, target) {
			targets = append(targets, target)
		}
	}
	return targets
}

func matchesMetricsTCP(address, metrics string) bool {
	if metrics == "" {
		return false
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	mHost, mPort, err := net.SplitHostPort(metrics)
	if err != nil || port != mPort {
		return false
	}
	ip, mIP := net.ParseIP(host), net.ParseIP(mHost)
	if mHost == "" || mIP.IsUnspecified() || (ip != nil && ip.Equal(mIP)) {
		return true
	}
	// localhost may resolve to either loopback family.
	return (strings.EqualFold(host, "localhost") && mIP.IsLoopback()) ||
		(strings.EqualFold(mHost, "localhost") && ip.IsLoopback())
}

func dialConfiguredOrDetectedSocketmap() (net.Conn, string, error) {
	var (
		lastErr  error
		attempts []string
	)
	for _, t := range socketmapTargets(config.Server) {
		attempts = append(attempts, t.network+":"+t.address)
		conn, err := net.DialTimeout(t.network, t.address, 750*time.Millisecond)
		if err == nil {
			return conn, t.network + ":" + t.address, nil
		}
		lastErr = err
	}

	return nil, strings.Join(attempts, ", "), fmt.Errorf("all connection attempts failed (last error: %w)", lastErr)
}

func flagCliConnFunc(f *flag.Flag) {
	var value string
	switch (*f).Name {
	case "query":
		cliConnMode = true
		value = (*f).Value.String()
		if len(value) == 0 || !valid.IsDNSName(value) {
			recordCliError(fmt.Errorf("invalid domain %q", value))
			return
		}
	case "dump", "export", "purge":
		cliConnMode = true
	default:
		return
	}
	conn, dialedEndpoint, err := dialConfiguredOrDetectedSocketmap()
	if err != nil {
		recordCliError(fmt.Errorf("connect to socketmap instance using %s: %w", dialedEndpoint, err))
		return
	}
	defer conn.Close()
	slog.Debug("Connected to socketmap instance", "endpoint", dialedEndpoint)
	switch (*f).Name {
	case "query":
		recordCliError(cliQuery(conn, value))
	case "dump":
		recordCliError(cliDump(conn, false))
	case "export":
		recordCliError(cliDump(conn, true))
	case "purge":
		recordCliError(cliPurge(conn))
	}
}

func cliQuery(conn net.Conn, value string) error {
	if err := writeConnection(conn, netstring.Marshal("JSON "+value)); err != nil {
		return fmt.Errorf("query domain %q: %w", value, err)
	}
	raw, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read query response for %q: %w", value, err)
	}
	if bytes.HasPrefix(raw, []byte("HTTP/")) {
		return fmt.Errorf("query domain %q: received HTTP from the socketmap endpoint, check server.address and server.metrics-address", value)
	}
	var result Result
	if err := json.Unmarshal(raw, &result); err != nil {
		return fmt.Errorf("decode query response for %q: %w", value, err)
	}
	o, err := os.Stdout.Stat()
	if err == nil && o.Mode()&os.ModeCharDevice != 0 {
		var buf io.WriteCloser
		var jq *exec.Cmd
		if _, lookErr := exec.LookPath("jq"); lookErr == nil {
			jq = exec.Command("jq")
			buf, err = jq.StdinPipe()
			if err == nil {
				jq.Stdout = os.Stdout
				jq.Stderr = os.Stderr
				err = jq.Start()
			}
		}
		if err != nil && buf != nil {
			_ = buf.Close()
		}
		if err != nil || buf == nil {
			jq = nil
			buf = nopWriteCloser{Writer: os.Stdout}
		}
		enc := json.NewEncoder(buf)
		enc.SetIndent("", "  ")
		err = enc.Encode(result)
		closeErr := buf.Close()
		if err == nil {
			err = closeErr
		}
		if jq != nil {
			waitErr := jq.Wait()
			if err == nil {
				err = waitErr
			}
		}
	} else {
		enc := json.NewEncoder(os.Stdout)
		err = enc.Encode(result)
	}
	if err != nil {
		return fmt.Errorf("write query result for %q: %w", value, err)
	}
	return nil
}

type nopWriteCloser struct {
	io.Writer
}

func (w nopWriteCloser) Close() error { return nil }

func cliDump(conn net.Conn, export bool) error {
	command := "DUMP"
	if export {
		command = "EXPORT"
	}
	if err := writeConnection(conn, netstring.Marshal(command)); err != nil {
		return fmt.Errorf("request cached policies with %s: %w", command, err)
	}
	if !export {
		o, err := os.Stdout.Stat()
		if err == nil && o.Mode()&os.ModeCharDevice != 0 {
			if _, err := exec.LookPath("less"); err == nil {
				less := exec.Command("less")
				less.Env = append(os.Environ(), "LESS=-S --use-color --prompt=postfix-tlspol\\ in-memory\\ cache")
				less.Stdin = conn
				less.Stdout = os.Stdout
				less.Stderr = os.Stderr
				if err := less.Run(); err != nil && !isPagerCancellation(err) {
					return fmt.Errorf("display cached policies: %w", err)
				}
				return nil
			}
		}
	}
	if _, err := io.Copy(os.Stdout, conn); err != nil {
		return fmt.Errorf("read cached policies: %w", err)
	}
	return nil
}

func isPagerCancellation(err error) bool {
	exitErr, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGINT
}

func cliPurge(conn net.Conn) error {
	if err := writeConnection(conn, netstring.Marshal("PURGE")); err != nil {
		return fmt.Errorf("request cache purge: %w", err)
	}
	if _, err := io.Copy(os.Stdout, conn); err != nil {
		return fmt.Errorf("read cache purge result: %w", err)
	}
	return nil
}
