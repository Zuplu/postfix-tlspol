/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"context"
	"net"
	"net/netip"

	"codeberg.org/miekg/dns"
)

const loopbackDNSUDPPayloadSize uint16 = 4096

func newDNSQuery(name string, qtype uint16, dnssecOK bool) *dns.Msg {
	m := dns.NewMsg(name, qtype)
	m.UDPSize = DNS_UDP_PAYLOAD_SIZE
	m.Security = dnssecOK
	return m
}

func dnsUDPPayloadSize(ip netip.Addr) uint16 {
	if ip.Unmap().IsLoopback() {
		return loopbackDNSUDPPayloadSize
	}
	return DNS_UDP_PAYLOAD_SIZE
}

func exchangeDNSOverUDP(ctx context.Context, m *dns.Msg, resolverAddress string) (*dns.Msg, string, error) {
	host, _, _ := net.SplitHostPort(resolverAddress)
	if ip, err := netip.ParseAddr(host); err == nil {
		m.UDPSize = dnsUDPPayloadSize(ip)
		reply, _, err := client.Exchange(ctx, m, "udp", resolverAddress)
		return reply, resolverAddress, err
	}

	conn, err := client.Dialer.DialContext(ctx, "udp", resolverAddress)
	if err != nil {
		return nil, resolverAddress, err
	}
	defer conn.Close()
	peer := conn.RemoteAddr().(*net.UDPAddr).AddrPort()
	m.UDPSize = dnsUDPPayloadSize(peer.Addr())
	if m.UDPSize == loopbackDNSUDPPayloadSize {
		// Keep the TCP retry on the same loopback peer if the name has other addresses.
		resolverAddress = peer.String()
	}
	// Give this socket its own in-flight query state.
	udpClient := dns.Client{Transport: client.Transport}
	reply, _, err := udpClient.ExchangeWithConn(ctx, m, conn)
	return reply, resolverAddress, err
}

func exchangeDNS(ctx context.Context, m *dns.Msg, resolverAddress string) (*dns.Msg, error) {
	r, tcpAddress, err := exchangeDNSOverUDP(ctx, m, resolverAddress)
	if err != nil {
		return nil, err
	}
	if r == nil || !r.Truncated {
		return r, nil
	}

	r, _, err = client.Exchange(ctx, m, "tcp", tcpAddress)
	if err != nil {
		return nil, err
	}
	return r, nil
}
