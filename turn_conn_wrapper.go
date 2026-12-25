// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import "net"

// TURNConnWrapper may be implemented by the transport.Net given to the
// Agent (AgentConfig.Net) to see the TURN messages of a relay reached over
// TLS (turns:host:port?transport=tcp). DialTCP on that Net only carries the
// TLS records; once the handshake is done, the agent hands WrapTURNConn the
// TLS connection, on which the TURN client writes one plaintext TURN
// message per Write, and runs the client over the connection returned.
// relayProtocol is "tls". A nil return keeps conn.
//
// A non-nil return owns conn: from then on the agent reads, writes and
// closes only the connection returned, so its Close must close conn. Its
// Write may be called from several goroutines at once, and each message
// must reach conn whole.
//
// The returned connection's LocalAddr must be a *net.TCPAddr of conn's
// address family, as conn's own is: unless the agent gathers relay
// candidates of one family only, the TURN client asks for a relay address
// of the family it finds there, and for IPv4 if it finds none. The relay
// candidate's related address is taken from conn, not from it.
//
// WrapTURNConn is called while gathering, from one goroutine per URL,
// network type and local address, so calls may be concurrent, and a server
// given by name may be wrapped once over IPv4 and once over IPv6. It must
// not block: it is given no context, and Agent.Close waits for it.
//
// It is not called for a relay dialed through AgentConfig.ProxyDialer.
type TURNConnWrapper interface {
	WrapTURNConn(conn net.Conn, relayProtocol string) net.Conn
}

func (a *Agent) wrapTURNConn(conn net.Conn, relayProtocol string) net.Conn {
	if w, ok := a.net.(TURNConnWrapper); ok {
		if c := w.WrapTURNConn(conn, relayProtocol); c != nil {
			return c
		}
	}

	return conn
}
