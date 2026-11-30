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
// The returned connection's LocalAddr is not used: the relay candidate's
// related address is taken from conn before the call.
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
