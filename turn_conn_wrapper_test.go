// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js
// +build !js

package ice

import (
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/stun/v4"
	transport "github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
	"github.com/pion/transport/v5/test"
	"github.com/pion/turn/v5"
	"github.com/stretchr/testify/require"
)

// wrappingNet records the TURN connections the agent hands it and what is
// written on them.
type wrappingNet struct {
	transport.Net
	mu     sync.Mutex
	protos []string
	writes [][]byte
	keep   bool // return nil: the agent keeps its own connection
}

func (n *wrappingNet) WrapTURNConn(conn net.Conn, relayProtocol string) net.Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.protos = append(n.protos, relayProtocol)
	if n.keep {
		return nil
	}

	return &recordingConn{Conn: conn, n: n}
}

type recordingConn struct {
	net.Conn
	n *wrappingNet
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.n.mu.Lock()
	c.n.writes = append(c.n.writes, append([]byte(nil), b...))
	c.n.mu.Unlock()

	return c.Conn.Write(b)
}

// gatherTURNS gathers a relay candidate from a TURN server behind TLS
// through n, and returns it.
func gatherTURNS(t *testing.T, n transport.Net) Candidate {
	t.Helper()

	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	listener, err := tls.Listen("tcp", localhostIPStr+":0", &tls.Config{ //nolint:gosec
		Certificates: []tls.Certificate{certificate},
	})
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert
	server, err := turn.NewServer(turn.ServerConfig{
		Realm:       "pion.ly",
		AuthHandler: optimisticAuthHandler,
		ListenerConfigs: []turn.ListenerConfig{{
			Listener:              listener,
			RelayAddressGenerator: &turn.RelayAddressGeneratorNone{Address: localhostIPStr},
		}},
	})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, server.Close())
	}()

	agent, err := NewAgent(&AgentConfig{
		CandidateTypes:     []CandidateType{CandidateTypeRelay},
		InsecureSkipVerify: true,
		NetworkTypes:       supportedNetworkTypes(),
		Net:                n,
		Urls: []*stun.URI{{
			Scheme:   stun.SchemeTypeTURNS,
			Host:     localhostIPStr,
			Port:     port,
			Proto:    stun.ProtoTypeTCP,
			Username: "username",
			Password: "password",
		}},
	})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	gathered := make(chan Candidate, 1)
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c != nil {
			select {
			case gathered <- c:
			default:
			}
		}
	}))
	require.NoError(t, agent.GatherCandidates())
	select {
	case c := <-gathered:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("no relay candidate over TLS")

		return nil
	}
}

// The Net sees the TLS relay's TURN messages in plaintext, one per Write,
// and the candidate is gathered through what it returns.
func TestTURNConnWrapperTLS(t *testing.T) {
	defer test.CheckRoutines(t)()

	base, err := stdnet.NewNet()
	require.NoError(t, err)
	n := &wrappingNet{Net: base}
	c := gatherTURNS(t, n)

	relay, ok := c.(*CandidateRelay)
	require.True(t, ok)
	require.Equal(t, relayProtocolTLS, relay.RelayProtocol())

	n.mu.Lock()
	defer n.mu.Unlock()
	require.Equal(t, []string{relayProtocolTLS}, n.protos)
	require.NotEmpty(t, n.writes)
	for _, w := range n.writes {
		require.True(t, stun.IsMessage(w), "write is not one STUN message: % x", w)
	}
}

// A nil return keeps the agent's own connection.
func TestTURNConnWrapperKeep(t *testing.T) {
	defer test.CheckRoutines(t)()

	base, err := stdnet.NewNet()
	require.NoError(t, err)
	n := &wrappingNet{Net: base, keep: true}
	c := gatherTURNS(t, n)
	require.Equal(t, CandidateTypeRelay, c.Type())

	n.mu.Lock()
	defer n.mu.Unlock()
	require.Equal(t, []string{relayProtocolTLS}, n.protos)
	require.Empty(t, n.writes)
}

// A Net without the method changes nothing.
func TestTURNConnWrapperNone(t *testing.T) {
	agent := &Agent{}
	conn, _ := net.Pipe()
	defer func() {
		_ = conn.Close()
	}()
	require.Equal(t, conn, agent.wrapTURNConn(conn, relayProtocolTLS))
}
