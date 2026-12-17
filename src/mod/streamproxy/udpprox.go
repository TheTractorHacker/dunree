package streamproxy

import (
	"bytes"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

/*
	UDP Proxy Module
*/

// defaultUDPTimeout is the idle-session timeout used for UDP proxy sessions
const defaultUDPTimeout = 60 * time.Second

// maxUDPSessions bounds the sockets one rule keeps open (one per player address). Spoofed sources could otherwise
// open sockets until the process runs out of file descriptors.
var maxUDPSessions atomic.Int64

func init() { maxUDPSessions.Store(4096) }

// Information maintained for each client/server connection
type udpClientServerConn struct {
	ClientAddr netip.AddrPort // Address of the client
	ServerConn *net.UDPConn   // UDP connection to server
	timeout    time.Duration  // Idle timeout for this session; 0 disables expiry
	counted    bool           // this session is in the statistics (opened while the statistics switch was on)
	cs         *clientStat    // per-client counters, nil when not counted or the client table is full
}

// udpIdleTimeout returns the timeout value of this rule
func (c *ProxyRelayInstance) udpIdleTimeout() time.Duration {
	if c.Timeout > 0 {
		return time.Duration(c.Timeout) * time.Second
	}
	return defaultUDPTimeout
}

// Generate a new connection by opening a UDP connection to the server
func createNewUDPConn(srvAddr *net.UDPAddr, cliAddr netip.AddrPort, timeout time.Duration) *udpClientServerConn {
	conn := new(udpClientServerConn)
	conn.ClientAddr = cliAddr
	srvudp, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		return nil
	}
	conn.ServerConn = srvudp
	conn.timeout = timeout
	return conn
}

// Start listener, return inbound lisener and proxy target UDP address
func initUDPConnections(listenAddr string, targetAddress string) (*net.UDPConn, *net.UDPAddr, error) {
	// Set up Proxy
	saddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, nil, err
	}
	inboundConn, err := net.ListenUDP("udp", saddr)
	if err != nil {
		return nil, nil, err
	}

	log.Println("[UDP] Proxy listening on " + listenAddr)

	outboundConn, err := net.ResolveUDPAddr("udp", targetAddress)
	if err != nil {
		return nil, nil, err
	}

	return inboundConn, outboundConn, nil
}

// Go routine which manages connection from server to single client
func (c *ProxyRelayInstance) RunUDPConnectionRelay(conn *udpClientServerConn, lisenter *net.UDPConn) {
	// Fix for #1207:
	// Release the per-client socket and remove the map entry on start
	saddr := conn.ClientAddr
	defer func() {
		conn.ServerConn.Close()
		// Only delete if the map still points to *this* connection so we never
		// clobber a freshly recreated session for the same client address.
		if c.udpClientMap.CompareAndDelete(saddr, conn) {
			atomic.AddInt64(&c.udpSessions, -1)
		}
		if conn.counted {
			c.getStats().close()
		}
	}()

	var buffer [1500]byte
	for {
		// Refresh the idle deadline before each read
		if conn.timeout > 0 {
			conn.ServerConn.SetReadDeadline(time.Now().Add(conn.timeout))
		}

		// Read from server
		n, err := conn.ServerConn.Read(buffer[0:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				// Socket closed by proxy shutdown or session teardown
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				// Session was idle for longer than the timeout window
				if c.EnableLogging {
					c.LogMsg("[UDP] Idle session for client "+saddr.String()+" expired after "+conn.timeout.String(), nil)
				}
				return
			}

			if c.EnableLogging {
				c.LogMsg("[UDP] Read error for client "+saddr.String()+", closing session: "+err.Error(), nil)
			}
			return
		}
		atomic.AddInt64(c.bToaAccumulatedByteTransfer, int64(n))
		if conn.counted && c.statsOn() {
			c.getStats().addOut(int64(n), conn.cs)
		}
		// Relay it to client
		_, err = lisenter.WriteToUDPAddrPort(buffer[0:n], conn.ClientAddr)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				// Inbound listener gone (proxy stopping)
				return
			}
			continue
		}

	}
}

// Close all connections that waiting for read from server
func (c *ProxyRelayInstance) CloseAllUDPConnections() {
	c.udpClientMap.Range(func(clientAddr, clientServerConn interface{}) bool {
		conn := clientServerConn.(*udpClientServerConn)
		conn.ServerConn.Close()
		return true
	})
}

// Write Proxy Protocol v2 header to UDP connection
func WriteProxyProtocolHeaderUDP(conn *net.UDPConn, srcAddr, dstAddr *net.UDPAddr) error {
	transport := proxyproto.UDPv6
	if srcAddr.IP.To4() != nil && dstAddr.IP.To4() != nil {
		transport = proxyproto.UDPv4
	}
	header := proxyproto.Header{
		Version:           byte(convertProxyProtocolVersionToInt(ProxyProtocolV2)),
		Command:           proxyproto.PROXY,
		TransportProtocol: transport,
		SourceAddr:        srcAddr,
		DestinationAddr:   dstAddr,
	}
	var buf bytes.Buffer
	_, err := header.WriteTo(&buf)
	if err != nil {
		return err
	}
	_, err = conn.Write(buf.Bytes())
	return err
}

func (c *ProxyRelayInstance) ForwardUDP(address1, address2 string, stopChan chan bool) error {
	//By default the incoming listen Address is int
	//We need to add the loopback address into it
	if isValidPort(address1) {
		//Port number only. Missing the : in front
		address1 = ":" + address1
	}
	if strings.HasPrefix(address1, ":") {
		//Prepend 0.0.0.0 to the address
		address1 = "0.0.0.0" + address1
	}

	lisener, targetAddr, err := initUDPConnections(address1, address2)
	if err != nil {
		return err
	}

	go func() {
		//Stop channel receiver
		for {
			select {
			case <-stopChan:
				//Stop signal received
				//Stop server -> client forwarder
				c.CloseAllUDPConnections()
				//Stop client -> server forwarder
				//Force close, will terminate ReadFromUDP for inbound listener
				lisener.Close()
				return
			default:
				time.Sleep(100 * time.Millisecond)
			}
		}

	}()

	// The hot path below allocates nothing per packet: the client key is a netip.AddrPort (a value, not a string),
	// and log lines are only built when logging is on.
	var buffer [1500]byte
	for {
		n, cliaddr, err := lisener.ReadFromUDPAddrPort(buffer[0:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				//Proxy stopped
				return nil
			}
			continue
		}
		cliaddr = netip.AddrPortFrom(cliaddr.Addr().Unmap(), cliaddr.Port())
		atomic.AddInt64(c.aTobAccumulatedByteTransfer, int64(n))
		rawConn, found := c.udpClientMap.Load(cliaddr)
		var conn *udpClientServerConn
		if !found {
			// Check if this new client is allowed by access control policy
			accessRule := c.getEffectiveAccessRule()
			if accessRule != nil && !accessRule.AllowIpAccess(cliaddr.Addr().String()) {
				if c.EnableLogging {
					c.LogMsg("[UDP] Connection from "+cliaddr.Addr().String()+" rejected by access control policy", nil)
				}
				continue
			}
			if atomic.LoadInt64(&c.udpSessions) >= maxUDPSessions.Load() {
				if c.EnableLogging {
					c.LogMsg("[UDP] Too many open sessions, ignoring new client "+cliaddr.String(), nil)
				}
				continue
			}

			conn = createNewUDPConn(targetAddr, cliaddr, c.udpIdleTimeout())
			if conn == nil {
				continue
			}
			if c.statsOn() {
				conn.counted = true
				conn.cs = c.getStats().open(cliaddr.Addr().String())
			}
			atomic.AddInt64(&c.udpSessions, 1)
			c.udpClientMap.Store(cliaddr, conn)
			if c.EnableLogging {
				c.LogMsg("[UDP] Created new connection for client "+cliaddr.String(), nil)
			}
			// Fire up routine to manage new connection
			go c.RunUDPConnectionRelay(conn, lisener)

			// Send Proxy Protocol header if enabled
			if c.ProxyProtocolVersion == ProxyProtocolV2 {
				_ = WriteProxyProtocolHeaderUDP(conn.ServerConn, net.UDPAddrFromAddrPort(cliaddr), targetAddr)
			}
		} else {
			conn = rawConn.(*udpClientServerConn)
		}

		// The client just sent a packet, update idle deadline
		if conn.timeout > 0 {
			conn.ServerConn.SetReadDeadline(time.Now().Add(conn.timeout))
		}
		if conn.counted && c.statsOn() {
			c.getStats().addIn(int64(n), conn.cs)
		}

		// Relay to server
		_, err = conn.ServerConn.Write(buffer[0:n])
		if err != nil {
			continue
		}

	}
}
