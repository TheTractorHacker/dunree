package streamproxy

import (
	"errors"
	"fmt"
	"github.com/TheTractorHacker/dunree/mod/adminallow"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

func isValidIP(ip string) bool {
	parsedIP := net.ParseIP(ip)
	return parsedIP != nil
}

func isValidPort(port string) bool {
	portInt, err := strconv.Atoi(port)
	if err != nil {
		return false
	}

	if portInt < 1 || portInt > 65535 {
		return false
	}

	return true
}

func (c *ProxyRelayInstance) connCopy(conn1 net.Conn, conn2 net.Conn, wg *sync.WaitGroup, accumulator *int64, live func(int64)) {
	// Always release the wait group: a read error (connection reset) used to skip it and
	// left forward() blocked forever with both sockets open.
	defer wg.Done()
	var dst io.Writer = conn1
	if live != nil {
		// statistics are on: count while the connection is open (a wrapped writer gives up the kernel's splice shortcut)
		dst = &countingWriter{w: conn1, fn: live}
	}
	n, err := io.Copy(dst, conn2)
	atomic.AddInt64(accumulator, n) //Add to accumulator, both directions run concurrently
	conn1.Close()
	if err != nil {
		conn2.Close()
	}
	c.LogMsg("[←] close the connect at local:["+conn1.LocalAddr().String()+"] and remote:["+conn1.RemoteAddr().String()+"]", nil)
}

func WriteProxyProtocolHeader(dst net.Conn, src net.Conn, version ProxyProtocolVersion) error {
	clientAddr, ok1 := src.RemoteAddr().(*net.TCPAddr)
	proxyAddr, ok2 := src.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return errors.New("invalid TCP address for proxy protocol")
	}

	transport := proxyproto.TCPv6
	if clientAddr.IP.To4() != nil && proxyAddr.IP.To4() != nil {
		transport = proxyproto.TCPv4
	}
	header := proxyproto.Header{
		Version:           byte(convertProxyProtocolVersionToInt(version)),
		Command:           proxyproto.PROXY,
		TransportProtocol: transport,
		SourceAddr:        clientAddr,
		DestinationAddr:   proxyAddr,
	}

	_, err := header.WriteTo(dst)
	return err
}

func (c *ProxyRelayInstance) forward(conn1 net.Conn, conn2 net.Conn, aTob *int64, bToa *int64) {
	c.forwardCounted(conn1, conn2, aTob, bToa, nil, nil)
}

// forwardCounted is forward with optional live byte counters (conn2 -> conn1 reports to liveAtoB, the other way to liveBtoA)
func (c *ProxyRelayInstance) forwardCounted(conn1 net.Conn, conn2 net.Conn, aTob *int64, bToa *int64, liveAtoB, liveBtoA func(int64)) {
	msg := fmt.Sprintf("[+] start transmit. [%s],[%s] <-> [%s],[%s]",
		conn1.LocalAddr().String(), conn1.RemoteAddr().String(),
		conn2.LocalAddr().String(), conn2.RemoteAddr().String())
	c.LogMsg(msg, nil)

	var wg sync.WaitGroup
	wg.Add(2)
	go c.connCopy(conn1, conn2, &wg, aTob, liveAtoB)
	go c.connCopy(conn2, conn1, &wg, bToa, liveBtoA)
	wg.Wait()
}

// rejectAfterDelay closes a rejected connection after a short delay (slows down scanners)
// without blocking the accept loop, so a blocked client cannot stall everybody else.
func rejectAfterDelay(conn net.Conn) {
	go func() {
		time.Sleep(300 * time.Millisecond)
		conn.Close()
	}()
}

func (c *ProxyRelayInstance) accept(listener net.Listener) (net.Conn, error) {
	conn, err := listener.Accept()
	if err != nil {
		return nil, err
	}

	// Check if connection is allowed by access control policy
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		accessRule := c.getEffectiveAccessRule()
		if accessRule != nil {
			if !accessRule.AllowConnectionAccess(conn) {
				rejectAfterDelay(conn)
				c.LogMsg("[x] Connection from "+addr.IP.String()+" rejected by access control policy", nil)
				return nil, errors.New("Connection from " + addr.IP.String() + " rejected by access control policy")
			}
		} else if !c.parent.Options.AccessControlHandler(conn) {
			rejectAfterDelay(conn)
			c.LogMsg("[x] Connection from "+addr.IP.String()+" rejected by access control policy", nil)
			return nil, errors.New("Connection from " + addr.IP.String() + " rejected by access control policy")
		}
	}

	c.LogMsg("[√] accept a new client. remote address:["+conn.RemoteAddr().String()+"], local address:["+conn.LocalAddr().String()+"]", nil)
	return conn, nil
}

func startListener(address string) (net.Listener, error) {
	log.Println("[+]", "try to start server on:["+address+"]")
	server, err := net.Listen("tcp", address)
	if err != nil {
		return nil, errors.New("listen address [" + address + "] faild")
	}
	log.Println("[√]", "start listen at address:["+address+"]")
	return server, nil
}

/*
	Forwarder Functions
*/

/*
portA -> server
server -> portB
*/
func (c *ProxyRelayInstance) Port2host(allowPort string, targetAddress string, stopChan chan bool) error {
	listenerStartingAddr := allowPort
	if isValidPort(allowPort) {
		//number only, e.g. 8080
		listenerStartingAddr = "0.0.0.0:" + allowPort
	} else if strings.HasPrefix(allowPort, ":") && isValidPort(allowPort[1:]) {
		//port number starting with :, e.g. :8080
		listenerStartingAddr = "0.0.0.0" + allowPort
	}

	server, err := startListener(listenerStartingAddr)
	if err != nil {
		return err
	}

	targetAddress = strings.TrimSpace(targetAddress)

	//Start stop handler
	go func() {
		<-stopChan
		c.LogMsg("[x] Received stop signal. Exiting Port to Host forwarder", nil)
		server.Close()
	}()

	//Start blocking loop for accepting connections
	for {
		conn, err := c.accept(server)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				//Terminate by stop chan. Exit listener loop
				return nil
			}
			//Connection error. Retry
			continue
		}

		go func(targetAddress string) {
			c.LogMsg("[+] start connect host:["+targetAddress+"]", nil)
			counted := c.statsOn()
			if counted {
				c.getStats().waiting(1)
			}
			target, err := net.Dial("tcp", targetAddress)
			if counted {
				c.getStats().waiting(-1)
			}
			if err == nil && adminallow.DialBlocked("tcp", target.RemoteAddr().String()) {
				// never relay to the admin listener while the admin allow-list is on
				target.Close()
				err = adminallow.ErrAdminPortDial
			}
			if err != nil {
				// temporarily unavailable, don't use fatal.
				c.LogMsg("[x] connect target address ["+targetAddress+"] failed. retry in "+strconv.Itoa(c.Timeout)+" seconds.", nil)
				conn.Close()
				c.LogMsg("[←] close the connect at local:["+conn.LocalAddr().String()+"] and remote:["+conn.RemoteAddr().String()+"]", nil)
				time.Sleep(time.Duration(c.Timeout) * time.Second)
				return
			}
			c.LogMsg("[→] connect target address ["+targetAddress+"] success.", nil)

			if c.ProxyProtocolVersion != ProxyProtocolDisabled {
				c.LogMsg("[+] write proxy protocol header to target address ["+targetAddress+"]", nil)
				err = WriteProxyProtocolHeader(target, conn, c.ProxyProtocolVersion)
				if err != nil {
					c.LogMsg("[x] Write proxy protocol header failed: "+err.Error(), nil)
					target.Close()
					conn.Close()
					c.LogMsg("[←] close the connect at local:["+conn.LocalAddr().String()+"] and remote:["+conn.RemoteAddr().String()+"]", nil)
					time.Sleep(time.Duration(c.Timeout) * time.Second)
					return
				}
			}

			if c.statsOn() {
				st := c.getStats()
				ip := ""
				if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
					ip = ta.IP.String()
				}
				cs := st.open(ip)
				defer st.close()
				// conn -> target is the players talking to the server ("in"); target -> conn is the server answering ("out")
				c.forwardCounted(target, conn, c.aTobAccumulatedByteTransfer, c.bToaAccumulatedByteTransfer,
					func(n int64) { st.addIn(n, cs) }, func(n int64) { st.addOut(n, cs) })
				return
			}
			c.forward(target, conn, c.aTobAccumulatedByteTransfer, c.bToaAccumulatedByteTransfer)
		}(targetAddress)
	}
}
