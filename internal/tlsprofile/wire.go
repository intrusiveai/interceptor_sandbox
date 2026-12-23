package tlsprofile

import (
	"net"
	"sync"
)

// recordScanner walks the TLS record headers of one direction of a connection
// without retaining content. It notes an alert sent in plaintext, which is the
// only place the engine's own alert is visible when it reports a local error.
type recordScanner struct {
	header  [5]byte
	filled  int
	skip    int
	inAlert bool
	alert   [2]byte
	alertAt int
	records int
	// firstAlert is set when the first record in this direction was an alert.
	firstAlert bool
	seenAlert  bool
	code       int
}

func (s *recordScanner) feed(data []byte) {
	for len(data) > 0 {
		if s.skip > 0 {
			count := min(s.skip, len(data))
			if s.inAlert {
				for _, value := range data[:count] {
					if s.alertAt < len(s.alert) {
						s.alert[s.alertAt] = value
						s.alertAt++
					}
				}
			}
			s.skip -= count
			data = data[count:]
			if s.skip == 0 && s.inAlert {
				s.inAlert, s.seenAlert, s.code = false, true, int(s.alert[1])
				if s.records == 1 {
					s.firstAlert = true
				}
			}
			continue
		}
		count := copy(s.header[s.filled:], data)
		s.filled += count
		data = data[count:]
		if s.filled < len(s.header) {
			return
		}
		s.filled = 0
		s.records++
		s.skip = int(s.header[3])<<8 | int(s.header[4])
		// An alert protected by handshake or traffic keys is longer than two
		// bytes or travels as application data, so this matches plaintext only.
		s.inAlert, s.alertAt = s.header[0] == recordTypeAlert && s.skip == 2, 0
	}
}

// wireConn wraps the transport under the engine. It replays bytes that were
// read before the engine started, observes alerts, and reports its own close so
// the layer can stop tracking it.
type wireConn struct {
	net.Conn
	mu      sync.Mutex
	replay  []byte
	inbound recordScanner
	sent    recordScanner
	closed  func()
	once    sync.Once
}

func (c *wireConn) Read(buffer []byte) (int, error) {
	c.mu.Lock()
	if len(c.replay) > 0 {
		count := copy(buffer, c.replay)
		c.replay = c.replay[count:]
		c.inbound.feed(buffer[:count])
		c.mu.Unlock()
		return count, nil
	}
	c.mu.Unlock()
	count, err := c.Conn.Read(buffer)
	if count > 0 {
		c.mu.Lock()
		c.inbound.feed(buffer[:count])
		c.mu.Unlock()
	}
	return count, err
}

func (c *wireConn) Write(buffer []byte) (int, error) {
	count, err := c.Conn.Write(buffer)
	if count > 0 {
		c.mu.Lock()
		c.sent.feed(buffer[:count])
		c.mu.Unlock()
	}
	return count, err
}

func (c *wireConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.closed != nil {
			c.closed()
		}
	})
	return err
}

// sentAlert reports a plaintext alert this side sent.
func (c *wireConn) sentAlert() (int, bool) {
	if c == nil {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent.code, c.sent.seenAlert
}

// alertAnsweredHello reports whether the peer's first record was an alert, that
// is, a direct response to the client hello.
func (c *wireConn) alertAnsweredHello() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inbound.firstAlert
}
