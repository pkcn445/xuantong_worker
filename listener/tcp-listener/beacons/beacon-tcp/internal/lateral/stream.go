package lateral

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	initialWindow = 256 << 10
	windowUpdate  = 16 << 10
	maxChunk      = 32 << 10
)

// Stream 是链路中的一条双向字节流，实现 net.Conn。
type Stream struct {
	link    *Link
	id      uint32
	purpose uint8

	in      chan []byte
	readBuf []byte
	readMu  sync.Mutex

	stateMu     sync.Mutex
	remoteFin   bool
	localClosed bool
	remoteErr   error
	closeCh     chan struct{}
	finCh       chan struct{}
	closeOnce   sync.Once
	finOnce     sync.Once

	sendWindow int64
	winCh      chan struct{}

	consumed int

	deadlineMu sync.Mutex
	readDL     time.Time
	writeDL    time.Time
}

func newStream(l *Link, id uint32, purpose uint8) *Stream {
	return &Stream{
		link:       l,
		id:         id,
		purpose:    purpose,
		in:         make(chan []byte, 4),
		closeCh:    make(chan struct{}),
		finCh:      make(chan struct{}),
		sendWindow: initialWindow,
		winCh:      make(chan struct{}, 1),
	}
}

// ID 返回 stream id。
func (s *Stream) ID() uint32 { return s.id }

// Purpose 返回 stream 用途。
func (s *Stream) Purpose() uint8 { return s.purpose }

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.readMu.Lock()
		if len(s.readBuf) > 0 {
			n := copy(p, s.readBuf)
			s.readBuf = s.readBuf[n:]
			s.readMu.Unlock()
			s.consumed += n
			s.maybeWindow()
			return n, nil
		}
		s.readMu.Unlock()

		timer, timeout := s.deadlineTimer(true)
		select {
		case b := <-s.in:
			if timeout != nil {
				timer.Stop()
			}
			s.readMu.Lock()
			s.readBuf = b
			s.readMu.Unlock()
		case <-s.finCh:
			if timeout != nil {
				timer.Stop()
			}
			// fin 到达时可能还有已入队的数据：先非阻塞取一条再判 EOF。
			select {
			case b := <-s.in:
				s.readMu.Lock()
				s.readBuf = b
				s.readMu.Unlock()
			default:
				return 0, s.remoteError()
			}
		case <-s.closeCh:
			if timeout != nil {
				timer.Stop()
			}
			return 0, s.remoteError()
		case <-timeout:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for len(p) > 0 {
		if s.isClosed() {
			return written, errors.New("stream 已关闭")
		}
		n := len(p)
		if n > maxChunk {
			n = maxChunk
		}
		if err := s.takeWindow(n); err != nil {
			return written, err
		}
		if err := s.link.sendFrame(frameData, 0, s.id, p[:n]); err != nil {
			s.fail(err)
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// Close 发送 CLOSE 并释放 stream。
func (s *Stream) Close() error {
	s.stateMu.Lock()
	if s.localClosed {
		s.stateMu.Unlock()
		return nil
	}
	s.localClosed = true
	s.stateMu.Unlock()
	_ = s.link.sendFrame(frameClose, 0, s.id, closePayload(CodeOK, "closed"))
	s.closeOnce.Do(func() { close(s.closeCh) })
	s.link.removeStream(s.id)
	return nil
}

// CloseWrite 半关闭发送方向（FIN）。
func (s *Stream) CloseWrite() error {
	s.stateMu.Lock()
	if s.localClosed {
		s.stateMu.Unlock()
		return nil
	}
	s.localClosed = true
	s.stateMu.Unlock()
	return s.link.sendFrame(frameData, 1, s.id, nil) // flags bit0 = FIN
}

func (s *Stream) LocalAddr() net.Addr  { return s.link.localAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.link.remoteAddr() }

func (s *Stream) SetDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	s.readDL, s.writeDL = t, t
	s.deadlineMu.Unlock()
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	s.readDL = t
	s.deadlineMu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	s.writeDL = t
	s.deadlineMu.Unlock()
	return nil
}

func (s *Stream) isClosed() bool {
	select {
	case <-s.closeCh:
		return true
	default:
		return false
	}
}

func (s *Stream) deadlineTimer(read bool) (*time.Timer, <-chan time.Time) {
	s.deadlineMu.Lock()
	dl := s.writeDL
	if read {
		dl = s.readDL
	}
	s.deadlineMu.Unlock()
	if dl.IsZero() {
		return nil, nil
	}
	d := time.Until(dl)
	if d <= 0 {
		t := time.NewTimer(0)
		return t, t.C
	}
	t := time.NewTimer(d)
	return t, t.C
}

func (s *Stream) takeWindow(n int) error {
	for {
		s.stateMu.Lock()
		if s.localClosed {
			s.stateMu.Unlock()
			return errors.New("stream 已关闭")
		}
		if s.sendWindow >= int64(n) {
			s.sendWindow -= int64(n)
			s.stateMu.Unlock()
			return nil
		}
		s.stateMu.Unlock()

		timer, timeout := s.deadlineTimer(false)
		select {
		case <-s.winCh:
			if timeout != nil {
				timer.Stop()
			}
		case <-s.closeCh:
			if timeout != nil {
				timer.Stop()
			}
			return errors.New("stream 已关闭")
		case <-timeout:
			return os.ErrDeadlineExceeded
		}
	}
}

func (s *Stream) addWindow(n int64) {
	if n <= 0 {
		return
	}
	s.stateMu.Lock()
	s.sendWindow += n
	s.stateMu.Unlock()
	select {
	case s.winCh <- struct{}{}:
	default:
	}
}

func (s *Stream) maybeWindow() {
	if s.consumed < windowUpdate {
		return
	}
	n := s.consumed
	s.consumed = 0
	_ = s.link.sendFrame(frameWindow, 0, s.id, be32(uint32(n)))
}

func (s *Stream) push(b []byte, fin bool) {
	if len(b) > 0 {
		select {
		case s.in <- append([]byte(nil), b...):
		case <-s.closeCh:
			return
		}
	}
	if fin {
		s.stateMu.Lock()
		s.remoteFin = true
		s.stateMu.Unlock()
		s.finOnce.Do(func() { close(s.finCh) })
	}
}

func (s *Stream) remoteClose(err error) {
	s.stateMu.Lock()
	if s.remoteErr == nil && err != nil {
		s.remoteErr = err
	}
	s.remoteFin = true
	s.stateMu.Unlock()
	s.finOnce.Do(func() { close(s.finCh) })
	s.closeOnce.Do(func() { close(s.closeCh) })
}

func (s *Stream) fail(err error) {
	s.remoteClose(err)
	s.link.removeStream(s.id)
}

func (s *Stream) remoteError() error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.remoteErr != nil {
		return s.remoteErr
	}
	if s.remoteFin {
		return io.EOF
	}
	return errors.New("stream 已关闭")
}

func closePayload(code uint16, reason string) []byte {
	b := make([]byte, 2+len(reason))
	b[0] = byte(code >> 8)
	b[1] = byte(code)
	copy(b[2:], reason)
	return b
}
