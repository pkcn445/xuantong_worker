package lateral

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func testConfig(role string) Config {
	cfg := DefaultConfig()
	cfg.LinkID = randHex(16)
	cfg.LinkKey = randHex(32)
	cfg.Transport = TransportTCP
	cfg.Direction = DirectionBind
	cfg.BeaconID = "00112233445566778899aabbccddeeff"
	cfg.ConnectTimeout = 3 * time.Second
	return cfg
}

// pair 建立一条 TCP 链路：返回客户端 Link 与服务端 Link。
func pair(t *testing.T, clientCfg, serverCfg Config) (*Link, *Link) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}()

	cConn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	a := <-ch
	if a.err != nil {
		t.Fatalf("accept: %v", a.err)
	}

	srvCh := make(chan struct {
		l   *Link
		err error
	}, 1)
	go func() {
		l, err := NewServer(a.conn, serverCfg)
		srvCh <- struct {
			l   *Link
			err error
		}{l, err}
	}()
	cli, err := NewClient(cConn, clientCfg)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	srvRes := <-srvCh
	if srvRes.err != nil {
		t.Fatalf("server handshake: %v", srvRes.err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srvRes.l.Close()
	})
	return cli, srvRes.l
}

func echoStream(t *testing.T, s *Stream) {
	t.Helper()
	go func() {
		defer func() { _ = s.CloseWrite() }()
		buf := make([]byte, 4096)
		for {
			n, err := s.Read(buf)
			if n > 0 {
				if _, werr := s.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
}

func TestPairEcho(t *testing.T) {
	cfg := testConfig("leaf")
	cli, srv := pair(t, cfg, cfg)

	cs, err := cli.OpenStream(PurposeControl, "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	ss, err := srv.AcceptStream()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if cs.ID() != 0 || ss.ID() != 0 {
		t.Fatalf("stream 0 id: %d/%d", cs.ID(), ss.ID())
	}
	echoStream(t, ss)

	msg := []byte("hello lateral")
	if _, err := cs.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cs, got); err != nil {
		t.Fatalf("read: %v (cli=%v srv=%v)", err, cli.Err(), srv.Err())
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}
}

func TestMultiStream(t *testing.T) {
	cfg := testConfig("leaf")
	cli, srv := pair(t, cfg, cfg)

	first, err := cli.OpenStream(PurposeControl, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.AcceptStream(); err != nil {
		t.Fatal(err)
	}
	second, err := cli.OpenStream(PurposeControl, "")
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := srv.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	if accepted.ID() == first.ID() {
		t.Fatalf("重复 stream id %d", accepted.ID())
	}
	echoStream(t, accepted)

	if _, err := second.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(second, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Fatalf("got %q", got)
	}
}

func TestWrongKeyFails(t *testing.T) {
	cfg := testConfig("leaf")
	bad := cfg
	bad.LinkKey = randHex(32)
	bad.ConnectTimeout = 500 * time.Millisecond

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = NewServer(c, bad)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(conn, cfg); err == nil {
		t.Fatal("错误密钥不应握手成功")
	}
}

func TestLargeWrite(t *testing.T) {
	cfg := testConfig("leaf")
	cfg.MaxFrameBytes = 64 << 10
	cli, srv := pair(t, cfg, cfg)
	cs, err := cli.OpenStream(PurposeControl, "")
	if err != nil {
		t.Fatal(err)
	}
	ss, err := srv.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	echoStream(t, ss)

	payload := bytes.Repeat([]byte("A"), 512<<10)
	go func() {
		_, _ = cs.Write(payload)
		_ = cs.CloseWrite()
	}()
	got, err := io.ReadAll(cs)
	if err != nil {
		t.Fatalf("read all: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("length %d != %d", len(got), len(payload))
	}
}
