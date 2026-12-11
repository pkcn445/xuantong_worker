package lateral

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// echoPipe 返回一个「回显」连接：处理器把它交给链路后，写入的字节会被原样
// 读回，用来断言 OPEN(connect)/OPEN(relay) 的双向搬运确实生效。
func echoPipe(t *testing.T) net.Conn {
	t.Helper()
	pr, pw := net.Pipe()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				if _, werr := pr.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = pr.Close() })
	return pw
}

// assertOpenErr 断言 OpenStream 以指定业务码被拒绝，并返回可读原因。
func assertOpenErr(t *testing.T, err error, wantCode uint16) string {
	t.Helper()
	if err == nil {
		t.Fatalf("期望 OPEN 被拒绝，实际成功")
	}
	var lce *LinkClosedError
	if !errors.As(err, &lce) {
		t.Fatalf("拒绝应为 *LinkClosedError，实际 %T：%v", err, err)
	}
	if lce.Code != wantCode {
		t.Fatalf("错误码 = %d，期望 %d（%v）", lce.Code, wantCode, err)
	}
	return lce.Reason
}

// TestConnectHandlerPumpsBytes 断言 OPEN(connect) 交给处理器、OPEN_OK 后
// 双向字节在 stream 与处理器连接之间搬运。
func TestConnectHandlerPumpsBytes(t *testing.T) {
	cfg := testConfig("leaf")
	cli, srv := pair(t, cfg, cfg)

	var mu sync.Mutex
	var gotTarget string
	conn := echoPipe(t)
	srv.SetConnectHandler(func(target string) (io.ReadWriteCloser, error) {
		mu.Lock()
		gotTarget = target
		mu.Unlock()
		return conn, nil
	})

	s, err := cli.OpenStream(PurposeConnect, "10.1.2.3:9000")
	if err != nil {
		t.Fatalf("OPEN(connect) 失败：%v", err)
	}
	mu.Lock()
	target := gotTarget
	mu.Unlock()
	if target != "10.1.2.3:9000" {
		t.Fatalf("处理器收到的 target = %q", target)
	}

	if _, err := s.Write([]byte("ping-through-relay")); err != nil {
		t.Fatalf("写 stream：%v", err)
	}
	got := make([]byte, len("ping-through-relay"))
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatalf("读回显：%v（cli=%v srv=%v）", err, cli.Err(), srv.Err())
	}
	if string(got) != "ping-through-relay" {
		t.Fatalf("回显不匹配：%q", got)
	}
}

// TestConnectHandlerUnsetRejected 断言未设置处理器时 OPEN(connect) 回
// OPEN_ERR(CodeTargetDenied)，而不是协议错误（链路继续可用）。
func TestConnectHandlerUnsetRejected(t *testing.T) {
	cfg := testConfig("leaf")
	cli, _ := pair(t, cfg, cfg)

	_, err := cli.OpenStream(PurposeConnect, "10.1.2.3:9000")
	reason := assertOpenErr(t, err, CodeTargetDenied)
	if !strings.Contains(reason, "中转") {
		t.Fatalf("拒绝原因应可读，实际 %q", reason)
	}

	// 被拒绝只影响该 stream：控制面 stream 仍可正常打开。
	if _, err := cli.OpenStream(PurposeControl, ""); err != nil {
		t.Fatalf("拒绝 connect 后链路应仍可用：%v", err)
	}
}

// TestConnectHandlerErrorRejected 断言处理器返回错误时回 OPEN_ERR，
// 原因原样回给发起方（便于任务回报失败原因）。
func TestConnectHandlerErrorRejected(t *testing.T) {
	cfg := testConfig("leaf")
	cli, srv := pair(t, cfg, cfg)
	srv.SetConnectHandler(func(target string) (io.ReadWriteCloser, error) {
		return nil, fmt.Errorf("目标不在白名单：%s", target)
	})

	_, err := cli.OpenStream(PurposeConnect, "10.9.9.9:445")
	reason := assertOpenErr(t, err, CodeTargetDenied)
	if !strings.Contains(reason, "白名单") || !strings.Contains(reason, "10.9.9.9:445") {
		t.Fatalf("拒绝原因不对：%q", reason)
	}
}

// TestConnectHandlerNilReturnRejected 断言处理器返回 (nil, nil) 也按拒绝处理。
func TestConnectHandlerNilReturnRejected(t *testing.T) {
	cfg := testConfig("leaf")
	cli, srv := pair(t, cfg, cfg)
	srv.SetConnectHandler(func(string) (io.ReadWriteCloser, error) { return nil, nil })

	_, err := cli.OpenStream(PurposeConnect, "10.9.9.9:445")
	assertOpenErr(t, err, CodeTargetDenied)
}

// TestOpenOKWaitsForHandler 断言 OPEN_OK 在处理器返回之后才发送：
// 处理器未返回期间发起方必须仍在等待。
func TestOpenOKWaitsForHandler(t *testing.T) {
	cfg := testConfig("leaf")
	cfg.ConnectTimeout = 5 * time.Second
	cli, srv := pair(t, cfg, cfg)

	release := make(chan struct{})
	conn := echoPipe(t)
	srv.SetConnectHandler(func(string) (io.ReadWriteCloser, error) {
		<-release
		return conn, nil
	})

	type result struct {
		stream *Stream
		err    error
	}
	resCh := make(chan result, 1)
	go func() {
		s, err := cli.OpenStream(PurposeConnect, "10.0.0.1:1")
		resCh <- result{s, err}
	}()

	select {
	case r := <-resCh:
		t.Fatalf("处理器返回前不应收到 OPEN_OK：stream=%v err=%v", r.stream, r.err)
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case r := <-resCh:
		if r.err != nil {
			t.Fatalf("处理器返回后应成功打开：%v", r.err)
		}
		_ = r.stream.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("处理器返回后未收到 OPEN_OK")
	}
}

// TestRelayHandlerPumpsBytes 断言 OPEN(relay) 交给 relay 处理器，
// 收到的 target 是子链路 link_id，且双向字节被搬运。
func TestRelayHandlerPumpsBytes(t *testing.T) {
	cfg := testConfig("leaf")
	cli, srv := pair(t, cfg, cfg)

	childLinkID := strings.Repeat("ab", 16)
	var mu sync.Mutex
	var gotLinkID string
	conn := echoPipe(t)
	srv.SetRelayHandler(func(linkID string) (io.ReadWriteCloser, error) {
		mu.Lock()
		gotLinkID = linkID
		mu.Unlock()
		return conn, nil
	})

	s, err := cli.OpenStream(PurposeRelay, childLinkID)
	if err != nil {
		t.Fatalf("OPEN(relay) 失败：%v", err)
	}
	mu.Lock()
	got := gotLinkID
	mu.Unlock()
	if got != childLinkID {
		t.Fatalf("relay 处理器收到的 link_id = %q，期望 %q", got, childLinkID)
	}

	if _, err := s.Write([]byte("child-link-bytes")); err != nil {
		t.Fatalf("写中继 stream：%v", err)
	}
	gotBytes := make([]byte, len("child-link-bytes"))
	if _, err := io.ReadFull(s, gotBytes); err != nil {
		t.Fatalf("读中继回显：%v", err)
	}
	if string(gotBytes) != "child-link-bytes" {
		t.Fatalf("回显不匹配：%q", gotBytes)
	}
}

// TestRelayHandlerUnsetRejected 断言未设置 relay 处理器时 OPEN(relay)
// 回 OPEN_ERR(CodeTargetDenied)。
func TestRelayHandlerUnsetRejected(t *testing.T) {
	cfg := testConfig("leaf")
	cli, _ := pair(t, cfg, cfg)
	_, err := cli.OpenStream(PurposeRelay, strings.Repeat("cd", 16))
	reason := assertOpenErr(t, err, CodeTargetDenied)
	if !strings.Contains(reason, "中继") {
		t.Fatalf("拒绝原因应说明未启用中继：%q", reason)
	}
}

// TestConnectAndRelayHandlersAreSeparate 断言两类处理器互不串用：
// 只设置 relay 处理器时 OPEN(connect) 仍被拒绝。
func TestConnectAndRelayHandlersAreSeparate(t *testing.T) {
	cfg := testConfig("leaf")
	cli, srv := pair(t, cfg, cfg)
	conn := echoPipe(t)
	srv.SetRelayHandler(func(string) (io.ReadWriteCloser, error) { return conn, nil })

	_, err := cli.OpenStream(PurposeConnect, "10.0.0.1:445")
	assertOpenErr(t, err, CodeTargetDenied)
}
