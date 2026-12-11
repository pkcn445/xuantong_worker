package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"xuantong/tcpproto"
)

// idleListener 是一台带空闲超时的假监听器：模拟真实监听器的会话读超时
// （在线窗口 + 宽限），超时未收到任何帧就断开连接。
//
// 它复现的是线上真实发生过的故障：任务执行期间链路上一个帧都没有，
// 监听器先一步断链，结果写不回去，任务永远停在「执行中」。
type idleListener struct {
	ln          net.Listener
	idleTimeout time.Duration
	psk         []byte

	results chan tcpproto.Result
	// polls 统计收到的 POLL 帧数（心跳次数）。
	polls chan time.Time
}

func startIdleListener(t *testing.T, idle time.Duration) *idleListener {
	t.Helper()
	psk, err := tcpproto.ParsePSK(testPSKHex)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	il := &idleListener{
		ln: ln, idleTimeout: idle, psk: psk,
		results: make(chan tcpproto.Result, 4),
		polls:   make(chan time.Time, 64),
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go il.serve(conn)
		}
	}()
	return il
}

func (il *idleListener) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	typ, payload, err := tcpproto.ReadPlainFrame(conn)
	if err != nil || typ != tcpproto.FrameHello {
		return
	}
	hello, err := tcpproto.ParseHello(il.psk, payload)
	if err != nil {
		return
	}
	ack, _ := tcpproto.NewHelloAck("idle-session", time.Now())
	body, _ := ack.Encode(il.psk, hello.NonceC)
	if err := tcpproto.WritePlainFrame(conn, tcpproto.FrameHelloAck, body); err != nil {
		return
	}
	sess, err := tcpproto.NewSessionKeys(il.psk, hello.NonceC, ack.NonceS, tcpproto.SideListener)
	if err != nil {
		return
	}

	task := &tcpproto.Task{
		ID: "t-long", Type: tcpproto.TaskCommand, Token: 11,
		Content: []byte(longTaskCommand),
	}
	delivered := false
	for {
		// 空闲超时：这段时间里没有收到任何帧就断链（与真实监听器同口径）。
		if err := conn.SetReadDeadline(time.Now().Add(il.idleTimeout)); err != nil {
			return
		}
		typ, body, err := sess.Read(conn, false)
		if err != nil {
			return
		}
		switch typ {
		case tcpproto.FramePoll:
			il.polls <- time.Now()
			reply := tcpproto.PollAck{}
			if !delivered {
				reply.Task = task
				delivered = true
			}
			encoded, err := reply.Encode()
			if err != nil {
				return
			}
			if err := sess.Write(conn, tcpproto.FramePollAck, encoded); err != nil {
				return
			}
		case tcpproto.FrameResult:
			res, err := tcpproto.DecodeResult(body)
			if err != nil {
				return
			}
			il.results <- res
			rac, _ := tcpproto.ResultAck{TaskID: res.TaskID, Token: res.Token}.Encode()
			if err := sess.Write(conn, tcpproto.FrameResultAck, rac); err != nil {
				return
			}
		default:
			return
		}
	}
}

// longTaskCommand 是一条执行时间超过空闲超时的命令（跨平台）。
const longTaskCommand = "sleep 3"

// TestLongTaskKeepsSessionAliveAndReportsResult 是本次修复的核心回归测试：
//
// 任务执行时间（3 秒）**超过**监听器的空闲超时（1.5 秒）时，
//
//  1. 链路上必须有心跳帧（POLL），否则监听器会断链；
//  2. 任务结果必须能原样报回（令牌与正文都要对）。
//
// 修复前：后门领到任务就同步执行完再继续轮询，执行期间零帧 →
// 监听器 90 秒读超时先断链 → 结果丢失、任务永远「执行中」。
func TestLongTaskKeepsSessionAliveAndReportsResult(t *testing.T) {
	il := startIdleListener(t, 1500*time.Millisecond)
	b := newTestBeaconFor(t, il.ln.Addr().String())

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.runSession(ctx, true) }()

	select {
	case res := <-il.results:
		if res.Token != 11 {
			t.Fatalf("令牌不符：%d", res.Token)
		}
		if res.TaskID != "t-long" {
			t.Fatalf("任务标识不符：%q", res.TaskID)
		}
		if !strings.Contains(string(res.Output), "exit code") {
			t.Fatalf("结果正文不符：%q", res.Output)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("长任务的结果没有报回来（会话很可能被空闲超时拆掉了）")
	}

	// 心跳：执行期间至少还收到过一次 POLL。
	select {
	case <-il.polls:
	case <-time.After(2 * time.Second):
		t.Fatal("没有收到心跳帧")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("会话不应报错：%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("会话没有正常结束")
	}
}

// TestExecutorKeepsResultWhenQueueOverflows 确认结果队列溢出时补发丢失回执，
// 而不是让任务永远停在「执行中」。
func TestExecutorKeepsResultWhenQueueOverflows(t *testing.T) {
	b := &beacon{}
	e := newExecutor(b)
	for i := 0; i < resultQueueMax+5; i++ {
		e.push(pendingResult{
			res:      tcpproto.Result{TaskID: "t", Token: int64(i)},
			taskType: tcpproto.TaskCommand,
		})
	}
	// 丢失回执必须先于真实结果被取出，且带的是被丢弃那条的令牌。
	pr, ok := e.take()
	if !ok {
		t.Fatal("应当取到丢失回执")
	}
	if !strings.Contains(string(pr.res.Output), "结果丢失") {
		t.Fatalf("丢失回执正文不符：%q", pr.res.Output)
	}
	if pr.res.Token != 0 {
		t.Fatalf("丢失回执应当带最老那条的令牌，实际 %d", pr.res.Token)
	}
	if pr.res.Status != tcpproto.StatusError {
		t.Fatalf("丢失回执状态应为错误，实际 %d", pr.res.Status)
	}
}
