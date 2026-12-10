package main

import (
	"testing"
	"time"
	"unicode/utf8"

	"xuantong/tcpproto"
)

// TestTaskRedeliveredAfterSessionLoss 确认断链后未回结果的任务会被重新派发。
//
// 断链瞬间还没回结果的任务，如果不就地重置，会永远停在「执行中」：
// 旧会话断开时 clearSession 已把会话摘掉，新连接进来时「旧会话」是 nil——
// 只按「旧会话是否存在」重置就会漏掉它们。任务卡死还会一直占着队列槽位
// （上限 50 条），攒满后 SendCommand 直接回「任务队列已满」。
func TestTaskRedeliveredAfterSessionLoss(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")

	taskID, err := led.enqueue("h1", "0xA1", []byte("hostname"), "admin")
	if err != nil {
		t.Fatalf("入队失败：%v", err)
	}
	// 后门领走任务（delivered=true），但还没回结果。
	if got := led.takeTask("h1"); got == nil || got.ID != taskID {
		t.Fatalf("任务应当被领走：%+v", got)
	}
	if got := led.takeTask("h1"); got != nil {
		t.Fatal("已领走的任务不该再派发一次")
	}

	// 会话断开：clearSession 把会话摘掉（此后 hs.session 是 nil）。
	led.clearSession("h1", "sess-h1")

	// 后门重连：新会话绑上。旧实现因为「旧会话是 nil」不会重置 delivered。
	onlineHost(t, led, "h1")

	got := led.takeTask("h1")
	if got == nil {
		t.Fatal("重连后任务应当被重新派发（否则永远卡在「执行中」）")
	}
	if got.ID != taskID {
		t.Fatalf("重新派发的任务标识不符：%s != %s", got.ID, taskID)
	}
}

// TestStuckTaskDoesNotFillQueue 确认卡死的任务最终能被救回来，不永久占队列槽位。
//
// 队列上限按「未回结果的任务数」计，所以卡死的任务确实会占槽位——但只要它
// 还能被重新派发并回结果，槽位就会释放。真正的故障是任务卡在 delivered
// 状态、再也不会被派发，槽位也就永远不释放。
func TestStuckTaskDoesNotFillQueue(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	for i := 0; i < maxQueuePerHost; i++ {
		if _, err := led.enqueue("h1", "0xA1", []byte("x"), "admin"); err != nil {
			t.Fatalf("第 %d 条入队失败：%v", i, err)
		}
	}
	if _, err := led.enqueue("h1", "0xA1", []byte("x"), "admin"); err == nil {
		t.Fatal("队列满时应当返回业务失败")
	}

	// 断链后重连：未回结果的任务重新可派发。
	led.clearSession("h1", "sess-h1")
	onlineHost(t, led, "h1")
	task := led.takeTask("h1")
	if task == nil {
		t.Fatal("重连后任务应当能重新被派发")
	}
	// 回结果 → 槽位释放 → 还能继续入队。
	led.writeResult("h1", tcpproto.Result{
		TaskID: task.ID, Token: task.Token, Status: tcpproto.StatusOK, Output: []byte("ok"),
	})
	if _, err := led.enqueue("h1", "0xA1", []byte("x"), "admin"); err != nil {
		t.Fatalf("任务回结果后应当还能入队：%v", err)
	}
}

// TestProcessSnapshotNormalizedToUTF8 确认进程快照进 proto 前先归一成合法 UTF-8。
//
// proto 的 string 字段不允许非法 UTF-8：一个坏字节就会让 ListHosts /
// GetHostInfo 整个序列化失败，master 那边表现为「节点故障」——一次坏快照
// 就能把活节点标成死的。
func TestProcessSnapshotNormalizedToUTF8(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")

	// 中文 Windows 的进程名是 GBK：这段字节序列不是合法 UTF-8。
	gbk := []byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xCE, 0xA2, 0xC8, 0xED, '"', '}'}
	if utf8.Valid(gbk) {
		t.Skip("测试样本意外是合法 UTF-8")
	}
	led.writeResult("h1", tcpproto.Result{
		Token:  1,
		Extras: map[string][]byte{tcpproto.ExtraProcess: gbk},
	})

	host, ok := led.getHost("h1")
	if !ok {
		t.Fatal("主机不存在")
	}
	if !utf8.ValidString(host.GetProcessJson()) {
		t.Fatalf("进程快照不是合法 UTF-8：%q", host.GetProcessJson())
	}
}

// TestResultOutputNormalizedToUTF8 确认任务结果正文同样先归一。
func TestResultOutputNormalizedToUTF8(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	id, err := led.enqueue("h1", "0xA1", []byte("whoami"), "admin")
	if err != nil {
		t.Fatalf("入队失败：%v", err)
	}
	task := led.takeTask("h1")
	if task == nil {
		t.Fatal("任务没有被领走")
	}
	led.writeResult("h1", tcpproto.Result{
		TaskID: id,
		Token:  task.Token,
		Output: []byte{0xD6, 0xD0, 0xCE, 0xC4}, // 「中文」的 GBK 字节
	})
	items, ok := led.results(taskQuery{hostID: "h1"})
	if !ok || len(items) != 1 {
		t.Fatalf("结果查询不符：%+v", items)
	}
	if !utf8.ValidString(items[0].GetResult()) {
		t.Fatalf("结果正文不是合法 UTF-8：%q", items[0].GetResult())
	}
}

// TestSessionOnlineWindowScalesWithSleep 确认在线窗口随心跳间隔放大。
//
// 窗口 = max(3×sleep, 60s)。后门把心跳调大（0x002）时窗口要跟着涨，
// 否则主机会被误判离线。
func TestSessionOnlineWindowScalesWithSleep(t *testing.T) {
	s := &session{sleepSeconds: 5}
	if got := s.window(); got != minOnlineWindow {
		t.Fatalf("心跳 5 秒时的窗口应为 %v，实际 %v", minOnlineWindow, got)
	}
	s.sleepSeconds = 120
	if got := s.window(); got != 360*time.Second {
		t.Fatalf("心跳 120 秒时的窗口应为 6m，实际 %v", got)
	}
}
