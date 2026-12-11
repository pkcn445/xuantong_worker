package tcpproto

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

// TestResultEncodeRejectsOversized 确认超帧上限的结果在编码阶段就被拒绝。
//
// 帧层（Seal）只报错不截断：结果一旦超限就发不出去，任务会永远停在
// 「执行中」。因此总量校验必须前移到 Encode。
func TestResultEncodeRejectsOversized(t *testing.T) {
	big := make([]byte, MaxPayload)
	res := Result{
		TaskID: "task-1",
		Token:  1,
		Output: big,
		Extras: map[string][]byte{"proc": big, "dir": big},
	}
	if _, err := res.Encode(); err == nil {
		t.Fatal("超限结果应当被拒绝")
	}
}

// TestResultEncodeAcceptsNormal 确认正常结果不受影响。
func TestResultEncodeAcceptsNormal(t *testing.T) {
	res := Result{
		TaskID: "task-1",
		Token:  42,
		Status: StatusOK,
		Output: []byte("dev-PC"),
	}
	body, err := res.Encode()
	if err != nil {
		t.Fatalf("正常结果不该被拒绝：%v", err)
	}
	got, err := DecodeResult(body)
	if err != nil {
		t.Fatalf("解码失败：%v", err)
	}
	if got.Token != 42 || string(got.Output) != "dev-PC" {
		t.Fatalf("往返不符：%+v", got)
	}
}

// TestFitToBudgetMakesResultEncodable 确认裁剪后结果一定能编码并可解码。
func TestFitToBudgetMakesResultEncodable(t *testing.T) {
	big := bytes.Repeat([]byte("A"), MaxPayload)
	res := Result{
		TaskID: "task-1",
		Token:  7,
		Output: big,
		Extras: map[string][]byte{"proc": big, "dir": big},
	}
	res.FitToBudget()
	body, err := res.Encode()
	if err != nil {
		t.Fatalf("裁剪后仍无法编码：%v", err)
	}
	if len(body) > MaxPayload {
		t.Fatalf("裁剪后仍超限：%d", len(body))
	}
	got, err := DecodeResult(body)
	if err != nil {
		t.Fatalf("裁剪后的结果无法解码：%v", err)
	}
	if got.Token != 7 {
		t.Fatalf("令牌被裁掉：%+v", got)
	}
	if !strings.Contains(string(got.Output), "已截断") {
		t.Fatalf("截断尾标缺失：%q", got.Output[:min(64, len(got.Output))])
	}
}

// TestSessionConcurrentWritesGetUniqueSeq 确认并发写不会复用发送序号。
//
// nonce = (方向, 序号)：序号重复就等于在同一把密钥下复用 GCM nonce，
// 那会泄漏明文异或关系并让伪造帧变得可行。
func TestSessionConcurrentWritesGetUniqueSeq(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, keySize)
	sess, err := NewSession(key, key, SideBeacon)
	if err != nil {
		t.Fatal(err)
	}
	const writers = 16
	const each = 8
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				if err := sess.Write(discardWriter{}, FramePoll, []byte("x")); err != nil {
					t.Errorf("写失败：%v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := sess.SendSeq(); got != 1+writers*each {
		t.Fatalf("发送序号不符：期望 %d，实际 %d", 1+writers*each, got)
	}
}

// discardWriter 丢弃写入内容，只用于并发写测试。
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
