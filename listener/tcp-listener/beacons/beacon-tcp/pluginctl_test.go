package main

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"xuantong/tcpproto"
)

// TestPluginRegistryNumbering 校验插件编号单调递增、从 1 起。
//
// 编号是操作员把 0xA8 结果（「（插件编号 #N）」）与 list 条目对上的唯一依据，
// 因此必须严格递增且不复用。
func TestPluginRegistryNumbering(t *testing.T) {
	r := newPluginRegistry()
	var ids []int64
	for i := 0; i < 5; i++ {
		e := r.Register("bof", "go", "task", int64(i), phaseEntry)
		ids = append(ids, e.ID)
	}
	for i := 1; i < len(ids); i++ {
		if ids[i] <= ids[i-1] {
			t.Fatalf("编号未严格递增：%v", ids)
		}
	}
	if ids[0] != 1 {
		t.Fatalf("首个编号应为 1，实得 %d", ids[0])
	}
}

// TestPluginRegistryListReflectsRunning 校验 list 只列运行中的插件。
//
// 插件结束时必须从 running 里注销（否则操作员会看到已经不存在的插件）。
func TestPluginRegistryListReflectsRunning(t *testing.T) {
	r := newPluginRegistry()
	e1 := r.Register("bof", "go", "t1", 1, phaseEntry)
	e2 := r.Register("pe", "go", "t2", 2, phaseEntry)
	if got := len(r.List()); got != 2 {
		t.Fatalf("应有 2 个运行中插件，实得 %d", got)
	}
	r.Finish(e1)
	list := r.List()
	if len(list) != 1 || list[0].ID != e2.ID {
		t.Fatalf("注销后应只剩 #%d，实得 %v", e2.ID, list)
	}
}

// TestPluginRegistryKillIdempotent 校验 kill 指向已结束编号时幂等。
//
// 规范 §3.5：kill 指向刚结束的编号 MUST 回报「无此插件或已结束」
// （幂等，MUST NOT 报错重试）。
func TestPluginRegistryKillIdempotent(t *testing.T) {
	r := newPluginRegistry()
	e := r.Register("bof", "go", "t1", 1, phaseEntry)
	r.Finish(e)
	// 已结束的编号归入「无此插件或已结束」——与从未存在过的编号同一句文案。
	if got := r.Kill(e.ID); got != killNotRunning {
		t.Fatalf("已结束的编号应归入 killNotRunning，实得 %v", got)
	}
	// 完全不存在的编号同样幂等。
	if got := r.Kill(999); got != killNotFound {
		t.Fatalf("不存在的编号应归入 killNotFound，实得 %v", got)
	}
}

// TestPluginRegistryKillInvokesAction 校验 kill 会调用登记的终止动作。
func TestPluginRegistryKillInvokesAction(t *testing.T) {
	r := newPluginRegistry()
	e := r.Register("bof", "go", "t1", 1, phaseEntry)
	var called atomic.Bool
	r.SetKill(e, func() bool {
		called.Store(true)
		return true
	})
	if got := r.Kill(e.ID); got != killSent {
		t.Fatalf("应发出终止信号，实得 %v", got)
	}
	if !called.Load() {
		t.Fatal("终止动作未被调用")
	}
}

// TestPluginRegistryKillWithoutAction 校验「运行中但无终止手段」如实返回。
//
// 规范 §3.5：Windows 异步回调阶段的 BOF 自建线程没有句柄可终止，
// beacon MUST NOT 声称已终止它们。
func TestPluginRegistryKillWithoutAction(t *testing.T) {
	r := newPluginRegistry()
	e := r.Register("bof", "go", "t1", 1, phaseAsync)
	if got := r.Kill(e.ID); got != killNotKillable {
		t.Fatalf("无终止手段时应归入 killNotKillable，实得 %v", got)
	}
}

// TestExecutePluginControlList 校验 list 的结果形状。
//
// 规范 §3.5：list 结果 MUST 为 JSON {"running":[...]}，无运行中插件时
// running 为空数组。
func TestExecutePluginControlList(t *testing.T) {
	b := newTestBeacon(t)
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xAB", Token: 1, Content: []byte("list")})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("list 应成功，实得状态 %d：%s", res.Status, res.Output)
	}
	var doc struct {
		Running []struct {
			ID          int64  `json:"id"`
			Kind        string `json:"kind"`
			Entry       string `json:"entry"`
			StartedAt   int64  `json:"started_at"`
			Phase       string `json:"phase"`
			OutputBytes int    `json:"output_bytes"`
		} `json:"running"`
	}
	if err := json.Unmarshal(res.Output, &doc); err != nil {
		t.Fatalf("list 结果必须是合法 JSON：%v（%s）", err, res.Output)
	}
	if len(doc.Running) != 0 {
		t.Fatalf("无运行中插件时 running 应为空数组，实得 %d 项", len(doc.Running))
	}
}

// TestExecutePluginControlListWithRunning 校验 list 报出运行中插件的字段。
func TestExecutePluginControlListWithRunning(t *testing.T) {
	b := newTestBeacon(t)
	e := b.plugins.Register("bof", "go", "t1", 1, phaseEntry)
	// 模拟插件已经产出了一点输出。
	b.plugins.SetOutput(e, &outputBuffer{buf: []byte("hello")})
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xAB", Token: 1, Content: []byte("list")})
	var doc struct {
		Running []struct {
			ID          int64  `json:"id"`
			Kind        string `json:"kind"`
			Entry       string `json:"entry"`
			Phase       string `json:"phase"`
			OutputBytes int    `json:"output_bytes"`
		} `json:"running"`
	}
	if err := json.Unmarshal(res.Output, &doc); err != nil {
		t.Fatalf("list 结果必须是合法 JSON：%v", err)
	}
	if len(doc.Running) != 1 {
		t.Fatalf("应有 1 个运行中插件，实得 %d", len(doc.Running))
	}
	it := doc.Running[0]
	if it.ID != e.ID || it.Kind != "bof" || it.Entry != "go" {
		t.Fatalf("条目字段不符：%+v", it)
	}
	if it.Phase != string(phaseEntry) {
		t.Fatalf("phase 应为 entry，实得 %q", it.Phase)
	}
	if it.OutputBytes != 5 {
		t.Fatalf("output_bytes 应为 5，实得 %d", it.OutputBytes)
	}
}

// TestExecutePluginControlKill 校验 kill 的三种文案。
func TestExecutePluginControlKill(t *testing.T) {
	b := newTestBeacon(t)

	// 1) 不存在的编号 → 「无此插件或已结束」。
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xAB", Token: 1, Content: []byte("kill|7")})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("kill 不存在的编号应回业务成功（幂等），实得 %d：%s", res.Status, res.Output)
	}
	if !strings.Contains(string(res.Output), "无此插件或已结束") {
		t.Fatalf("文案不符：%s", res.Output)
	}

	// 2) 运行中且有终止手段 → 「终止信号已发出」。
	e := b.plugins.Register("bof", "go", "t2", 2, phaseEntry)
	b.plugins.SetKill(e, func() bool { return true })
	res = b.execute(tcpproto.Task{ID: "t", Type: "0xAB", Token: 1, Content: []byte("kill|1")})
	if !strings.Contains(string(res.Output), "终止信号已发出") {
		t.Fatalf("文案不符：%s", res.Output)
	}
	if !strings.Contains(string(res.Output), "#1") {
		t.Fatalf("文案应含插件编号：%s", res.Output)
	}

	// 3) 运行中但无终止手段 → 如实说明无法终止（不得谎称已终止）。
	e2 := b.plugins.Register("bof", "go", "t3", 3, phaseAsync)
	res = b.execute(tcpproto.Task{ID: "t", Type: "0xAB", Token: 1, Content: []byte("kill|2")})
	if strings.Contains(string(res.Output), "终止信号已发出") {
		t.Fatalf("无终止手段时不得声称已终止：%s", res.Output)
	}
	if !strings.Contains(string(res.Output), "无法被终止") {
		t.Fatalf("文案应说明无法终止：%s", res.Output)
	}
	_ = e2
}

// TestExecutePluginControlBadContent 校验非法内容给出可读错误。
func TestExecutePluginControlBadContent(t *testing.T) {
	b := newTestBeacon(t)
	for _, content := range []string{"", "bogus", "kill", "kill|abc", "kill|0", "list|extra"} {
		res := b.execute(tcpproto.Task{ID: "t", Type: "0xAB", Token: 1, Content: []byte(content)})
		if res.Status == tcpproto.StatusOK {
			t.Fatalf("非法内容 %q 不应报成功：%s", content, res.Output)
		}
		if len(res.Output) == 0 {
			t.Fatalf("非法内容 %q 应给出可读原因", content)
		}
	}
}

// TestCapsDeclarePluginControl 校验后门声明 plugin_ctl_v1。
//
// 声明了就得有 0xAB 实现——master 按 caps 门控下发放行逻辑。
func TestCapsDeclarePluginControl(t *testing.T) {
	caps, err := tcpprotoCaps(&config{ListenerAddr: "127.0.0.1:1", PSK: testPSKHex})
	if err != nil {
		t.Fatalf("计算 caps 失败：%v", err)
	}
	if !strings.Contains(caps, "plugin_ctl_v1") {
		t.Fatalf("caps 必须声明 plugin_ctl_v1：%s", caps)
	}
}
