package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xuantong/tcpproto"
)

// wmicAvailable 判断当前环境能否采集 Windows 进程快照。
//
// 后门的 Windows 进程快照用 wmic 采集（与平台内置实现同一取舍，见交付说明 §8.2）；
// Windows 11 已默认移除 wmic，这类开发机上进程快照路径不可测——按「环境依赖缺失」
// 跳过，而不是误报产品失败。非 Windows 平台走 /proc，不受影响。
func wmicAvailable() bool {
	if runtime.GOOS != "windows" {
		return true
	}
	_, err := exec.LookPath("wmic")
	return err == nil
}

// requireWMIC 在 wmic 缺失时跳过依赖它的用例。
func requireWMIC(t *testing.T) {
	t.Helper()
	if !wmicAvailable() {
		t.Skip("当前 Windows 未安装 wmic（Win11 默认移除），跳过进程快照用例")
	}
}

// newTestBeacon 造一个不联网的 beacon（只测任务执行）。
func newTestBeacon(t *testing.T) *beacon {
	t.Helper()
	b, err := newBeacon(&config{ListenerAddr: "127.0.0.1:1", PSK: testPSKHex, SleepSeconds: 5, JitterPercent: 0})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestExecuteUnsupported 校未知任务类型如实回报「不支持该功能」。
func TestExecuteUnsupported(t *testing.T) {
	b := newTestBeacon(t)
	res := b.execute(tcpproto.Task{ID: "t1", Type: "0xB9", Token: 42, Content: []byte("steal|4")})
	if res.Status != tcpproto.StatusUnsupported || string(res.Output) != tcpproto.UnsupportedNotice {
		t.Fatalf("未知类型回报不符：%+v", res)
	}
	if res.Token != 42 || res.TaskID != "t1" {
		t.Fatalf("结果必须原样回带令牌：%+v", res)
	}
}

// TestExecuteSetSleep 校 0x002 修改心跳并回带新值。
func TestExecuteSetSleep(t *testing.T) {
	b := newTestBeacon(t)
	res := b.execute(tcpproto.Task{ID: "t", Type: "0x002", Content: []byte("30")})
	if res.Status != tcpproto.StatusOK || b.sleepSeconds() != 30 || res.Sleep != 30 {
		t.Fatalf("0x002 执行不符：%+v sleep=%d", res, b.sleepSeconds())
	}
	res = b.execute(tcpproto.Task{ID: "t", Type: "0x002", Content: []byte("0")})
	if res.Status != tcpproto.StatusError || b.sleepSeconds() != 30 {
		t.Fatalf("非法 sleep 应当失败且不改值：%+v", res)
	}
}

// TestExecuteShell 校 0xA1：回显输出与退出码。
func TestExecuteShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("测试脚本按 POSIX shell 写")
	}
	b := newTestBeacon(t)
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xA1", Content: []byte(`echo hello; echo err 1>&2`)})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("命令应当成功：%+v", res)
	}
	out := string(res.Output)
	if !strings.Contains(out, "hello") || !strings.Contains(out, "err") || !strings.Contains(out, "[exit code: 0]") {
		t.Fatalf("输出不符：%q", out)
	}

	res = b.execute(tcpproto.Task{ID: "t", Type: "0xA1", Content: []byte(`exit 3`)})
	if res.Status != tcpproto.StatusOK || !strings.Contains(string(res.Output), "[exit code: 3]") {
		t.Fatalf("非零退出码应如实回报：%+v", res)
	}

	if res := b.execute(tcpproto.Task{ID: "t", Type: "0xA1", Content: []byte("   ")}); res.Status != tcpproto.StatusError {
		t.Fatalf("空命令应当失败：%+v", res)
	}
}

// TestExecuteDirAndProcess 校 0xA4 / 0xA2 的带外数据形状。
func TestExecuteDirAndProcess(t *testing.T) {
	b := newTestBeacon(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xA4", Content: []byte(dir)})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("0xA4 失败：%+v", res)
	}
	listing, err := tcpproto.DecodeDir(res.Extras[tcpproto.ExtraDir])
	if err != nil || listing.Path != dir || len(listing.Entries) != 1 {
		t.Fatalf("目录清单不符：%+v %v", listing, err)
	}
	if listing.Entries[0][0] != "a.txt" || listing.Entries[0][1] != "5" {
		t.Fatalf("目录条目不符：%+v", listing.Entries[0])
	}
	// 结果文案对齐内置实现；清单只在带外缓存里（master 读 GetFileDir）。
	if strings.TrimSpace(string(res.Output)) != "读取成功！" {
		t.Fatalf("0xA4 结果文案不符：%q", res.Output)
	}

	res = b.execute(tcpproto.Task{ID: "t", Type: "0xA4", Content: []byte("")})
	if res.Status != tcpproto.StatusError {
		t.Fatalf("空路径应当失败：%+v", res)
	}

	res = b.execute(tcpproto.Task{ID: "t", Type: "0xA2"})
	if !wmicAvailable() {
		t.Log("当前 Windows 未安装 wmic（Win11 默认移除），跳过 0xA2 进程快照断言")
		return
	}
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("0xA2 失败：%+v", res)
	}
	var snap map[string]any
	if err := json.Unmarshal(res.Extras[tcpproto.ExtraProcess], &snap); err != nil {
		t.Fatalf("进程快照不是合法 JSON：%v", err)
	}
	if snap["version"] != float64(2) {
		t.Fatalf("进程快照必须是 v2：%v", snap["version"])
	}
	if _, ok := snap["entries"]; !ok {
		t.Fatalf("进程快照缺 entries：%v", snap)
	}
}

// TestExecuteFileOps 校 0xB1 建目录、0xB0 重命名、0xA7 删文件、0xA9 压缩。
func TestExecuteFileOps(t *testing.T) {
	b := newTestBeacon(t)
	root := t.TempDir()
	sub := filepath.Join(root, "sub")

	res := b.execute(tcpproto.Task{ID: "t", Type: "0xB1", Content: []byte(sub)})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("0xB1 失败：%+v", res)
	}
	if info, err := os.Stat(sub); err != nil || !info.IsDir() {
		t.Fatalf("目录未创建：%v", err)
	}

	src := filepath.Join(sub, "a.txt")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(sub, "b.txt")
	res = b.execute(tcpproto.Task{ID: "t", Type: "0xB0", Content: []byte(src + "," + dst)})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("0xB0 失败：%+v", res)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("重命名未生效：%v", err)
	}

	zipPath := filepath.Join(root, "out.zip")
	res = b.execute(tcpproto.Task{ID: "t", Type: "0xA9", Content: []byte(sub + "," + zipPath)})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("0xA9 失败：%+v", res)
	}
	if info, err := os.Stat(zipPath); err != nil || info.Size() == 0 {
		t.Fatalf("压缩包未生成：%v", err)
	}

	res = b.execute(tcpproto.Task{ID: "t", Type: "0xA7", Content: []byte(dst)})
	if res.Status != tcpproto.StatusOK {
		t.Fatalf("0xA7 失败：%+v", res)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("文件未删除：%v", err)
	}

	res = b.execute(tcpproto.Task{ID: "t", Type: "0xA7", Content: []byte(filepath.Join(root, "missing"))})
	if res.Status != tcpproto.StatusError {
		t.Fatalf("删除不存在文件应当失败：%+v", res)
	}
}

// TestExecuteProgram 校 0xB2 直接执行程序。
func TestExecuteProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("测试用 /bin/echo")
	}
	b := newTestBeacon(t)
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xB2", Content: []byte("/bin/echo|hi there")})
	if res.Status != tcpproto.StatusOK || !strings.Contains(string(res.Output), "hi there") {
		t.Fatalf("0xB2 执行不符：%+v", res)
	}
	res = b.execute(tcpproto.Task{ID: "t", Type: "0xB2", Content: []byte("/bin/echo")})
	if res.Status != tcpproto.StatusError {
		t.Fatalf("缺参数应当失败：%+v", res)
	}
}

// TestExecuteExitTask 校 0x001 回执文案（进程退出由上层循环负责）。
func TestExecuteExitTask(t *testing.T) {
	b := newTestBeacon(t)
	res := b.execute(tcpproto.Task{ID: "t", Type: "0x001"})
	if res.Status != tcpproto.StatusOK || res.Output == nil {
		t.Fatalf("0x001 应当回执：%+v", res)
	}
}

// TestProcSnapshotShape 校进程快照的 JSON 字段名与 beaconsdk.ProcListV2 一致。
func TestProcSnapshotShape(t *testing.T) {
	requireWMIC(t)
	raw, count, err := procListSnapshot()
	if err != nil {
		t.Fatalf("采集进程失败：%v", err)
	}
	if count == 0 {
		t.Fatal("进程快照不应为空")
	}
	var snap procListV2
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Version != 2 || snap.GeneratedAt == 0 || snap.Total == 0 || len(snap.Entries) == 0 {
		t.Fatalf("快照字段不符：%+v", snap)
	}
	// 至少有一条记录带 PID 与名称（自身进程一定在列表里）。
	found := false
	for _, e := range snap.Entries {
		if e.PID > 0 && e.Name != "" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("快照里没有有效的进程条目")
	}
}
