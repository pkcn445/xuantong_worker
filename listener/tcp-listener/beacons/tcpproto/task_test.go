package tcpproto

import (
	"strings"
	"testing"
)

// TestTaskParsers 覆盖各任务内容的段数语义（与 beaconsdk 的同名解析器对齐）。
func TestTaskParsers(t *testing.T) {
	d, err := ParseDeliver("10.0.0.1:8000|cred|a.exe|C:\\Temp|带管道")
	if err != nil || d.Server != "10.0.0.1:8000" || d.Credential != "cred" || d.Filename != "a.exe" || d.TargetDir != "C:\\Temp|带管道" {
		t.Fatalf("0xA5 解析不符：%+v %v", d, err)
	}
	if _, err := ParseDeliver("only|two"); err == nil {
		t.Fatal("0xA5 段数不足应当报错")
	}

	e, err := ParseExfil("10.0.0.1:8000|cred|/etc/passwd|多余")
	if err != nil || e.TargetPath != "/etc/passwd|多余" {
		t.Fatalf("0xA6 解析不符：%+v %v", e, err)
	}
	if _, err := ParseExfil("a|b"); err == nil {
		t.Fatal("0xA6 段数不足应当报错")
	}

	pl, err := ParsePluginLoad("srv|cred|bof|go|QUJD|REVG==")
	if err != nil || pl.Params != "QUJD|REVG==" {
		t.Fatalf("0xA8 解析不符（参数段必须保留管道符）：%+v %v", pl, err)
	}
	if _, err := ParsePluginLoad("srv|cred|bof|go"); err == nil {
		t.Fatal("0xA8 段数不足应当报错")
	}

	pf, err := ParsePayloadFetch("srv|/pull|cred|4242|abc")
	if err != nil || pf.PID != "4242" || pf.SHA256 != "abc" {
		t.Fatalf("0xA3/0xB4 解析不符：%+v %v", pf, err)
	}
	if pid, err := pf.PIDInt(); err != nil || pid != 4242 {
		t.Fatalf("PIDInt 不符：%d %v", pid, err)
	}
	if _, err := (PayloadFetch{PID: "0"}).PIDInt(); err == nil {
		t.Fatal("PID 0 应当被拒绝")
	}

	ef, err := ParseExecFile("C:\\a.exe|arg1 arg2")
	if err != nil || ef.Args != "arg1 arg2" {
		t.Fatalf("0xB2 解析不符：%+v %v", ef, err)
	}
	if _, err := ParseExecFile("noargs"); err == nil {
		t.Fatal("0xB2 段数不足应当报错")
	}

	c, err := ParseCompress("/tmp/a,/tmp/a.zip")
	if err != nil || c.NewName != "/tmp/a.zip" {
		t.Fatalf("0xA9 解析不符：%+v %v", c, err)
	}
	r, err := ParseRename("/tmp/a,/tmp/b")
	if err != nil || r.NewPath != "/tmp/b" {
		t.Fatalf("0xB0 解析不符：%+v %v", r, err)
	}

	if v, err := SleepSeconds(" 7 "); err != nil || v != 7 {
		t.Fatalf("0x002 解析不符：%d %v", v, err)
	}
	if _, err := SleepSeconds("0"); err == nil {
		t.Fatal("sleep 0 应当被拒绝")
	}
	if v, err := PID("4242"); err != nil || v != 4242 {
		t.Fatalf("0xAA 解析不符：%d %v", v, err)
	}

	pc, err := ParsePluginControl("kill|3")
	if err != nil || pc.Action != PluginControlKill || pc.Plugin != 3 {
		t.Fatalf("0xAB kill 解析不符：%+v %v", pc, err)
	}
	if _, err := ParsePluginControl("list|extra"); err == nil {
		t.Fatal("0xAB list 带参数应当报错")
	}

	if p, err := TaskPath("  /tmp  "); err != nil || p != "/tmp" {
		t.Fatalf("路径任务解析不符：%q %v", p, err)
	}
	if _, err := TaskPath("   "); err == nil {
		t.Fatal("空路径应当报错")
	}
}

// TestNormalizeType 校验类型码归一。
func TestNormalizeType(t *testing.T) {
	cases := map[string]string{
		"0xa1":   "0xA1",
		"0XA1":   "0xA1",
		" 0xa1 ": "0xA1",
		"0xA1":   "0xA1",
		"abc":    "ABC",
	}
	for in, want := range cases {
		if got := NormalizeType(in); got != want {
			t.Fatalf("NormalizeType(%q)=%q，期望 %q", in, got, want)
		}
	}
}

// TestTaskTypeConstants 校验常量集合与 beaconsdk 口径一致（防止手误改错）。
func TestTaskTypeConstants(t *testing.T) {
	for _, v := range []string{
		TaskExit, TaskSetSleep, TaskCommand, TaskProcessList, TaskProcessClone,
		TaskDirList, TaskFileUpload, TaskFileDownload, TaskFileDelete, TaskPluginLoad,
		TaskCompress, TaskProcessKill, TaskPluginControl, TaskRename, TaskMkdir,
		TaskExecFile, TaskTerminal, TaskProcessInject, TaskPortForward,
		TaskRelayLink, TaskRelayUnlink, TaskLateralExec, TaskTokenOps,
	} {
		if !strings.HasPrefix(v, "0x") || (len(v) != 4 && len(v) != 5) {
			t.Fatalf("任务类型常量形状不符：%q", v)
		}
	}
	if UnsupportedNotice != "不支持该功能" {
		t.Fatalf("未支持提示文案不符：%q", UnsupportedNotice)
	}
}
