package main

import (
	"encoding/base64"
	"runtime"
	"strings"
	"testing"

	"xuantong/tcpproto"
)

// 平台常量（测试用别名）。
const (
	runtimeGOOS   = runtime.GOOS
	runtimeGOARCH = runtime.GOARCH
)

// TestParsePluginTask 校 0xA8 五段解析：参数段保留 '|'、凭据形状、地址非空。
func TestParsePluginTask(t *testing.T) {
	content := "10.0.0.5:27003|0123456789abcdef0123456789abcdef|ELF|sh|a | b|c"
	pt, err := parsePluginTask(content)
	if err != nil {
		t.Fatalf("合法内容解析失败：%v", err)
	}
	if pt.Addr != "10.0.0.5:27003" {
		t.Fatalf("地址不符：%q", pt.Addr)
	}
	if pt.Credential != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("凭据不符：%q", pt.Credential)
	}
	if pt.FileType != "elf" {
		t.Fatalf("文件类型应归一为小写：%q", pt.FileType)
	}
	if pt.Entry != "sh" {
		t.Fatalf("执行方式不符：%q", pt.Entry)
	}
	// 第 5 段必须整段保留（含 '|'）。
	if pt.Param != "a | b|c" {
		t.Fatalf("参数段未整段保留：%q", pt.Param)
	}

	bad := []string{
		"addr|cred|bof|go",                            // 段数不足
		"|0123456789abcdef0123456789abcdef|bof|go|x",  // 地址空
		"addr|xyz|bof|go|x",                           // 凭据不是 32 hex
		"addr|0123456789abcdef0123456789abcdef||go|x", // 类型空
	}
	for _, c := range bad {
		if _, err := parsePluginTask(c); err == nil {
			t.Fatalf("非法内容应当报错：%q", c)
		}
	}
	// 错误信息里绝不能出现凭据原文。
	err = func() error { _, e := parsePluginTask("|0123456789abcdef0123456789abcdef|bof|go|x"); return e }()
	if err == nil || strings.Contains(err.Error(), "0123456789abcdef") {
		t.Fatalf("错误信息不得回显凭据：%v", err)
	}
}

// TestEntryOrDefault 校入口缺省值为 go。
func TestEntryOrDefault(t *testing.T) {
	if got := entryOrDefault(pluginTask{Entry: ""}); got != "go" {
		t.Fatalf("缺省入口不符：%q", got)
	}
	if got := entryOrDefault(pluginTask{Entry: "main"}); got != "main" {
		t.Fatalf("显式入口被改写：%q", got)
	}
}

// TestDecodeBOFArgs 校 base64 参数解码（含换行容错与非法输入）。
func TestDecodeBOFArgs(t *testing.T) {
	raw := []byte{0x01, 0x02, 0x03, 0x04}
	if got := decodeBOFArgs(base64.StdEncoding.EncodeToString(raw)); string(got) != string(raw) {
		t.Fatalf("base64 解码不符：%v", got)
	}
	if got := decodeBOFArgs(""); got != nil {
		t.Fatalf("空参数应返回 nil：%v", got)
	}
	// 带换行的 base64 应当被容错处理。
	encoded := base64.StdEncoding.EncodeToString(raw)
	withBreak := encoded[:4] + "\n" + encoded[4:]
	if got := decodeBOFArgs(withBreak); string(got) != string(raw) {
		t.Fatalf("换行容错失败：%v", got)
	}
	if got := decodeBOFArgs("!!!not-base64!!!"); got != nil {
		t.Fatalf("非法 base64 应返回 nil：%v", got)
	}
}

// TestPluginTypeUnsupported 校按平台判定插件类型是否可执行。
func TestPluginTypeUnsupported(t *testing.T) {
	cases := []struct {
		fileType string
		want     bool // true 表示当前平台不支持
	}{
		{"bof", !(currentOS() == "windows" && currentArch() == "amd64")},
		{"pe", !(currentOS() == "windows" && currentArch() == "amd64")},
		{"elf", currentOS() != "linux"},
		{"exe", false}, // 其它类型走落盘执行，任意平台都支持
		{"ps1", false},
	}
	for _, c := range cases {
		got := pluginTypeUnsupported(c.fileType) != ""
		if got != c.want {
			t.Fatalf("%s：期望不支持=%v，实际=%v（%s）", c.fileType, c.want, got, pluginTypeUnsupported(c.fileType))
		}
	}
}

// TestExecutePluginRejectsBadContent 校内容不合法时回执为业务失败（不是 unsupported）。
func TestExecutePluginRejectsBadContent(t *testing.T) {
	b := newTestBeacon(t)
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xA8", Token: 7, Content: []byte("only|two")})
	if res.Status != tcpproto.StatusError || res.Token != 7 || res.TaskID != "t" {
		t.Fatalf("非法内容回执不符：%+v", res)
	}
	if !strings.Contains(string(res.Output), "段数不足") {
		t.Fatalf("错误信息应当可读：%q", res.Output)
	}
}

// TestExecutePluginNoRoute 校未配置取件路由时回执「不支持」并给出原因。
func TestExecutePluginNoRoute(t *testing.T) {
	if currentOS() == "windows" && currentArch() != "amd64" {
		t.Skip("Windows 非 amd64 没有可用的内存插件类型，无法构造缺路由分支")
	}
	b := newTestBeacon(t)
	// 选一个「本平台支持」的类型，才能越过类型检查走到「缺路由」这一步。
	fileType := "elf"
	if currentOS() == "windows" {
		fileType = "bof"
	}
	content := "10.0.0.5:27003|0123456789abcdef0123456789abcdef|" + fileType + "|go|"
	res := b.execute(tcpproto.Task{ID: "t", Type: "0xA8", Token: 9, Content: []byte(content)})
	if res.Status != tcpproto.StatusUnsupported {
		t.Fatalf("缺路由应当回 unsupported：%+v", res)
	}
	if !strings.Contains(string(res.Output), "plugin_route") {
		t.Fatalf("应当提示配置项：%q", res.Output)
	}
	if strings.Contains(string(res.Output), "0123456789abcdef") {
		t.Fatalf("回执不得含凭据：%q", res.Output)
	}
}

// currentOS / currentArch 是 runtime 的薄包装（测试里避免直接引 runtime）。
func currentOS() string   { return runtimeGOOS }
func currentArch() string { return runtimeGOARCH }

// TestPEExecutionMode 校 PE（bof-pe）插件执行方式的选择：
// 独立 exe（非反射）保留子进程隔离；反射/注入实例回退进程内执行（避免用
// os.Executable() 把宿主 exe 拉起来）。
func TestPEExecutionMode(t *testing.T) {
	if got := peExecutionMode(false); got != peExecIsolated {
		t.Fatalf("非反射实例应走子进程隔离：%v", got)
	}
	if got := peExecutionMode(true); got != peExecInProcess {
		t.Fatalf("反射/注入实例应回退进程内执行：%v", got)
	}
}
