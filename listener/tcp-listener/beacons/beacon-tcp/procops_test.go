package main

// 本文件是 0xAA / 0xA3 / 0xB4 的单元测试：只覆盖解析、自保护护栏与平台能力分支。
//
// **绝不注入、绝不终止任何真实进程**：
//   - 0xAA 的护栏全部走纯函数断言（parseKillPID / selfProtectPID），不会调用
//     平台终止入口；对 execute* 只喂「解析期就失败」的内容；
//   - Windows 上对 0xA3/0xB4 的 execute* 只喂「段数不足」这类提前失败内容，
//     绝不给出能走到拉取成功 + 注入的完整任务；
//   - 注入 / 克隆的落地路径（拉取成功之后）在测试里不触发。

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"xuantong/tcpproto"
)

// testPayloadCredential 是形状合法的一次性凭据（16 字节 hex）。
const testPayloadCredential = "00112233445566778899aabbccddeeff"

// overRangePID 返回比 maxProcessPID 大 1 的值；32 位 int 无法表示该值，调用方
// 只在 strconv.IntSize == 64 时使用（用变量避免 32 位编译期常量溢出）。
func overRangePID() int {
	v := int64(maxProcessPID) + 1
	return int(v)
}

// testPayloadSHA 是形状合法的载荷摘要（不命中任何真实载荷）。
var testPayloadSHA = strings.Repeat("ab", 32)

// payloadContent 拼一段 0xA3/0xB4 的五段内容。
func payloadContent(server, route, credential, pid, sha string) string {
	return server + "|" + route + "|" + credential + "|" + pid + "|" + sha
}

// TestSelfProtectPID 校准自保护护栏（§10）：pid<=0、超范围、自身 PID、
// Windows 0/4、Linux 1。
func TestSelfProtectPID(t *testing.T) {
	const self = 4242
	rejected := []struct {
		name string
		pid  int
		goos string
	}{
		{"PID 0", 0, "windows"},
		{"负 PID", -7, "linux"},
		{"自身 PID（windows）", self, "windows"},
		{"自身 PID（linux）", self, "linux"},
		{"Windows 系统 PID 4", 4, "windows"},
		{"Linux init PID 1", 1, "linux"},
	}
	if strconv.IntSize == 64 {
		// 32 位 int 无法表示 maxProcessPID+1；该用例只在 64 位测试进程上验证。
		rejected = append(rejected, struct {
			name string
			pid  int
			goos string
		}{"超出平台范围", overRangePID(), "windows"})
	}
	for _, c := range rejected {
		if err := selfProtectPID(c.pid, self, c.goos); err == nil {
			t.Fatalf("%s（pid=%d goos=%s）应当被拒绝", c.name, c.pid, c.goos)
		}
	}
	allowed := []struct {
		name string
		pid  int
		goos string
	}{
		{"Windows 普通进程", 8888, "windows"},
		{"Linux 普通进程", 8888, "linux"},
		{"Windows 允许 PID 1", 1, "windows"},
		{"Linux 允许 PID 4", 4, "linux"},
	}
	for _, c := range allowed {
		if err := selfProtectPID(c.pid, self, c.goos); err != nil {
			t.Fatalf("%s（pid=%d goos=%s）不应被拒绝：%v", c.name, c.pid, c.goos, err)
		}
	}
	// 真实自身 PID 也必须被拒（纯函数判定，不会触发任何终止动作）。
	if err := selfProtectPID(os.Getpid(), os.Getpid(), runtime.GOOS); err == nil {
		t.Fatal("必须拒绝操作后门自身 PID")
	}
}

// TestParseKillPID 校 0xAA 的 PID 解析与护栏编排。
func TestParseKillPID(t *testing.T) {
	for _, content := range []string{"", "  ", "abc", "0", "-3", "1x"} {
		if _, err := parseKillPID(content, 9999, "windows"); err == nil {
			t.Fatalf("非法 PID 内容应报错：%q", content)
		}
	}
	if _, err := parseKillPID("4", 9999, "windows"); err == nil {
		t.Fatal("Windows 上 PID 4 应被护栏拒绝")
	}
	if _, err := parseKillPID("1", 9999, "linux"); err == nil {
		t.Fatal("Linux 上 PID 1 应被护栏拒绝")
	}
	// 自身 PID 用纯函数校验：即便护栏被误删，也不会触发终止动作。
	self := os.Getpid()
	if _, err := parseKillPID(strconv.Itoa(self), self, runtime.GOOS); err == nil {
		t.Fatal("必须拒绝终止后门自身进程")
	}
	pid, err := parseKillPID(" 4242 ", 9999, "linux")
	if err != nil || pid != 4242 {
		t.Fatalf("合法 PID 应解析为 4242，实得 %d / %v", pid, err)
	}
}

// TestExecuteProcessKillEarlyFailures 校 0xAA 的解析失败路径。
//
// 只喂解析期就失败的内容：Atoi 失败 → 不会进入任何平台的终止入口，
// 测试机上的进程不会被触碰。
func TestExecuteProcessKillEarlyFailures(t *testing.T) {
	b := newTestBeacon(t)
	for _, content := range []string{"", "  ", "abc", "0", "-9", "1x"} {
		res := b.execute(tcpproto.Task{ID: "kill", Type: tcpproto.TaskProcessKill,
			Token: 7, Content: []byte(content)})
		if res.Status != tcpproto.StatusError {
			t.Fatalf("非法 PID %q 应回 StatusError，实得 %d：%s", content, res.Status, res.Output)
		}
		if !strings.Contains(string(res.Output), "PID") {
			t.Fatalf("失败原因应提到 PID：%s", res.Output)
		}
		if res.TaskID != "kill" || res.Token != 7 {
			t.Fatalf("结果必须原样回带任务标识：%+v", res)
		}
	}
}

// TestParsePayloadTask 校 0xA3/0xB4 五段解析与逐段护栏。
func TestParsePayloadTask(t *testing.T) {
	const self = 9999
	valid := payloadContent("10.0.0.1:27003", "/pull/abc", testPayloadCredential, "4242", testPayloadSHA)
	pt, err := parsePayloadTask(valid, tcpproto.TaskProcessInject, self, "windows")
	if err != nil {
		t.Fatalf("合法五段应解析成功：%v", err)
	}
	if pt.pid != 4242 || pt.fetch.Server != "10.0.0.1:27003" ||
		pt.fetch.Route != "/pull/abc" || pt.fetch.SHA256 != testPayloadSHA {
		t.Fatalf("解析结果不符：%+v", pt)
	}

	bad := []struct {
		name    string
		content string
		want    string
	}{
		{"段数不足", "a|b|c", "段数不足"},
		{"地址为空", payloadContent("", "/pull/abc", testPayloadCredential, "4242", testPayloadSHA), "第 1 段"},
		{"路由为空", payloadContent("h:1", "", testPayloadCredential, "4242", testPayloadSHA), "第 2 段"},
		{"凭据非法", payloadContent("h:1", "/pull/abc", "zz", "4242", testPayloadSHA), "凭据"},
		{"摘要为空", payloadContent("h:1", "/pull/abc", testPayloadCredential, "4242", ""), "第 5 段"},
		{"PID 非数字", payloadContent("h:1", "/pull/abc", testPayloadCredential, "abc", testPayloadSHA), "PID"},
		{"PID 为 0", payloadContent("h:1", "/pull/abc", testPayloadCredential, "0", testPayloadSHA), "PID"},
		{"自身 PID", payloadContent("h:1", "/pull/abc", testPayloadCredential, strconv.Itoa(self), testPayloadSHA), "自身"},
	}
	for _, c := range bad {
		if _, err := parsePayloadTask(c.content, tcpproto.TaskProcessInject, self, "windows"); err == nil ||
			!strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s 应报 %q，实得：%v", c.name, c.want, err)
		}
	}

	// 平台系统 PID 护栏与 0xAA 同口径：Windows 0/4、Linux 1。
	if _, err := parsePayloadTask(
		payloadContent("h:1", "/pull/abc", testPayloadCredential, "4", testPayloadSHA),
		tcpproto.TaskProcessInject, self, "windows"); err == nil || !strings.Contains(err.Error(), "关键") {
		t.Fatalf("Windows PID 4 应被拒绝：%v", err)
	}
	if _, err := parsePayloadTask(
		payloadContent("h:1", "/pull/abc", testPayloadCredential, "1", testPayloadSHA),
		tcpproto.TaskProcessClone, self, "linux"); err == nil || !strings.Contains(err.Error(), "init") {
		t.Fatalf("Linux PID 1 应被拒绝：%v", err)
	}
	if strconv.IntSize == 64 {
		if _, err := parsePayloadTask(
			payloadContent("h:1", "/pull/abc", testPayloadCredential, strconv.Itoa(overRangePID()), testPayloadSHA),
			tcpproto.TaskProcessClone, self, "windows"); err == nil || !strings.Contains(err.Error(), "范围") {
			t.Fatalf("超出范围的 PID 应被拒绝：%v", err)
		}
	}
}

// TestProcessInjectPlatformCapability 校平台能力判定与 caps 口径一致。
func TestProcessInjectPlatformCapability(t *testing.T) {
	want := runtime.GOOS == "windows" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "386")
	if got := processInjectSupported(); got != want {
		t.Fatalf("processInjectSupported() = %v，期望 %v（%s/%s）",
			got, want, runtime.GOOS, runtime.GOARCH)
	}
	if reason := processInjectUnsupportedReason(); !strings.Contains(reason, "windows/amd64") ||
		!strings.Contains(reason, "windows/386") {
		t.Fatalf("不支持原因应说明平台口径：%q", reason)
	}
}

// TestProcessInjectUnsupportedBranch 校非 Windows 上 0xA3/0xB4 如实回报不支持。
// Windows 上跳过（该分支不可达）。
func TestProcessInjectUnsupportedBranch(t *testing.T) {
	if processInjectSupported() {
		t.Skip("windows/amd64 上 0xA3/0xB4 有真实实现，本用例只测不支持分支")
	}
	b := newTestBeacon(t)
	content := payloadContent("127.0.0.1:1", "/pull/test", testPayloadCredential, "4242", testPayloadSHA)
	for _, typ := range []string{tcpproto.TaskProcessInject, tcpproto.TaskProcessClone} {
		res := b.execute(tcpproto.Task{ID: "p", Type: typ, Token: 3, Content: []byte(content)})
		if res.Status != tcpproto.StatusUnsupported {
			t.Fatalf("%s 在不支持平台应回 unsupported，实得 %d：%s", typ, res.Status, res.Output)
		}
		out := string(res.Output)
		if !strings.Contains(out, tcpproto.UnsupportedNotice) {
			t.Fatalf("正文应为统一的不支持文案：%s", out)
		}
		// 不支持路径不得回显凭据 / 路由原文。
		if strings.Contains(out, testPayloadCredential) || strings.Contains(out, "/pull/test") {
			t.Fatalf("不支持回执泄漏凭据 / 路由：%s", out)
		}
	}
}

// TestProcessInjectEarlyFailures 校 Windows 上 0xA3/0xB4 的提前失败路径。
//
// 只喂段数不足的内容：解析在拉取与注入之前失败，绝不触发注入。
func TestProcessInjectEarlyFailures(t *testing.T) {
	if !processInjectSupported() {
		t.Skip("非 windows/amd64 没有真实注入实现")
	}
	b := newTestBeacon(t)
	for _, typ := range []string{tcpproto.TaskProcessInject, tcpproto.TaskProcessClone} {
		for _, content := range []string{"", "only|two", "a|b|c|d"} {
			res := b.execute(tcpproto.Task{ID: "early", Type: typ, Token: 1, Content: []byte(content)})
			if res.Status != tcpproto.StatusError {
				t.Fatalf("%s 段数不足应回 StatusError，实得 %d：%s", typ, res.Status, res.Output)
			}
			if !strings.Contains(string(res.Output), "段数不足") {
				t.Fatalf("失败原因应说明段数不足：%s", res.Output)
			}
		}
	}
}

// TestProcessInjectPIDGuardBeforePull 校 0xB4 的 PID 护栏发生在拉取之前：
// 自身 PID / Windows 4 被拒绝时不应出现「拉取载荷失败」——网络请求根本没发起。
//
// 安全性：即便护栏被误删，拉取也会失败（地址指向本机未监听端口），不会走到注入；
// 这里喂的仍是「提前失败路径」，不是能落地注入的真实任务。
func TestProcessInjectPIDGuardBeforePull(t *testing.T) {
	if !processInjectSupported() {
		t.Skip("非 windows/amd64 没有真实注入实现")
	}
	b := newTestBeacon(t)
	cases := []struct {
		name string
		pid  string
		want string
	}{
		{"自身 PID", strconv.Itoa(os.Getpid()), "自身"},
		{"Windows 系统 PID 4", "4", "关键"},
	}
	for _, c := range cases {
		content := payloadContent("127.0.0.1:1", "/pull/guard", testPayloadCredential, c.pid, testPayloadSHA)
		res := b.execute(tcpproto.Task{ID: "guard", Type: tcpproto.TaskProcessInject,
			Token: 2, Content: []byte(content)})
		if res.Status != tcpproto.StatusError {
			t.Fatalf("%s 应被拒绝，实得 %d：%s", c.name, res.Status, res.Output)
		}
		out := string(res.Output)
		if !strings.Contains(out, c.want) {
			t.Fatalf("%s 的失败原因不符：%s", c.name, out)
		}
		if strings.Contains(out, "拉取载荷失败") {
			t.Fatalf("%s 的护栏必须先于拉取：%s", c.name, out)
		}
	}
}

// TestProcessTaskErrorMapping 校前置错误的回执状态映射。
func TestProcessTaskErrorMapping(t *testing.T) {
	res := tcpproto.Result{TaskID: "t", Token: 9, Status: tcpproto.StatusOK}
	got := processTaskError(res, fmt.Errorf("%w：%s", errProcessInjectUnsupported, processInjectUnsupportedReason()))
	if got.Status != tcpproto.StatusUnsupported || !strings.Contains(string(got.Output), tcpproto.UnsupportedNotice) {
		t.Fatalf("不支持平台应映射为 unsupported：%+v", got)
	}
	if got.TaskID != "t" || got.Token != 9 {
		t.Fatalf("结果必须原样回带任务标识：%+v", got)
	}
	got = processTaskError(res, errors.New("段数不足"))
	if got.Status != tcpproto.StatusError || string(got.Output) != "段数不足" {
		t.Fatalf("普通失败应映射为 error：%+v", got)
	}
}
