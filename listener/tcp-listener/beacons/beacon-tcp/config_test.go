package main

import (
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// testPSKHex 是测试用固定 PSK（32 字节 0x00..0x1f）。
const testPSKHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// TestDeriveBeaconIDStable 校 beacon_id 跨重启稳定（同一指纹 → 同一标识）。
func TestDeriveBeaconIDStable(t *testing.T) {
	a := deriveBeaconID("WIN7", "3f2a4b5c-1111-2222-3333-444455556666")
	b := deriveBeaconID("WIN7", "3f2a4b5c-1111-2222-3333-444455556666")
	if a != b {
		t.Fatalf("同一指纹应当得到同一标识：%s != %s", a, b)
	}
	if len(a) != 32 {
		t.Fatalf("beacon_id 必须是 32 位 hex：%q", a)
	}
	if c := deriveBeaconID("WIN7", "other-guid"); c == a {
		t.Fatal("机器标识变化应当得到不同 beacon_id")
	}
	if d := deriveBeaconID("WIN8", "3f2a4b5c-1111-2222-3333-444455556666"); d == a {
		t.Fatal("主机名变化应当得到不同 beacon_id")
	}
}

// TestDeriveBeaconIDIgnoresAccount 校 beacon_id 与运行账户无关。
//
// beacon 常以 SYSTEM 计划任务运行，与交互式登录会话的账户不同。派生式里
// 掺入 username 会让同一台机器在两种上下文里派生出两个 beacon_id，
// master 台账里就变成两台主机。
func TestDeriveBeaconIDIgnoresAccount(t *testing.T) {
	const guid = "3f2a4b5c-1111-2222-3333-444455556666"
	// 派生函数本身不接收账户参数——这正是「与账户无关」的结构性保证。
	if a, b := deriveBeaconID("WIN7", guid), deriveBeaconID("WIN7", guid); a != b {
		t.Fatalf("同一机器应当得到同一标识：%s != %s", a, b)
	}
}

// TestConfigLifecycle 校配置的首次生成、缺省值、覆盖与 0600 权限。
func TestConfigLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "beacon.json")

	cfg, created, err := loadConfig(path, override{listener: "172.16.234.132:27901", psk: testPSKHex})
	if err != nil || !created {
		t.Fatalf("首次装载应当生成配置：%v created=%v", err, created)
	}
	if cfg.ListenerAddr != "172.16.234.132:27901" || cfg.PSK != testPSKHex {
		t.Fatalf("配置值不符：%+v", cfg)
	}
	if cfg.SleepSeconds != defaultSleepSeconds || cfg.JitterPercent != defaultJitterPercent {
		t.Fatalf("缺省值不符：%+v", cfg)
	}
	// 权限断言只在 POSIX 上有意义：Windows 的 os.FileMode 权限位是合成的，
	// 读回来恒为 0666，与文件真实 ACL 无关。产品代码仍按 0600 建文件。
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("配置文件必须 0600（含 PSK）：%v", info.Mode().Perm())
		}
	}

	// 二次装载：复用配置，命令行覆盖只影响内存。
	again, created, err := loadConfig(path, override{listener: "10.0.0.1:27901", sleep: 30})
	if err != nil || created {
		t.Fatalf("二次装载不应重新生成：%v created=%v", err, created)
	}
	if again.ListenerAddr != "10.0.0.1:27901" || again.SleepSeconds != 30 {
		t.Fatalf("命令行覆盖未生效：%+v", again)
	}
	onDisk, _, _ := loadConfig(path, override{})
	if onDisk.ListenerAddr != "172.16.234.132:27901" || onDisk.SleepSeconds != defaultSleepSeconds {
		t.Fatalf("覆盖不应写盘：%+v", onDisk)
	}
}

// TestJitterDefaultWhenOmitted 校 jitter_percent 的缺省语义：
//   - 省略：applyDefaults 补缺省 20（与 -init / 生成器注入 / 文档一致）；
//   - 显式 0：保留「关闭抖动」（jittered 在 pct=0 时原样返回），不被缺省值覆盖；
//   - 越界：仍夹取到 [0, maxJitterPercent]。
func TestJitterDefaultWhenOmitted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "beacon.json")

	// 省略 jitter_percent：补 20；显式 sleep_seconds 保留。
	omitted := `{"listener_addr":"127.0.0.1:27901","psk":"` + testPSKHex + `","sleep_seconds":7}`
	if err := os.WriteFile(path, []byte(omitted), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, created, err := loadConfig(path, override{})
	if err != nil || created {
		t.Fatalf("装载省略 jitter 的配置失败：%v created=%v", err, created)
	}
	if cfg.JitterPercent != defaultJitterPercent {
		t.Fatalf("省略 jitter_percent 应补 %d，实际 %d", defaultJitterPercent, cfg.JitterPercent)
	}
	if cfg.SleepSeconds != 7 {
		t.Fatalf("显式 sleep_seconds 被改写：%d", cfg.SleepSeconds)
	}

	// 显式 0：保留关闭抖动语义。
	explicitZero := `{"listener_addr":"127.0.0.1:27901","psk":"` + testPSKHex + `","jitter_percent":0}`
	if err := os.WriteFile(path, []byte(explicitZero), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, created, err = loadConfig(path, override{})
	if err != nil || created {
		t.Fatalf("装载显式 0 的配置失败：%v created=%v", err, created)
	}
	if cfg.JitterPercent != 0 {
		t.Fatalf("显式 jitter_percent=0 应保留 0（关闭抖动），实际 %d", cfg.JitterPercent)
	}

	// 越界值夹取到上限。
	clamped := `{"listener_addr":"127.0.0.1:27901","psk":"` + testPSKHex + `","jitter_percent":500}`
	if err := os.WriteFile(path, []byte(clamped), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = loadConfig(path, override{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.JitterPercent != maxJitterPercent {
		t.Fatalf("jitter_percent 应夹取到 %d，实际 %d", maxJitterPercent, cfg.JitterPercent)
	}

	// 嵌入配置（builder 注入的 JSON）省略 jitter 时同样补 20。
	embedded := `{"listener_addr":"127.0.0.1:27901","psk":"` + testPSKHex + `"}`
	ecfg, err := decodeEmbeddedConfig(base64.StdEncoding.EncodeToString([]byte(embedded)))
	if err != nil {
		t.Fatalf("解码嵌入配置失败：%v", err)
	}
	ecfg.applyDefaults()
	if ecfg.JitterPercent != defaultJitterPercent {
		t.Fatalf("嵌入配置省略 jitter_percent 应补 %d，实际 %d", defaultJitterPercent, ecfg.JitterPercent)
	}
	// 走 loadConfig 的嵌入配置分支（与运行期完全一致的路径）：不读盘、补默认值。
	oldEmbedded := embeddedConfig
	embeddedConfig = base64.StdEncoding.EncodeToString([]byte(embedded))
	defer func() { embeddedConfig = oldEmbedded }()
	loaded, created, err := loadConfig(filepath.Join(dir, "never-read.json"), override{})
	if err != nil || created {
		t.Fatalf("装载嵌入配置失败：%v created=%v", err, created)
	}
	if loaded.JitterPercent != defaultJitterPercent || loaded.SleepSeconds != defaultSleepSeconds {
		t.Fatalf("嵌入配置缺省值不符：%+v", loaded)
	}

	// 直接构造的配置（未经 JSON）走同一缺省逻辑。
	direct := &config{ListenerAddr: "127.0.0.1:27901", PSK: testPSKHex}
	direct.applyDefaults()
	if direct.SleepSeconds != defaultSleepSeconds || direct.JitterPercent != defaultJitterPercent {
		t.Fatalf("applyDefaults 后缺省值不符：%+v", direct)
	}
}

// TestConfigRejectsBadPSK 校首次生成时缺 PSK / 非法 PSK 直接报错。
func TestConfigRejectsBadPSK(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := loadConfig(filepath.Join(dir, "a.json"), override{listener: "1.2.3.4:1"}); err == nil {
		t.Fatal("缺 PSK 应当报错（不能凭空猜密钥）")
	}
	if _, _, err := loadConfig(filepath.Join(dir, "b.json"), override{listener: "1.2.3.4:1", psk: "zz"}); err == nil {
		t.Fatal("非法 PSK 应当报错")
	}
}

// TestNewBeacon 校装配期校验与主机信息采集。
func TestNewBeacon(t *testing.T) {
	cfg := &config{ListenerAddr: "127.0.0.1:27901", PSK: testPSKHex, SleepSeconds: 7, JitterPercent: 15}
	b, err := newBeacon(cfg)
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	if b.sleepSeconds() != 7 {
		t.Fatalf("sleep 不符：%d", b.sleepSeconds())
	}
	if b.host.BeaconID == "" || len(b.host.BeaconID) != 32 {
		t.Fatalf("beacon_id 未派生：%q", b.host.BeaconID)
	}
	if b.host.Hostname == "" || b.host.Username == "" {
		t.Fatalf("主机信息采集不全：%+v", b.host)
	}
	// caps 必须如实：0xA8 取件链的两个能力与 0xB3 终端面会话密钥恒有；
	// 平台执行能力按 OS 追加。
	for _, want := range []string{"proc_list_v2", "file_cred_v1", "file_proto_v2", "dp_key_v1"} {
		if !strings.Contains(b.host.Caps, want) {
			t.Fatalf("caps 缺少 %s：%q", want, b.host.Caps)
		}
	}
	if runtime.GOOS == "windows" {
		for _, want := range []string{"proc_arch_v1", "proc_inject_v1", "proc_clone_v1"} {
			if !strings.Contains(b.host.Caps, want) {
				t.Fatalf("Windows 上应声明 %s：%q", want, b.host.Caps)
			}
		}
		hasBofPe := strings.Contains(b.host.Caps, "bof_pe_v1")
		if (runtime.GOARCH == "amd64") != hasBofPe {
			t.Fatalf("bof_pe_v1 只应在 amd64 上声明（GOARCH=%s）：%q", runtime.GOARCH, b.host.Caps)
		}
	}
	if runtime.GOOS == "linux" && !strings.Contains(b.host.Caps, "linux_memfd_v1") {
		t.Fatalf("Linux 上应声明 linux_memfd_v1：%q", b.host.Caps)
	}
	if b.host.SleepTime != "7" {
		t.Fatalf("sleep_time 不符：%q", b.host.SleepTime)
	}
	if b.host.CurrentProcess == "" {
		t.Fatal("current_process 必须填写自身 PID")
	}

	if _, err := newBeacon(&config{ListenerAddr: "", PSK: testPSKHex}); err == nil {
		t.Fatal("缺 listener_addr 应当报错")
	}
}

// TestJittered 校抖动在边界内且 pct=0 时不变。
func TestJittered(t *testing.T) {
	const d = 10 * time.Second
	for i := 0; i < 200; i++ {
		got := jittered(d, 20)
		if got < 8*time.Second || got > 12*time.Second {
			t.Fatalf("抖动越界：%s", got)
		}
	}
	if got := jittered(d, 0); got != d {
		t.Fatalf("pct=0 不应抖动：%s", got)
	}
	if got := jittered(d, 500); got < 1*time.Second || got > 19*time.Second {
		t.Fatalf("超限 pct 应当夹取到上限：%s", got)
	}
}

// TestHostInfoPlatformFields 校上线信息里三个「平台口径」字段：
//
//   - code_type 是**编译语言**，恒为 "Golang"（架构在 cpu 字段里）——平台内置
//     后门就是这么报的（beacons/http/*/core/send.go:52/58）；
//   - remote_ip 是出口 IP，由监听器按连接口径填写，后门自报恒为 "none"；
//   - local_ip 失败时返回「未知」而不是空串（平台 GetLocalIp 口径）。
func TestHostInfoPlatformFields(t *testing.T) {
	cfg := &config{ListenerAddr: "127.0.0.1:27901", PSK: testPSKHex, SleepSeconds: 7, JitterPercent: 15}
	b, err := newBeacon(cfg)
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	if b.host.CodeType != "Golang" {
		t.Fatalf("code_type 是编译语言，必须是 Golang，实际 %q", b.host.CodeType)
	}
	if b.host.RemoteIP != "none" {
		t.Fatalf("remote_ip 应当由节点填写，后门自报恒为 none，实际 %q", b.host.RemoteIP)
	}
	if b.host.Cpu != runtime.GOARCH {
		t.Fatalf("cpu 字段才是架构：want=%q got=%q", runtime.GOARCH, b.host.Cpu)
	}
	// local_ip 只能是「合法 IP」或「未知」，绝不能是空串（空串会让主机列表的
	// 主地址退化成主机标识前缀）。
	if b.host.LocalIP == "" {
		t.Fatal("local_ip 不得为空串（平台口径是「未知」）")
	}
	if b.host.LocalIP != localIPUnknown && net.ParseIP(b.host.LocalIP) == nil {
		t.Fatalf("local_ip 既不是 IP 也不是「未知」：%q", b.host.LocalIP)
	}
	if ip := localIP(); ip == "" {
		t.Fatal("localIP 失败时必须返回「未知」而不是空串")
	}
}
