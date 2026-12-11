package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xuantong/sdk/listenerworker"
	"xuantong/sdk/workersdk"
	"xuantong/tcpproto"
)

// TestCapabilityManifest 校验能力清单：结构合法、身份一致、操作集合如实。
func TestCapabilityManifest(t *testing.T) {
	m := buildCapability(false)
	if err := workersdk.ValidateCapabilityManifest(m); err != nil {
		t.Fatalf("能力清单不合法：%v", err)
	}
	if m.Worker.Kind != workersdk.CapKindListener || m.Worker.Spec != protocolID {
		t.Fatalf("清单身份不符：%+v", m.Worker)
	}
	got := make(map[string]bool, len(m.Operations))
	for _, op := range m.Operations {
		got[op.ID] = true
	}
	if len(got) != len(baseOps) {
		t.Fatalf("操作数量不符：清单 %d，声明 %d", len(got), len(baseOps))
	}
	for _, id := range baseOps {
		if !got[id] {
			t.Fatalf("声明的操作 %q 不在清单里", id)
		}
	}
	// fail-closed：未实现的能力绝不声明。
	forbidden := []string{
		"host.terminal.open", "host.terminal.relay.open",
		"host.lateral.list", "host.lateral.create", "host.lateral.exec",
		"host.exit", "host.settime",
	}
	for _, id := range forbidden {
		if got[id] {
			t.Fatalf("清单声明了未实现的操作：%s", id)
		}
	}
	// 载荷生成常驻声明（与横向链路开关解耦）：注入/克隆编排按 windows_shellcode
	// 调 GeneratePayload，未启用横向时也必须能用；不可用时由菜单返回可读原因。
	if !got["implant.menu"] || !got["implant.generate"] {
		t.Fatal("Builder 常驻实现，必须声明 implant.menu / implant.generate")
	}
	if !got["plugin.load"] || !got["worker.console.exec"] || !got["host.command"] {
		t.Fatal("已实现的能力必须声明（plugin.load / worker.console.exec / host.command）")
	}
	// 文件投递/回传同样必须声明：后门已实现，漏声明会把能力藏起来。
	if !got["host.file.upload"] || !got["host.file.download"] {
		t.Fatal("0xA5/0xA6 已实现，必须声明 host.file.upload / host.file.download")
	}
	// 插件治理：后门声明 plugin_ctl_v1 后 0xAB 可用，master 按主机 caps 门控。
	if !got["host.plugin.list"] || !got["host.plugin.kill"] {
		t.Fatal("0xAB 插件治理已实现，必须声明 host.plugin.list / host.plugin.kill")
	}
	// 文件治理与直接执行：后门侧 0xA7 / 0xA9 / 0xB0 / 0xB1 / 0xB2 已实现，
	// 节点只做不透明中转；漏声明会让 master 的对应入口消失。
	for _, id := range []string{"host.file.delete", "host.file.zip", "host.file.rename", "host.dir.create", "host.exec"} {
		if !got[id] {
			t.Fatalf("后门已实现 %s，节点必须声明", id)
		}
	}
	// 进程治理：0xAA / 0xB4 / 0xA3 由后门实现，master 按主机 caps 门控。
	for _, id := range []string{"host.proc.kill", "host.inject", "host.clone"} {
		if !got[id] {
			t.Fatalf("后门已实现 %s，节点必须声明", id)
		}
	}
	// 端口转发：0xB5 由代理节点 + 后门协作承载，本节点只中转；声明它让 master
	// 的代理编排面知道本通道能承载 0xB5。
	if !got["proxy.forward.create"] {
		t.Fatal("0xB5 端口转发通道已打通，必须声明 proxy.forward.create")
	}
}

// TestCapabilityManifestWithLateral 校验：启用横向链路后声明那几条链路操作，
// 但仍然不声明未实现的一键投递（host.lateral.exec）。
func TestCapabilityManifestWithLateral(t *testing.T) {
	m := buildCapability(true)
	if err := workersdk.ValidateCapabilityManifest(m); err != nil {
		t.Fatalf("能力清单不合法：%v", err)
	}
	got := make(map[string]bool, len(m.Operations))
	for _, op := range m.Operations {
		got[op.ID] = true
	}
	for _, id := range lateralOps {
		if !got[id] {
			t.Fatalf("横向操作 %q 不在清单里", id)
		}
	}
	if got["host.lateral.exec"] {
		t.Fatal("一键横向投递（0xB8）未实现，不应声明")
	}
	for _, id := range baseOps {
		if !got[id] {
			t.Fatalf("基础操作 %q 丢了", id)
		}
	}
}

// TestAssemblyPassesSDKGates 用 SDK 的真实装配路径校验：
// 能力清单、features 与实现三者一致时能装配成功。
func TestAssemblyPassesSDKGates(t *testing.T) {
	dir := t.TempDir()
	led := newLedger()
	onlineHost(t, led, "h1")
	svc := &service{led: led, sdkConfigPath: filepath.Join(dir, "listener_sdk.json")}

	opts := listenerworker.Options{
		ConfigPath: filepath.Join(dir, "listener_sdk.json"),
		Name:       "test-listener",
		Protocol:   protocolID,
		Listen:     "127.0.0.1:0",
		PublicAddr: "127.0.0.1:27901",
		Features: []string{
			workersdk.FeatureConsoleV1,
			workersdk.FeatureHostCommandV1,
			// Builder 常驻实现：即便不启用横向链路也必须声明 builder_v1
			// （注入/克隆编排要用 GeneratePayload）。
			workersdk.FeatureBuilderV1,
		},
		Capability: buildCapability(false),
	}
	srv, cfg, err := listenerworker.New(svc, opts)
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	if srv == nil || cfg == nil {
		t.Fatal("装配结果为空")
	}
	if cfg.Listen != "127.0.0.1:0" || cfg.PublicAddr != "127.0.0.1:27901" {
		t.Fatalf("配置未按选项写入：%+v", cfg)
	}
}

// TestAssemblyRejectsUndeclaredCapability 校验：清单里声明了未实现能力时，
// SDK 在启动期就拒绝（这是「不给操作员必然失败的入口」的最后一道闸）。
func TestAssemblyRejectsUndeclaredCapability(t *testing.T) {
	dir := t.TempDir()
	led := newLedger()
	onlineHost(t, led, "h1")
	svc := &service{led: led, sdkConfigPath: filepath.Join(dir, "listener_sdk.json")}

	// 横向操作由 LateralProvider 能力 gate 住：基础服务没有实现横向接口，
	// 声明 host.lateral.list 必被拒绝。
	bad := buildCapability(false)
	op := *workersdk.BuiltinOperation(workersdk.CapKindListener, "host.lateral.list")
	bad.Operations = append(bad.Operations, op)

	_, _, err := listenerworker.New(svc, listenerworker.Options{
		ConfigPath: filepath.Join(dir, "listener_sdk.json"),
		Protocol:   protocolID,
		Listen:     "127.0.0.1:0",
		PublicAddr: "127.0.0.1:27901",
		Features: []string{
			workersdk.FeatureConsoleV1,
			workersdk.FeatureHostCommandV1,
			workersdk.FeatureBuilderV1,
		},
		Capability: bad,
	})
	if err == nil {
		t.Fatal("声明未实现能力应当在启动期失败")
	}
}

// TestAssemblyRejectsMissingFeature 校验：实现了可选接口却没声明 feature 时拒绝启动。
func TestAssemblyRejectsMissingFeature(t *testing.T) {
	dir := t.TempDir()
	led := newLedger()
	onlineHost(t, led, "h1")
	svc := &service{led: led, sdkConfigPath: filepath.Join(dir, "listener_sdk.json")}

	_, _, err := listenerworker.New(svc, listenerworker.Options{
		ConfigPath: filepath.Join(dir, "listener_sdk.json"),
		Protocol:   protocolID,
		Listen:     "127.0.0.1:0",
		PublicAddr: "127.0.0.1:27901",
		Features:   nil, // 故意漏声明
		Capability: buildCapability(false),
	})
	if err == nil {
		t.Fatal("实现可选接口却不声明 feature 应当在启动期失败")
	}
}

// TestProtocolIDShape 校验协议标识形状（master 按它区分同类节点的协议实现）。
func TestProtocolIDShape(t *testing.T) {
	if err := listenerworker.ValidateProtocol(protocolID); err != nil {
		t.Fatalf("协议标识不合法：%v", err)
	}
}

// TestBusinessConfigDefaults 校验 tcp.json 的缺省生成、PSK 形状与兜底监听地址。
func TestBusinessConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tcp.json")
	cfg, created, err := loadBusinessConfig(path, "0.0.0.0:27901")
	if err != nil || !created {
		t.Fatalf("首次装载应当生成配置：%v created=%v", err, created)
	}
	if cfg.Listen != "0.0.0.0:27901" {
		t.Fatalf("监听地址兜底不符：%q", cfg.Listen)
	}
	rawPSK, err := hex.DecodeString(cfg.PSK)
	if err != nil || len(rawPSK) != 32 {
		t.Fatalf("PSK 必须是 64 位 hex：%q %v", cfg.PSK, err)
	}
	// 再装载一次：复用同一份配置，不重新生成密钥。
	again, created, err := loadBusinessConfig(path, "0.0.0.0:27901")
	if err != nil || created {
		t.Fatalf("二次装载不应重新生成：%v created=%v", err, created)
	}
	if again.PSK != cfg.PSK {
		t.Fatal("PSK 不应在重启间变化（否则所有后门都得重新配置）")
	}
}

// TestBusinessConfigKeepsOperatorFields 校验：补齐横向链路材料时只回写 lateral
// 段，操作员自己加的键不会被悄悄丢掉；路由与节点秘密跨重启稳定。
func TestBusinessConfigKeepsOperatorFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tcp.json")
	// 一个带自定义键的既有配置（模拟运维手工改过）。
	psk, err := tcpproto.NewPSK()
	if err != nil {
		t.Fatalf("生成 PSK 失败：%v", err)
	}
	raw := fmt.Sprintf(`{"listen":"0.0.0.0:27901","psk":%q,"ops_note":"别删我"}`, hex.EncodeToString(psk))
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("写配置失败：%v", err)
	}

	cfg, created, err := loadBusinessConfig(path, "")
	if err != nil {
		t.Fatalf("装载配置失败：%v", err)
	}
	if created {
		t.Fatal("既有配置不该被当成新建")
	}
	if cfg.Lateral.Route == "" || cfg.Lateral.NodeSecret == "" {
		t.Fatal("应当补齐横向链路的路由与节点秘密")
	}
	// 自定义键必须还在。
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败：%v", err)
	}
	if !strings.Contains(string(out), "ops_note") {
		t.Fatalf("回写时丢了操作员自己的键：%s", out)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("回写后的配置不是合法 JSON：%v", err)
	}
	if _, ok := doc["lateral"]; !ok {
		t.Fatal("回写后应当有 lateral 段")
	}

	// 二次装载：路由与节点秘密必须复用（变了会让父级手里的地址与所有链路失效）。
	again, _, err := loadBusinessConfig(path, "")
	if err != nil {
		t.Fatalf("二次装载失败：%v", err)
	}
	if again.Lateral.Route != cfg.Lateral.Route || again.Lateral.NodeSecret != cfg.Lateral.NodeSecret {
		t.Fatal("横向路由与节点秘密不应在重启间变化")
	}
}

// TestResolveConfigPath 校验 -c/--config 各种写法的路径推导。
func TestResolveConfigPath(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{nil, "./listener_sdk.json"},
		{[]string{"-c", "/etc/xt/cfg.json"}, "/etc/xt/cfg.json"},
		{[]string{"--config=/opt/xt.json"}, "/opt/xt.json"},
		{[]string{"-c=/tmp/a.json", "--init"}, "/tmp/a.json"},
		{[]string{"--set", "listen=0.0.0.0:27901"}, "./listener_sdk.json"},
		{[]string{"--config"}, "./listener_sdk.json"},
	}
	for _, c := range cases {
		if got := resolveConfigPath(c.args); got != c.want {
			t.Fatalf("args=%v 得到 %q，期望 %q", c.args, got, c.want)
		}
	}
}

// TestIsInitOnly 校验 --init / --regen-key 的识别。
func TestIsInitOnly(t *testing.T) {
	if !isInitOnly([]string{"--init"}) || !isInitOnly([]string{"--regen-key"}) {
		t.Fatal("应当识别 --init / --regen-key")
	}
	if isInitOnly([]string{"--set", "a=b"}) {
		t.Fatal("普通启动不应被当成 init")
	}
}
