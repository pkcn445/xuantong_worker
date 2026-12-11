package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"xuantong/tcpproto"
)

func TestParseRelayURL(t *testing.T) {
	target, err := parseRelayURL("tcp://10.0.0.9:27902/ab12cd34")
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if target.scheme != "tcp" || target.host != "10.0.0.9:27902" || target.route != "ab12cd34" {
		t.Fatalf("解析结果错误：%+v", target)
	}
}

func TestParseRelayURLRejects(t *testing.T) {
	cases := map[string]string{
		"空地址":    "",
		"协议非法":   "http://10.0.0.9:27902/x",
		"缺主机":    "tcp:///x",
		"缺路径":    "tcp://10.0.0.9:27902",
		"不是 URL": "://",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseRelayURL(raw); err == nil {
				t.Fatalf("应当拒绝：%q", raw)
			}
		})
	}
}

func TestRelayManagerStopIsIdempotent(t *testing.T) {
	m := newRelayManager()
	if m.stop("0123456789abcdef0123456789abcdef") {
		t.Fatal("不存在的��继不应报告已停止")
	}
}

func TestRelayManagerRefusesDuplicate(t *testing.T) {
	m := newRelayManager()
	linkID := "0123456789abcdef0123456789abcdef"
	cancel := func() {}
	m.register(linkID, cancel)
	relay, err := tcpproto.ParseRelay("xtl1|ws|tcp://127.0.0.1:1/x|" +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|" + linkID +
		"|tcp|bind|127.0.0.1:1|600|5")
	if err != nil {
		t.Fatalf("构造中继任务失败：%v", err)
	}
	if _, err := m.start(relay, "edge-1"); err == nil {
		t.Fatal("同一 link_id 的第二条中继应当被拒绝")
	}
}

func TestRelayManagerRejectsWebSocketForm(t *testing.T) {
	m := newRelayManager()
	linkID := "0123456789abcdef0123456789abcdef"
	relay, err := tcpproto.ParseRelay("xtl1|ws|ws://10.0.0.9:27902/x|" +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|" + linkID +
		"|tcp|bind|127.0.0.1:1|600|5")
	if err != nil {
		t.Fatalf("构造中继任务失败：%v", err)
	}
	_, err = m.start(relay, "edge-1")
	if err == nil {
		t.Fatal("WebSocket 形态的中继通道应当被明确拒绝")
	}
	if !strings.Contains(err.Error(), "不支持") {
		t.Fatalf("拒绝原因应当可读：%v", err)
	}
}

// TestRelayStopClosesConnections 守护：0xB7 停止中继必须真的把字节泵停下来。
//
// 字节泵阻塞在 io.Copy 上，只取消 ctx 停不下来——不主动关连接，中继会在
// 回报「已停止」之后继续搬字节，同一 link_id 再来一次 0xB6 就会跑出两条
// 并行的中继。
func TestRelayStopClosesConnections(t *testing.T) {
	// 假的中继端点：完成握手后静默收字节。
	endpoint, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败：%v", err)
	}
	defer endpoint.Close()
	endpointClosed := make(chan struct{})
	go func() {
		conn, aerr := endpoint.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		line := make([]byte, 0, 512)
		one := make([]byte, 1)
		for {
			n, rerr := conn.Read(one)
			if n == 1 {
				if one[0] == '\n' {
					break
				}
				line = append(line, one[0])
			}
			if rerr != nil {
				break
			}
		}
		hello, herr := tcpproto.ParseRelayHello(string(line))
		if herr == nil {
			_, _ = conn.Write([]byte(tcpproto.RelayReadyPrefix + hello.LinkID + "\n"))
		}
		// 之后静默收字节，直到对端关闭。
		_, _ = io.Copy(io.Discard, conn)
		close(endpointClosed)
	}()

	// 假的叶子：父级 bind 形态会拨它。
	leaf, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败：%v", err)
	}
	defer leaf.Close()
	go func() {
		conn, aerr := leaf.Accept()
		if aerr == nil {
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}
	}()

	linkID := "0123456789abcdef0123456789abcdef"
	relayKey := strings.Repeat("ab", 32)
	relay, err := tcpproto.ParseRelay("xtl1|ws|tcp://" + endpoint.Addr().String() + "/route|" + relayKey + "|" + linkID +
		"|tcp|bind|" + leaf.Addr().String() + "|600|5")
	if err != nil {
		t.Fatalf("构造中继任务失败：%v", err)
	}

	m := newRelayManager()
	if _, err := m.start(relay, "edge-1"); err != nil {
		t.Fatalf("启动中继失败：%v", err)
	}
	// 等中继连上。
	time.Sleep(300 * time.Millisecond)

	if !m.stop(linkID) {
		t.Fatal("停止一条在跑的中继应当返回 true")
	}
	select {
	case <-endpointClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("0xB7 之后中继连接没有被关闭（字节泵还在跑）")
	}
	// 幂等：再停一次不算在跑。
	if m.stop(linkID) {
		t.Fatal("重复停止应当返回 false")
	}
}

func TestConfigValidateLateral(t *testing.T) {
	base := func() *config {
		return &config{
			ListenerAddr: "10.0.0.9:27901",
			PSK:          strings.Repeat("ab", 32),
			Lateral: lateralConfig{
				Role:      lateralRoleLeaf,
				LinkID:    strings.Repeat("cd", 16),
				LinkKey:   strings.Repeat("ef", 32),
				Transport: "tcp",
				Direction: "bind",
				Address:   ":44500",
			},
		}
	}
	if err := base().validateLateral(); err != nil {
		t.Fatalf("合法配置应当通过：%v", err)
	}

	bad := base()
	bad.Lateral.LinkID = "short"
	if err := bad.validateLateral(); err == nil {
		t.Fatal("非法 link_id 应当被拒绝")
	}

	bad = base()
	bad.Lateral.Transport = "udp"
	if err := bad.validateLateral(); err == nil {
		t.Fatal("非法传输应当被拒绝")
	}

	bad = base()
	bad.Lateral.Address = ""
	if err := bad.validateLateral(); err == nil {
		t.Fatal("空地址应当被拒绝")
	}

	bad = base()
	bad.Lateral.Role = "root"
	if err := bad.validateLateral(); err == nil {
		t.Fatal("非法角色应当被拒绝")
	}

	// 父级只声明角色，不带链路参数。
	parent := &config{Lateral: lateralConfig{Role: lateralRoleParent}}
	if err := parent.validateLateral(); err != nil {
		t.Fatalf("父级配置应当通过：%v", err)
	}
}

func TestCapsDeclareLateralRoles(t *testing.T) {
	leaf := &config{Lateral: lateralConfig{Role: lateralRoleLeaf, Transport: "tcp"}}
	caps, err := tcpprotoCaps(leaf)
	if err != nil {
		t.Fatalf("生成 caps 失败：%v", err)
	}
	if !strings.Contains(caps, "lateral_leaf_v1") || !strings.Contains(caps, "lateral_tcp_v1") {
		t.Fatalf("叶子 caps 缺少横向能力：%s", caps)
	}

	parent := &config{Lateral: lateralConfig{Role: lateralRoleParent}}
	caps, err = tcpprotoCaps(parent)
	if err != nil {
		t.Fatalf("生成 caps 失败：%v", err)
	}
	if !strings.Contains(caps, "lateral_parent_v1") {
		t.Fatalf("父级 caps 缺少横向能力：%s", caps)
	}

	plain := &config{}
	caps, err = tcpprotoCaps(plain)
	if err != nil {
		t.Fatalf("生成 caps 失败：%v", err)
	}
	if strings.Contains(caps, "lateral_") {
		t.Fatalf("直连后门不应声明横向能力：%s", caps)
	}
}

func TestEmbeddedConfigDecoding(t *testing.T) {
	// base64 的 {"lateral":{"role":"leaf"}} 片段。
	cfg, err := decodeEmbeddedConfig("eyJsYXRlcmFsIjp7InJvbGUiOiJsZWFmIn19")
	if err != nil {
		t.Fatalf("解析注入配置失败：%v", err)
	}
	if cfg.Lateral.Role != lateralRoleLeaf {
		t.Fatalf("注入配置解析错误：%+v", cfg.Lateral)
	}
	if _, err := decodeEmbeddedConfig("not-base64!!"); err == nil {
		t.Fatal("非法 base64 应当被拒绝")
	}
}
