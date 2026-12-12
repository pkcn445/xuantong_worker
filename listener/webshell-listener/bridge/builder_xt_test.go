package bridge

import (
	"context"
	"strings"
	"testing"

	pb "xuantong/sdk/proto"
)

const xtTestKey = "0123456789abcdef"

// TestBuilderXtPayloads 确认 Builder 菜单/生成链路覆盖 xuantong_webshell。
func TestBuilderXtPayloads(t *testing.T) {
	n, err := NewNode(t.TempDir())
	if err != nil {
		t.Fatalf("初始化节点失败：%v", err)
	}
	rsp, err := n.GetBuilderMenu(context.Background(), &pb.BuilderMenuReq{Os: "linux", Arch: "x64"})
	if err != nil || !rsp.GetOk() {
		t.Fatalf("取菜单失败：%v %v", err, rsp.GetMessage())
	}
	opts := map[string]bool{}
	for _, o := range rsp.GetMenu().GetPayloadGeneration().GetOptions() {
		opts[o.GetValue()] = o.GetEnabled()
	}
	for _, want := range []string{"xt_php", "xt_jsp", "xt_aspx", "xt_asp"} {
		enabled, ok := opts[want]
		if !ok || !enabled {
			t.Fatalf("Builder 菜单缺少/禁用了 %s", want)
		}
	}

	data, filename, codec := buildShell("xt_php", "", xtTestKey, nil)
	if filename != "chat.php" || codec != "xuantong_webshell:php" {
		t.Fatalf("xt_php 产物名/标识不对：%s %s", filename, codec)
	}
	if strings.Contains(string(data), xtTestKey) {
		t.Fatalf("xt_php 产物不应出现明文密钥（生成期已编码混淆）")
	}
	if strings.Contains(string(data), "$XT_KEY") || strings.Contains(string(data), "xt_crypt") {
		t.Fatalf("xt_php 产物不应保留旧标识符")
	}
	if len(data) < 2000 {
		t.Fatalf("xt_php 产物过小（%d 字节），可能生成失败", len(data))
	}

	if _, filename, _ = buildShell("xt_jsp", "", xtTestKey, map[string]bool{"jspx": true}); filename != "chat.jspx" {
		t.Fatalf("xt_jsp + jspx 应生成 chat.jspx，实际 %s", filename)
	}
	if _, filename, _ = buildShell("xt_aspx", "", xtTestKey, map[string]bool{"ashx": true}); filename != "chat.ashx" {
		t.Fatalf("xt_aspx + ashx 应生成 chat.ashx，实际 %s", filename)
	}
	if data, filename, _ = buildShell("xt_asp", "", xtTestKey, nil); filename != "chat.asp" || len(data) == 0 {
		t.Fatalf("xt_asp 生成失败：%s", filename)
	}

	// 特殊参数：xt 只认 key=<16 位>
	if key, err := parseXtKey("key=" + xtTestKey); err != nil || key != xtTestKey {
		t.Fatalf("parseXtKey(key=…) 失败：%q %v", key, err)
	}
	if key, err := parseXtKey(xtTestKey); err != nil || key != xtTestKey {
		t.Fatalf("parseXtKey(裸密钥) 失败：%q %v", key, err)
	}
	if _, err := parseXtKey("pass=pass,key=" + xtTestKey); err == nil {
		t.Fatal("xt 不需要口令，带 pass 应报错")
	}
	if _, err := parseXtKey("key=short"); err == nil {
		t.Fatal("短密钥应报错")
	}
}
