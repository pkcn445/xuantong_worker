package bridge

import (
	"context"
	"strings"
	"testing"

	pb "xuantong/sdk/proto"

	"xuantong/webshelllistener/engines/behinder/codec"
)

// TestGetBuilderMenu 含冰蝎载荷且菜单合法。
func TestGetBuilderMenu(t *testing.T) {
	n, err := NewNode(t.TempDir())
	if err != nil {
		t.Fatalf("初始化节点失败：%v", err)
	}
	rsp, err := n.GetBuilderMenu(context.Background(), &pb.BuilderMenuReq{Os: "linux", Arch: "x64"})
	if err != nil {
		t.Fatalf("取菜单失败：%v", err)
	}
	if !rsp.GetOk() {
		t.Fatalf("菜单不可用：%s", rsp.GetMessage())
	}
	found := map[string]bool{}
	for _, opt := range rsp.GetMenu().GetPayloadGeneration().GetOptions() {
		found[opt.GetValue()] = true
	}
	for _, want := range []string{"php_xor_base64", "java_aes_base64", "behinder_php", "behinder_jsp", "behinder_aspx", "behinder_asp"} {
		if !found[want] {
			t.Fatalf("菜单缺少载荷 %s（现有: %v）", want, found)
		}
	}
}

// TestBuildBehinderShell 生成的冰蝎马必须带上按口令派生的密钥。
func TestBuildBehinderShell(t *testing.T) {
	key := codec.KeyFromPass("pass")
	data, name, kind := buildShell("behinder_php", "pass", "", nil)
	if len(data) == 0 {
		t.Fatal("生成的冰蝎马为空")
	}
	if name != "shell.php" {
		t.Fatalf("文件名不对：%s", name)
	}
	if kind != "behinder:php" {
		t.Fatalf("载荷标识不对：%s", kind)
	}
	if !strings.Contains(string(data), key) {
		t.Fatalf("马文件里没有派生密钥 %s", key)
	}
	if strings.Contains(string(data), "e45e329feb5d925b") {
		t.Fatal("马文件里还留着默认密钥")
	}
}

// TestParseSpecialParams 两种引擎对 key 的要求不同。
func TestParseSpecialParams(t *testing.T) {
	// 哥斯拉：必须给 key
	if _, _, err := parseSpecialParams("pass=pass", true); err == nil {
		t.Fatal("哥斯拉缺 key 应该报错")
	}
	if _, key, err := parseSpecialParams("pass=pass,key=CHANGE_ME_KEY", true); err != nil || key != "CHANGE_ME_KEY" {
		t.Fatalf("哥斯拉参数解析失败：%v key=%q", err, key)
	}
	// 冰蝎：只要口令
	pass, key, err := parseSpecialParams("pass=pass", false)
	if err != nil {
		t.Fatalf("冰蝎参数解析失败：%v", err)
	}
	if pass != "pass" || key != "" {
		t.Fatalf("冰蝎参数不对：pass=%q key=%q", pass, key)
	}
}
