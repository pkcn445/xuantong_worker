package bridge

import (
	"strings"
	"testing"
)

// TestConsoleAddCommandsSplit 确认主机添加入口按引擎拆成三条独立指令。
func TestConsoleAddCommandsSplit(t *testing.T) {
	n, err := NewNode(t.TempDir())
	if err != nil {
		t.Fatalf("初始化节点失败：%v", err)
	}
	usages := map[string]string{}
	for _, c := range n.ConsoleCommands() {
		if c.Name == "" || c.Summary == "" || c.Usage == "" || c.Run == nil {
			t.Fatalf("控制台命令定义不完整：%+v", c)
		}
		if _, dup := usages[c.Name]; dup {
			t.Fatalf("控制台命令重复：%s", c.Name)
		}
		usages[c.Name] = c.Usage
	}
	for _, want := range []string{"gsl-host-add", "bx-host-add", "xt-host-add"} {
		usage, ok := usages[want]
		if !ok {
			t.Fatalf("缺少控制台指令 %s（现有：%v）", want, usages)
		}
		if !strings.HasPrefix(usage, want+" ") {
			t.Fatalf("%s 的用法文本应以自身开头：%q", want, usage)
		}
	}
	for _, old := range []string{"host-add", "add"} {
		if _, ok := usages[old]; ok {
			t.Fatalf("旧的 host-add/add 应被三条指令取代，不应保留 %s", old)
		}
	}
	// 三条指令对应三套连接参数：哥斯拉 pass+key、冰蝎 pass、xt 只认 key16。
	if !strings.Contains(usages["gsl-host-add"], "<pass> <key>") {
		t.Fatalf("gsl-host-add 用法应包含 pass+key：%q", usages["gsl-host-add"])
	}
	if !strings.Contains(usages["bx-host-add"], "<pass>") {
		t.Fatalf("bx-host-add 用法应包含口令：%q", usages["bx-host-add"])
	}
	if !strings.Contains(usages["xt-host-add"], "<key16>") {
		t.Fatalf("xt-host-add 用法应包含 key16：%q", usages["xt-host-add"])
	}
}
