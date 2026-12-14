package main

import "testing"

// TestParseInternalArgs 校内部模式预解析：只认内部参数，忽略宿主 argv 的其它内容。
func TestParseInternalArgs(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantKind  string
		wantEntry string
		wantMask  bool
	}{
		{
			name:      "run-plugin 等号形式",
			args:      []string{"-run-plugin=pe", "-run-plugin-entry=go"},
			wantKind:  "pe",
			wantEntry: "go",
		},
		{
			name:      "run-plugin 空格形式",
			args:      []string{"-run-plugin", "pe", "-run-plugin-entry", "main"},
			wantKind:  "pe",
			wantEntry: "main",
		},
		{
			name:      "缺省入口 go",
			args:      []string{"-run-plugin=pe"},
			wantKind:  "pe",
			wantEntry: "go",
		},
		{
			name:      "mask-test",
			args:      []string{"-mask-test"},
			wantEntry: "go",
			wantMask:  true,
		},
		{
			name:      "mask-test=false 显式关闭",
			args:      []string{"-mask-test=false"},
			wantEntry: "go",
		},
		{
			name:      "宿主 argv 全部忽略",
			args:      []string{`C:\Windows\System32\svchost.exe`, "-k", "netsvcs", "-p", "-s", "Schedule"},
			wantEntry: "go",
		},
		{
			name:      "混合：宿主参数夹着内部参数",
			args:      []string{"-k", "netsvcs", "-run-plugin=pe", "-p", "-run-plugin-entry", "run", "-s", "Schedule"},
			wantKind:  "pe",
			wantEntry: "run",
		},
		{
			name:      "缺值的 -run-plugin 不猜值",
			args:      []string{"-run-plugin", "-run-plugin-entry=main"},
			wantEntry: "main",
		},
		{
			name:      "结尾缺值的 -run-plugin",
			args:      []string{"-run-plugin"},
			wantEntry: "go",
		},
		{
			name:      "双横线与等号",
			args:      []string{"--run-plugin=pe", "--run-plugin-entry=go", "--mask-test=true"},
			wantKind:  "pe",
			wantEntry: "go",
			wantMask:  true,
		},
		{
			name:      "空 kind 忽略",
			args:      []string{"-run-plugin="},
			wantEntry: "go",
		},
	}
	for _, c := range cases {
		got := parseInternalArgs(c.args)
		if got.PluginKind != c.wantKind || got.PluginEntry != c.wantEntry || got.MaskTest != c.wantMask {
			t.Errorf("%s：parseInternalArgs(%q)=%+v，want kind=%q entry=%q mask=%v",
				c.name, c.args, got, c.wantKind, c.wantEntry, c.wantMask)
		}
	}
}

// TestResolveInternalModeReflectedIgnoresHostArgv 校反射/注入实例不响应宿主 argv
// 里的内部模式（宿主命令行不可信）。
func TestResolveInternalModeReflectedIgnoresHostArgv(t *testing.T) {
	args := []string{"-run-plugin=pe", "-run-plugin-entry=go", "-mask-test"}
	got := resolveInternalMode(args, true)
	if got.PluginKind != "" || got.MaskTest {
		t.Fatalf("反射实例不应响应宿主 argv 的内部模式：%+v", got)
	}
	if got.PluginEntry != defaultPluginEntry {
		t.Fatalf("反射实例应保留缺省入口：%q", got.PluginEntry)
	}
	normal := resolveInternalMode(args, false)
	if normal.PluginKind != "pe" || !normal.MaskTest {
		t.Fatalf("非反射实例应识别内部模式：%+v", normal)
	}
}
