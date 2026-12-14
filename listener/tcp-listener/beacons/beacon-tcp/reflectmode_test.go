//go:build amd64

package main

import "testing"

// TestIsReflectedImage 校反射实例判定纯函数：自身映像基址与主模块基址不同即反射；
// 任一基址取不到时按「非反射」处理（维持旧行为，避免误杀子进程隔离）。
func TestIsReflectedImage(t *testing.T) {
	cases := []struct {
		name       string
		selfBase   uintptr
		moduleBase uintptr
		want       bool
	}{
		{"独立 exe：基址相同", 0x140000000, 0x140000000, false},
		{"反射实例：基址不同", 0x7ff6a0000000, 0x7ff6b0000000, true},
		{"取不到自身基址：按非反射处理", 0, 0x7ff6b0000000, false},
		{"取不到主模块基址：按非反射处理", 0x7ff6a0000000, 0, false},
		{"两者都取不到：按非反射处理", 0, 0, false},
	}
	for _, c := range cases {
		if got := isReflectedImage(c.selfBase, c.moduleBase); got != c.want {
			t.Errorf("%s：isReflectedImage(0x%X, 0x%X)=%v，want %v",
				c.name, c.selfBase, c.moduleBase, got, c.want)
		}
	}
}
