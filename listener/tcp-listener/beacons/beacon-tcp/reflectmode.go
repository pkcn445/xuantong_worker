package main

// 本文件是反射/注入实例判定的纯比较部分（跨平台可单测）。
//
// 判定输入有两个基址：
//   - selfBase：selfImageBase() 从自身全局变量地址反查出的映像分配基址
//     （见 sleepmask_windows_amd64.go；对反射加载的载荷同样成立）；
//   - moduleBase：GetModuleHandleW(NULL) 返回的进程主模块基址。
//
// 正常启动的独立 exe，两者相等；被反射/注入进宿主的载荷，自身映像在宿主私有
// 内存里，而主模块仍是宿主 exe（notepad.exe / svchost.exe 等），两者不同。

// isReflectedImage 判断当前映像是否被反射/注入加载。
//
// 任一基址取不到时返回 false（按「非反射」处理）：此时 os.Executable() 至少
// 大概率指向自身可执行文件，维持旧行为最安全。
func isReflectedImage(selfBase, moduleBase uintptr) bool {
	if selfBase == 0 || moduleBase == 0 {
		return false
	}
	return selfBase != moduleBase
}
