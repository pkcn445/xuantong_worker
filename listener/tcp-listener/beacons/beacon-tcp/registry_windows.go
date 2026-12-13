//go:build windows

package main

import (
	"strings"
	"syscall"
	"unsafe"
)

// registryValue 读取 HKLM/HKCU/HKCR 下的一个字符串值。
//
// 早先实现用 exec.Command("reg", ...) 读注册表：在装有 360 等行为防护的主机上，
// 「powershell 拉 reg.exe」是强拦截特征，宿主进程会被直接终止（反射加载的注入
// 载荷还会把目标进程一起带走）。这里改用纯 Win32 API，不创建任何子进程。
func registryValue(key, name string) string {
	hive := syscall.Handle(syscall.HKEY_LOCAL_MACHINE)
	sub := key
	upper := strings.ToUpper(key)
	switch {
	case strings.HasPrefix(upper, `HKLM\`):
		hive, sub = syscall.Handle(syscall.HKEY_LOCAL_MACHINE), key[5:]
	case strings.HasPrefix(upper, `HKCU\`):
		hive, sub = syscall.Handle(syscall.HKEY_CURRENT_USER), key[5:]
	case strings.HasPrefix(upper, `HKCR\`):
		hive, sub = syscall.Handle(syscall.HKEY_CLASSES_ROOT), key[5:]
	default:
		return ""
	}
	subp, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return ""
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(hive, subp, 0, syscall.KEY_READ, &h); err != nil {
		return ""
	}
	defer syscall.RegCloseKey(h)

	namep, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var typ uint32
	buf := make([]uint16, 1024)
	size := uint32(len(buf) * 2)
	err = syscall.RegQueryValueEx(h, namep, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size)
	if err != nil {
		// ERROR_MORE_DATA：size 已被写成所需字节数，按它重试一次。
		if size < 2 || size > 1<<20 {
			return ""
		}
		buf = make([]uint16, size/2+2)
		size = uint32(len(buf) * 2)
		if err := syscall.RegQueryValueEx(h, namep, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
			return ""
		}
	}
	return syscall.UTF16ToString(buf)
}
