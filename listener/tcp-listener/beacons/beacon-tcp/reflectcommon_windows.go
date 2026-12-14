//go:build windows

package main

// 注入载荷公共识别：PE 反射加载走 "MZ" 开头；旧版 donut shellcode 走兼容路径。
// PE 机器类型用于在 x64 后门里区分 PE32（WOW64 x86 目标）与 PE32+（x64 目标）。

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	peMachineI386  = 0x014c
	peMachineAMD64 = 0x8664
	peMachineARM64 = 0xaa64
)

// isPEPayload 判断载荷是否为 PE 映像（反射加载格式）：注入链路的产物是
// Windows 可执行文件的 hex 文本，解码后以 "MZ" 开头；旧版监听器生成的 donut
// shellcode 不是 PE，走兼容路径。
func isPEPayload(data []byte) bool {
	return len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'
}

// peMachine 从 PE 文件头读取 Machine 字段；失败返回可读错误。
func peMachine(data []byte) (uint16, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return 0, errors.New("不是 PE 映像")
	}
	off := int(binary.LittleEndian.Uint32(data[0x3c:]))
	if off < 0 || off+6 > len(data) {
		return 0, errors.New("PE 头偏移越界")
	}
	if data[off] != 'P' || data[off+1] != 'E' || data[off+2] != 0 || data[off+3] != 0 {
		return 0, errors.New("PE 签名非法")
	}
	return binary.LittleEndian.Uint16(data[off+4:]), nil
}

// unsupportedPEPayloadMachine 统一返回不支持载荷架构的可读原因。
func unsupportedPEPayloadMachine(machine uint16) error {
	return fmt.Errorf("不支持的 PE 载荷架构：0x%04x", machine)
}
