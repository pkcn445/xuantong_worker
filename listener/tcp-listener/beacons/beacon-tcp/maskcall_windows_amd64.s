//go:build windows && amd64

#include "textflag.h"

// callMaskStub(ctx uintptr, stub uintptr)
//
// 在调用方 Go 线程上直接进入 Sleep Mask 机器码，不经过 Go 的阻塞系统调用
// 封装，也不创建独立的掩码线程；与 Cobalt Strike 的 in-thread sleepmask 一致。
// 进入前 Go 侧已挂起其它线程并校验集合；机器码返回时映像/堆已解密。
TEXT ·callMaskStub(SB), NOSPLIT, $0-16
	MOVQ	ctx+0(FP), CX
	MOVQ	stub+8(FP), AX
	SUBQ	$8, SP
	CALL	AX
	ADDQ	$8, SP
	RET
