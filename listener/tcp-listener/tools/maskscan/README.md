# maskscan — 睡眠混淆（Sleep Mask）外部验证工具

读取目标进程的已提交内存，统计指定标记（marker）的出现次数与命中地址，用于验证
后门模板的睡眠混淆是否真的让「映像内容」在睡眠期间不可见。

## 构建

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o maskscan.exe .
```

> 注意：目标机是 Windows 7 时，必须用 **go 1.20** 工具链编译（go 1.21+ 的产物在
> Win7 上会报「不是有效的 Win32 应用程序」）。

## 用法

```text
maskscan <pid> <marker> [durationSeconds] [phaseFile] [imageBaseHex] [imageSizeHex]
```

- `phaseFile`：由被测进程写出的阶段文件（`AWAKE` / `SLEEPING`）；后门自检模式
  （`beacon-tcp -mask-test`）在设置 `XT_MASK_PHASE_FILE` 后会持续更新它。
- `imageBase/imageSize`：被测进程的映像范围（十六进制），用于区分「映像内命中」
  与「堆上副本命中」。

## 示例（在 Win7 被测机上）

```bat
set XT_MASK_PHASE_FILE=%TEMP%\maskphase.txt
start "" /b beacon.exe -mask-test
:: 从输出里拿到 pid 后：
maskscan.exe <pid> XT_IMAGE_ONLY_MARKER_7b2e84c1d5a90f632e41 8 "%TEMP%\maskphase.txt" 0x400000 0x64A000
```

预期输出（Sleep Mask 生效）：

```text
phase=SLEEPING hits=0 inImage=0 ...
phase=AWAKE    hits=3 inImage=1 ...
汇总：AWAKE 采样=19 命中=19 映像内命中=19；SLEEPING 采样=27 命中=0 映像内命中=0
```

带堆加密（默认 auto 且进程私有内存 ≤64MB，或 `XT_SLEEP_MASK_HEAP=full`）时，
睡眠期间连**堆上的字符串副本**也一起被加密，因此 `hits` 应为 0；
只加密映像节（`XT_SLEEP_MASK_HEAP=off`）时睡眠期间通常还能命中堆副本。
