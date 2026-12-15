# Beacon 模板加固说明（360 / EDR 行为检测环境）

本目录（`listener/tcp-listener/beacons/beacon-tcp`）的 beacon 模板已针对 360 的
进程行为 / 内存扫描 / 注入拦截做过两轮加固。第一轮（2026-12-13）解决「子进程与
命令行特征」；第二轮（2026-12-14）增加**直接系统调用层 + 睡眠混淆（Sleep Mask）**，
并把注入链路全部改为 Nt 直接调用。文件与 C2 上实际部署验证过的 `beacon-src` 一致。

> **2026-12-15（1.9.0）增量**：增加逐进程架构上报（`proc_arch_v1`，`arch: x86/x64`）、
> PE32 反射加载（`reflectload_pe32_windows.go`）、`windows/386` 的 `proc_inject_v1` /
> `proc_clone_v1` 与 Nt 优先远程原语（`inject_windows_other.go`）；x64 后门可注入/克隆
> WOW64 x86 目标，386 后门只处理 x86 目标。2026-12-15 在 win10_360 上以 386 载荷
> 克隆 `360leakfixer`（x86）并由克隆进程向原始 `360leakfixer` 执行 0xB4 均成功；
> 详见 `docs/win10_360_x86_injection_20261215.md`。386 构建无 Sleep Mask / x64 Nt 层。

## 一、改动文件总览

| 文件 | 改动 |
|---|---|
| `ntdll_windows_amd64.go`（新增） | 从磁盘干净副本恢复 ntdll（unhook）；解析导出表取 SSN；生成「间接系统调用」跳板（mov r10,rcx / mov eax,SSN / jmp ntdll 的 syscall;ret）；提供 NtOpenProcess/NtOpenThread/NtAllocateVirtualMemory/NtProtectVirtualMemory/NtWrite·ReadVirtualMemory/NtFreeVirtualMemory/NtCreateThreadEx/NtSuspend·ResumeThread/NtDelayExecution/NtQuerySystemInformation/NtQueryInformationProcess/NtSetInformationThread 封装；防调试（ThreadHideFromDebugger / QueryInformationProcess 检测，仅记录） |
| `sleepmask_windows_amd64.go`（新增） | 睡眠混淆：自定位映像（VirtualQuery 锚点，兼容反射加载）→ 解析节表 → 打开同进程线程句柄 → **调用方预挂起其它线程 + 校验 → 在调用方线程直接进入 in-thread 机器码（`callMaskStub`）：加密各节/选定堆页 → NtDelayExecution → 解密 → 返回**；**堆加密**：默认 `auto→needles`（只加密 PSK/C2/主机名等敏感页），`full` 为显式 opt-in；`sleepContext` 在空闲时启用混淆、任务执行期间自动降级；启动随机延迟；控制台 Ctrl+C 忽略；**1.9.2 起生成载荷默认开启（`lateral.builder.disable_sleep_mask` 可关闭）** |
| `proc_windows.go`（新增） | 进程快照公共实现：**NtQuerySystemInformation 优先**、Toolhelp32 兜底；进程路径/账户/会话读取；模板进程定位；隐藏窗口建进程 |
| `proc_nt_windows_amd64.go`（新增） | `collectProcessesNt`：直接系统调用取 SYSTEM_PROCESS_INFORMATION 链表（PID/PPID/映像名/会话），无子进程、无 Toolhelp 快照句柄 |
| `inject_windows_amd64.go`（新增） | 注入原语：OpenProcess/远程分配/写/改保护/远程线程全部走 Nt 直接调用；远程内存先 RW 写入再按节改 RX，不再申请 RWX |
| `inject_windows_other.go`（1.9.0 更新） | 386 注入/远程内存原语：优先直调 ntdll 的 NtAllocate/NtWrite/NtRead/NtProtect/NtFree/NtCreateThreadEx，失败回落 kernel32；实测纯 kernel32 路径向 360 克隆镜像起线程被拒，Nt 优先通过 |
| `stealth_windows_other.go` / `stealth_other.go`（新增） | 非 x64 Windows / 非 Windows 的睡眠与启动兼容实现 |
| `registry_windows.go`、`registry_other.go` | 注册表读取用 advapi32 API（去掉 `reg.exe` 子进程） |
| `spawn_windows.go` | 0xA1 无参 `cmd.exe /Q /D` + stdin 送命令 + 隐藏窗口 + 父进程伪造；0xB2 隐藏启动 + 父进程伪造；删除了 wmic/tasklist 兜底 |
| `hidecmd_windows.go` / `hidecmd_other.go`（新增） | 子进程统一无窗口属性：`hideChildCommand()` = `CREATE_NO_WINDOW` + `STARTF_USESHOWWINDOW/SW_HIDE`；覆盖命令执行、终端、插件执行、插件子进程 |
| `console_windows.go` / `console_other.go`（新增） | `hideConsoleWindow()`：默认 GUI 子系统下空转；控制台调试版脱离控制台（`GetConsoleWindow`+`FreeConsole`，不用窗口隐藏 API；`XT_KEEP_CONSOLE=1` 可保留） |
| `spawn_other.go` | 非 Windows 的 `/bin/sh -c` 实现 |
| `procops_windows.go` | 0xAA/0xA3/0xB4 改为调用 `inject_windows_*.go` 的封装（x64 走 Nt 直接调用） |
| `reflectload_windows.go` | x64（PE32+）反射加载：Nt 远程分配/写入/改保护 + NtCreateThreadEx；映射后按节恢复页保护（1.9.0 起 build tag 为 `windows && amd64`） |
| `reflectload_pe32_windows.go` / `reflectcommon_windows.go` / `reflectdispatch_windows_{amd64,386}.go`（1.9.0 新增） | PE32 反射加载：节映射、HIGHLOW 重定位、目标/模板 32 位模块导出解析（含 forwarder）、按节保护、入口线程；x64 按 PE machine 分派 PE32/PE32+，386 只接受 PE32；克隆时用模板模块表解析导入 |
| `proc_windows.go`（1.9.0 更新） | 新增 `winArch`/`winArchHandle`：`IsWow64Process2` 优先、`IsWow64Process` 回退（386 后门用当前进程是否 WOW64 判断原生 x64）；进程快照逐项写真实 `arch` |
| `arch_windows_test.go` / `reflectload_pe32_windows_test.go` / `inject_pe32_integration_test.go`（1.9.0 新增） | 架构判定、PE32 解析/构造、PE machine 派发、env-gated 目标机 PE32/PE 注入与克隆集成自测 |
| `tasks.go` | 进程快照切到原生实现（不再拉 tasklist/wmic）；`collectProcessesWindows` 只调用原生采集 |
| `executor.go` | 新增 `taskBusy` 计数：任务执行期间睡眠混淆自动降级（避免挂起线程拖慢任务、避免任务新起线程撞上加密窗口） |
| `client.go` | 空队列休眠与重连退避改为 `sleepContext`（NtDelayExecution / Sleep Mask） |
| `main.go` | 启动最早期反射实例判定与内部参数预解析（嵌入配置仍跳过 `flag.Parse`，但 `-run-plugin` 可达；`-mask-test` 仅手工空配置构建）；仅非反射实例调用 `hideConsoleWindow()`（无黑窗）；随后 `stealthStart`；首次回连前随机延迟；新增内部自检开关 `-mask-test` |
| `config.go` | 新增 `disable_sleep_mask`、`sleep_mask_heap`（auto/full/needles/off）、`startup_delay_seconds` 配置项（缺省：混淆开启、堆模式 auto、启动延迟 2s）；`jitter_percent` 省略时补 20（显式 0 保留关闭抖动） |
| `reflectmode.go` / `reflectmode_windows_amd64.go` / `reflectmode_other.go`（新增） | 反射/注入实例判定：`selfImageBase()` 与 `GetModuleHandleW(NULL)` 比较；其它平台 stub 恒 false |
| `internalargs.go`（新增） | 嵌入配置载荷的内部参数轻量预解析（`-run-plugin` / `-run-plugin-entry`；`-mask-test` 仅解析层保留，嵌入分支不消费），忽略宿主 argv 的其它参数 |
| `plugin_windows.go` / `pluginchild.go` / `plugin.go` | PE 插件映射逻辑抽为 `mapPEPlugin`；新增 `runPEPluginRegistered`（反射实例进程内回退：登记输出、0xAB kill、单会话位）；`isolatedPE*` 在反射实例下回退，不通过 `os.Executable()` 启动宿主 exe |

## 二、关键设计点

### 2.1 直接/间接系统调用（绕用户态 hook）

- 磁盘上的 `ntdll.dll` 未被 hook，从中解析每个 `Nt*` 导出的系统调用号（SSN，
  标准 prologue `4C 8B D1 B8 <u32>`；异常时用 Halo's Gate 按相邻导出反推）。
- 用干净节数据恢复内存 ntdll 的可执行节（unhook），普通 Win32 调用也回到原始代码。
- 敏感调用不用 ntdll 函数入口，而是自建跳板：
  `mov r10, rcx; mov eax, SSN; mov r11, <ntdll 内 syscall;ret 地址>; jmp r11`。
  syscall 指令仍位于 ntdll（规避「非模块内 syscall」类检测），用户态 hook 完全不执行。
- 跳板与 Nt 层不可用时全部降级回 kernel32，不影响功能。

### 2.2 睡眠混淆（Sleep Mask）

- **执行模型（1.9.2 起，参考 Cobalt Strike in-thread sleepmask）**：Go 侧准备
  排除范围/上下文/句柄/页保护 → 调用方**预挂起除自身外的全部线程**并静置 50ms →
  校验线程集合 → 调用方线程通过 `maskcall_windows_amd64.s` 直接 `CALL` 进入
  机器码（不创建掩码线程、不走 Go 阻塞系统调用封装）→ 机器码在同一线程上执行
  **加密映像/选定堆页 → NtDelayExecution → 解密 → 返回** → 调用方恢复预挂起
  线程、恢复页保护。加密窗口内调用方在裸机器码中，其它 Go 线程已挂起；既不会
  撞上 Go 堆锁/GC，也不会因 Go runtime 误判 M 阻塞而在窗口内新起 M 线程。
  Cobalt Strike 的 `sleep_mask` 由 Beacon 线程自己执行 mask→sleep→unmask，且只
  加密 `ALLOCATED_MEMORY` 中的映像节与 `HEAP_RECORD` 显式堆记录；本实现对齐
  “in-thread + 显式/选定范围”两点（见 CS Sleep Mask Kit / Sleepmask-VS 文档）。
- **为什么不再用独立掩码线程（1.9.1 教训）**：1.9.1 用独立掩码线程 + 逐个
  `NtSuspendThread`，在线程集合检查之后仍可能出现新的 OS 线程（现场观测到
  `Wait/LpcReply` 新线程），它不在句柄/排除列表中；全私有堆加密会把它的栈/TEB
  一并加密，表现为约 20–30s 的 `0xC0000005`/`0xC0000096`/`0xC000001D`/
  `0xC0000409` 静默退出。1.9.1 先做了预挂起/校验/整段栈排除并临时默认关闭
  生成载荷睡眠混淆；1.9.2 改为 in-thread 并收窄默认堆范围后重新默认开启。
- **映像节范围**：有文件内容的部分（`min(VirtualSize, SizeOfRawData)`）；纯 bss/
  未初始化零尾跳过。PE 头页单独加密（不能与 `.text` 合并成一段：`VirtualProtect`
  的“旧保护”取的是整段第一页属性，合并后恢复会把 `.text` 变成不可执行）。
- **堆加密（1.9.2 调整）**：
  - `auto`（缺省）：采用 **needles**（1.9.2 起；不再因私有内存小就全堆加密）。
    只扫描私有内存中的 PSK、C2 地址、主机名、用户名等敏感字符串，加密命中及
    相邻页（每轮重扫）；不会把未知/新起 OS 线程的栈或系统私有页整体加密；
  - `full`：显式 opt-in 的全私有堆加密；实测仍可约 30s 复现竞态（新线程栈被
    一并加密），不建议在需要长期在线的目标使用；`off`：只加密映像节；
  - 必须排除：自身映像分配、上下文 arena、机器码页、PEB、各线程 TEB 与线程栈
    （含 DeallocationStack 起的整段栈保留区）、掩码线程自身的 TEB/栈、
    `KUSER_SHARED_DATA`（0x7FFE0000，内核共享只读页——实测加密它会让掩码线程
    立刻异常退出）；
  - 上下文/句柄/范围数组放在独立的 `VirtualAlloc` arena（0x8000），不能放 Go 堆
    （全堆加密会把它自己加密）。
- **页保护**用 `PAGE_EXECUTE_READWRITE`（加密期间 `.text` 必须保持可执行），
  结束后按保存的旧保护恢复。
- **密钥流**：64 位种子 + 每字节 LCG 推进，加解密同一段机器码（对称可逆）。
- **可定位反射加载载荷**：`GetModuleHandle(NULL)` 对反射加载的 PE 不适用，
  用 `VirtualQuery(自身全局变量地址)` 取分配基址再校验 MZ/PE 头。
- **风险控制**：任务执行期间（`taskBusy>0`）自动退化为普通 NtDelayExecution；
  任何一步失败回退普通睡眠；1.9.2 起生成载荷**默认开启** Sleep Mask，
  `tcp.json` 的 `lateral.builder.disable_sleep_mask=true` 可关闭；手工配置可用
  `disable_sleep_mask`/`XT_NO_SLEEP_MASK=1` 关闭。线程集合校验之后仍可能出现
  新 OS 线程，这是当前残余窗口；`needles` 默认不会加密其栈，但若它执行到加密
  映像仍可能异常，需持续观察。
- **自检**：`beacon-tcp -mask-test` 会反复「打印标记 → 混淆睡眠」，配合外部
  `maskscan` 工具可验证睡眠期间映像内读不到标记（见 `tools/maskscan/` 说明与
  `docs/winapi-sleepmask-hardening-20261214.md`）。

### 2.3 注入链路（0xB4 / 0xA3）

- x64 后门远程内存操作走 Nt 直接调用：NtOpenProcess / NtAllocateVirtualMemory /
  NtWriteVirtualMemory / NtProtectVirtualMemory / NtCreateThreadEx；
  用户态对 VirtualAllocEx/WriteProcessMemory/CreateRemoteThread 的 hook 不再生效。
- 1.9.0 起支持 WOW64 x86 目标与 386 载荷：x64 后门按目标 PE machine 走 PE32+ 或 PE32
  loader；386 后门用 `inject_windows_other.go` 的 Nt 优先原语（失败回 kernel32），
  只接受 x86 目标。目标 `arch` 由 0xA2 快照上报、master 自动选择载荷。
- 远程内存先 `PAGE_READWRITE` 写入、再按 PE 节改成 RX/RW/R，避免 RWX 远程分配特征。
- 克隆（0xA3）仍用挂起进程 + 注入入口线程 + 终止挂起主线程；
  注入（0xB4）目标建议用后门自己派生的进程（0xB2），父进程/令牌一致、成功率最高。
  32 位模板克隆时，PE32 导入解析使用模板进程的 32 位模块表（挂起子进程模块表可能为空）。
- 2026-12-15 实测：0xA3 克隆 360leakfixer（x86）成功；由 386 克隆后门（360leakfixer
  镜像）向原始运行中的 360leakfixer 执行 0xB4 成功。该 0xB4 成功依赖调用方身份与
  Nt 直调，不能推广为任意调用方；非 360 镜像调用方的拒绝结论仍见
  `docs/win10_360_selfprocess_injection_20261214.md`。

### 2.4 进程快照（0xA2）

- `NtQuerySystemInformation(SystemProcessInformation)` 直接系统调用：一次拿全
  PID/PPID/映像名/会话；再按需 OpenProcess 补路径与账户。
- 不创建 Toolhelp 快照、不拉 wmic/tasklist 子进程（360 强拦截点）。
- 失败才回退 Toolhelp32；Windows 上不再有任何子进程采集路径。

### 2.5 无控制台窗口（GUI 子系统）

- **黑窗根因**：Go 在 Windows 上默认把 PE 子系统编成 CONSOLE(3)，双击/被投放
  执行时系统会给进程分配控制台窗口，就是那个黑色窗口。
- **方案**：监听器生成载荷时对 Windows 目标追加 `-H=windowsgui`，PE 子系统
  变成 GUI(2)——系统**根本不创建控制台**。这是编译期行为，运行期一次窗口隐藏
  API 都不调用（不碰 `ShowWindow` / `SetWindowPos` / `EnumWindows` /
  `FreeConsole`），360/EDR 没有“隐藏窗口”行为可判定。
- 生成器菜单新增编译选项 `console`（默认不选，仅调试用）：勾选后保留控制台
  窗口，便于本地排障。
- **子进程**：GUI 宿主自身没有控制台，若按默认方式启动 `cmd.exe` /
  `powershell.exe` / 插件 exe 等控制台程序，Windows 会为子进程新分配一个
  控制台窗口（黑窗闪一下）。所有 Windows 子进程创建点统一走
  `hideChildCommand()`：`CREATE_NO_WINDOW` + `STARTF_USESHOWWINDOW/SW_HIDE`，
  覆盖 0xA1/0xB2、终端、落盘插件、PE 插件子进程。
- 运行期兜底 `hideConsoleWindow()`：默认 GUI 构建下 `GetConsoleWindow()` 返回 0
  直接空转；只有操作员手工编译控制台调试版时才脱离控制台（可 `XT_KEEP_CONSOLE=1`
  保留），依然不用窗口隐藏 API。

### 2.6 注入/反射实例功能对齐

生成载荷经 `-overlay` 注入配置后会出现「注入实例 ≠ 独立二进制」的功能缺口，
本轮（2026-12-14）补齐：

- **嵌入配置下的 PE 插件子进程入口可达**：嵌入配置路径仍跳过 `flag.Parse`（宿主 argv
  不可信，未知参数会触发 `os.Exit(2)` 带走宿主），但先经 `internalargs.go` 的轻量预解析
  识别 `-run-plugin=<kind>` / `-run-plugin <kind>`、`-run-plugin-entry=<entry>`。
  PE 插件子进程隔离（父进程用 `os.Executable()` + `-run-plugin=pe -run-plugin-entry=<entry>`
  启动同一 exe）因此在生成载荷里恢复可用；手工/空配置构建仍保留原 flag CLI 行为。
  `-mask-test` 只保留在手工空配置构建的 `flag.Parse` 路径：嵌入分支**不引用**自检入口，
  否则链接器会把 `maskSelfTestMarker` / `XT_MASK_*` 调试串保留进所有生成载荷，增加静态特征。
- **反射/注入实例判定**：`reflectmode_windows_amd64.go` 比较 `selfImageBase()`（VirtualQuery
  反查自身映像分配基址，对反射加载成立）与 `GetModuleHandleW(NULL)`（宿主主模块基址）；
  两者不同即判定为 reflected，其它平台恒为 false。判定不依赖 `ntInit`，可在启动最早期
  调用。反射实例的宿主 argv 不可信，因此不响应其中的 `-mask-test` / `-run-plugin`。
- **PE 插件回退进程内**：独立 exe 仍走子进程隔离（CRT/TLS 差异导致的崩溃只影响子进程）；
  反射实例里 `os.Executable()` 指向宿主 exe（notepad/svchost 等），子进程隔离会把宿主
  重新拉起，因此回退 `runPEPluginRegistered`（进程内映射 + 登记表输出 + 0xAB kill +
  与 BOF 共用单会话位，超时语义与 BOF 一致）。已知限制：进程内执行时插件原生崩溃可能
  带走宿主；`TerminateThread` 与 BOF 一样是尽力而为，被杀线程持有的锁不会释放。
- **宿主副作用门控**：反射实例跳过 `hideConsoleWindow()`（避免 `FreeConsole` 摘掉宿主
  控制台）；`stealthStart()` 保留（睡眠混淆需忽略 Ctrl+C、注入实例依赖 Nt 直接调用层），
  已知副作用是宿主控制台的 Ctrl+C 会被忽略。
- **jitter 缺省**：`config.applyDefaults` 在 JSON 省略 `jitter_percent` 时补 20（与
  `-init` / 生成器一致）；显式写 0 仍表示关闭抖动（`UnmarshalJSON` 记录键是否出现）。

## 三、构建（go 1.20 / Win7 兼容）

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H=windowsgui" -o beacon.exe .
GOOS=windows GOARCH=386   CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H=windowsgui" -o beacon-386.exe .
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o beacon-linux .
```

监听器生成载荷时自动带 `-H=windowsgui`（Windows 目标）；手工构建若要看控制台
输出，去掉 `-H=windowsgui` 或加编译选项 `console`。

- 模块声明 go 1.20，只用标准库；Windows 7 目标必须用 go 1.20 工具链编译。
- `windows/386` 可编译并已接入注入/克隆、PE32 反射加载、逐进程架构与 C2（无 Sleep Mask /
  x64 Nt 层）；`windows/arm64` 仍仅能编译（无注入实现，不声明相关 caps）。
- 单元测试：`GOOS=windows GOARCH=amd64 go test ./...` 与
  `GOOS=windows GOARCH=386 go test ./...`；可选的注入/克隆自测：
  `XT_INJECT_PE=<x64 PE> go test -run TestInjectPELocal .`、
  `XT_PE32_TARGET_PID=<x86 PID> XT_PE32_PAYLOAD=<386 PE> go test -run TestInjectPE32Integration .`、
  `XT_PE32_CLONE_TEMPLATE_PID=<x86 PID> XT_PE32_CLONE_PAYLOAD=<386 PE> go test -run TestCloneInjectPE32Integration .`
  （均默认跳过，需在测试机人工设置环境变量）。

## 四、部署位置（C2）

- 节点部署目录下的 `beacon-src/`（当前为第三轮加固 + 无窗口加固后的源码）
- 同级的 `tcpproto/` 是 beacon 模块 `replace` 的线协议模块；同步脚本会把
  `beacons/tcpproto` 一并复制过去。
- 备份：`beacon-src.bak-20261213`（首次加固前）、`beacon-src.bak-20261213b`
  （第一轮加固后）、`beacon-src.bak-<时间戳>`（每次部署前自动备份）。
- 监听器生成载荷时直接使用该目录（`tcp.json` 的 `lateral.builder.beacon_src`）。

## 五、验证结果（摘要）

| 环境 | 项目 | 结果 |
|---|---|---|
| Windows 10 开发机 | 单元测试（ntdll/SSN/跳板/混淆/注入） | 全部通过 |
| Windows 10 开发机 | 外部扫描器：Sleep Mask（映像 + 堆） | **睡眠期间总命中 0**；清醒时命中 6（1 映像 + 5 堆副本） |
| Windows 10 开发机 | 堆模式 full 开销 | 15.8MB 堆 / 32 区域，3s 睡眠额外 ~59ms |
| Win7 RTM（实验环境） | go1.20 构建运行、上线、命令、0xA2 | ✅ |
| Win7 RTM | `-mask-test` + 外部扫描（full 堆模式） | SLEEPING 31 采样 **总命中 0**；AWAKE 命中 1（映像内） |
| Win10 + 360 主动防御（实验环境） | 无文件上线、命令、0xA2（135 进程） | ✅ 无 tasklist/wmic 子进程 |
| 同机 | 0xB4 注入自派生 notepad | ✅ 注入成功、新主机上线并执行命令 |
| 同机 | 0xA3 克隆 notepad | ✅ 克隆成功、新主机上线 |
| 同机（v3，宿主 powershell） | 堆模式 auto→needles | 扫描 5 个敏感串 / 81 页（33 万字节），每轮约 120ms；PSK 字符串在睡眠窗口内扫描命中 0，清醒窗口命中 |
| Win10 开发机 | `-H=windowsgui` / 控制台调试构建 | PE 子系统分别 = 2 / 3；GUI 版运行无崩溃 |
| 生成载荷（v1.8.2） | 平台 `implant.generate` trojan | PE 子系统 = **GUI(2)**；6,176,768 字节；sha256 `27dbc12e…` |
| Win7 RTM / Win10+360 | v1.8.2 生成的无窗口 trojan | 启动无黑窗、无 conhost 子进程；上线、`host.cmd` 正常（`NO-WINDOW-GUI-OK`） |
| Win7 RTM | `kick` 掉线重连 + 睡眠混淆 | 修复前：重连后 `0xC0000005`/冻结；修复后：自动重连，连续多轮混淆正常 |
| Win10+360 | v1.8.2 无窗口 trojan `kick` 重连 | 掉线后自动重连，命令通道正常；进程 `MainWindowHandle=0`、无子进程窗口 |
| Win10 19045 + 360 14.0.1.1530 | 1.9.1 默认生成 trojan（Sleep Mask 关闭），默认文件名直接 WMI 启动（父进程 `WmiPrvSE`；360Tray/ZhuDongFangYu 运行中） | 修复前约 24–30s 退出或执行一条指令后掉线；默认关闭后 90s 在线，`whoami` 与 A2 成功 |
| Win11 26200（Defender RTP 关闭） | 1.9.1 默认生成 trojan（Sleep Mask 关闭），默认文件名 80s | 修复前默认名多次约 30–36s 退出；关闭睡眠混淆后通过 |
| Win11 26200 | 1.9.1 睡眠混淆预挂起加固构建（opt-in） | 多轮 80–90s 通过；新构建仍约 30s 复现 `0xC0000005`，残余竞态未消除 |
| Win10 19045 + 360 14.0.1.1530 | 1.9.2 默认生成 trojan（in-thread + auto→needles），默认文件名直接 WMI 启动（父进程 `WmiPrvSE`；360Tray/ZhuDongFangYu/safesvr 运行中） | >10min 在线（含监听器升级重启后自动重连），`whoami` 与 A2 成功 |
| Win11 26200（Defender RTP 关闭） | 1.9.2 默认生成 trojan（in-thread + auto→needles），默认文件名多轮各 100s | 全部通过 |
| Win11 26200 | 1.9.2 显式 `sleep_mask_heap=full`（opt-in） | 仍可约 30s 复现 `0xC0000005`，不作为缺省 |

详细时间线、任务 ID、审批记录见 `docs/winapi-sleepmask-hardening-20261214.md`。

## 六、已知限制

- 堆加密默认 `needles` 依赖“敏感字符串清单”：未列入清单的堆数据（如任务输出、
  插件缓冲）不在加密范围；需要更彻底时显式用 `sleep_mask_heap=full`，但全私有堆
  加密会把新起 OS 线程栈/系统私有页一并加密，实测可约 30s 崩溃，长期在线目标不
  建议使用。
- 加密窗口内若有内核向用户堆页写入（未完成的异步 I/O、控制台输入等），解密会
  把内核写入的内容一起 XOR 掉。正常空闲心跳期间没有未完成 I/O，任务执行期间
  混淆已禁用，因此实际风险很低；但长期运行建议关注。
- 混淆窗口内 `.text` 为 RWX：内容已加密，但「RWX 页」本身可能被高级 EDR 标记。
- 1.9.2 改用 in-thread 机器码（不创建掩码线程、不走 Go 阻塞 syscall 封装）并把
  默认堆范围收窄为 `needles`，显著缩小了“检查后新 OS 线程”窗口；但该窗口并非
  数学零风险（Go runtime 进行中的创建或系统/安全软件仍可能产生新线程）。如遇
  异常，可设 `lateral.builder.disable_sleep_mask=true` 或手工
  `disable_sleep_mask=true` 关闭混淆。
- 直接系统调用只绕**用户态** hook；360/EDR 的内核回调（PsSetCreateThreadNotify、
  内存操作审计等）仍能看到跨进程注入。360 环境下注入成功不代表所有 EDR 都能过。
- 无窗口是**编译期 PE 子系统**行为，不是运行期隐身：进程、命令行、网络连接仍
  可被内核/EDR 观察到；自行手工构建控制台版（或勾选 `console` 选项）会重新出现
  黑窗，仅限调试。
- 控制台 Ctrl+C 被忽略（避免混淆期间触发 Go 信号处理）；下线请用 0x001 任务。
- 防调试只记录不退出（避免误杀正常环境）。
