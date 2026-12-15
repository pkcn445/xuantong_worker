# TCP 监听器免杀技术开发指南

> 基线：`tcp-listener` **1.9.2**（`spec=tcp/v1`，配套 `beacons/beacon-tcp`、`beacons/tcpproto`），2026-12-15；1.8.3 加固内容仍是本文主体，1.9.0 增量见 §0.2，1.9.1/1.9.2 Sleep Mask 修复见 §0.3、§0.4。
> 读者：准备新增 listener 节点、为其编写载荷生成器 / 配套后门，或要把 Windows 载荷加固迁移到新协议的开发者。
> 适用范围：`listener/tcp-listener` 已验证的 **Windows x64 / x86（WOW64）** 路线（Win7 RTM、Win10 19045 + 360 主动防御）；Windows 386 已具备 C2 基础功能与 x86 注入/克隆（2026-12-15 实测），但无 Sleep Mask / x64 Nt 层，Win7 32 位未实机验证；Linux 与 Windows arm64 仍只保证基础功能，不在本文加固范围内。
> 合规边界：本文的“免杀”指在**取得明确书面授权的资产与隔离实验环境**中，降低静态文件、进程行为、内存扫描和网络流量等检测面的工程手段。它不承诺对任何 AV/EDR/沙箱不可检出，也不构成对未授权使用的授权。仓库与平台既有免责声明同样适用。

本文是**开发指导**，不是新版测试报告。它回答三个问题：

1. TCP 监听器 1.9.2 已经做了哪些反检测设计，分别解决什么检测面、代价和边界是什么；
2. 哪些实现可以直接复用到其他 listener，哪些与 XTLP/TCP 强耦合，哪些只是运营建议；
3. 如何在自己的监听器上验证，避免把“某个 AV 某次没报”当成加固成功。

> 标注约定：正文没有特别标注的，是当前代码或仓库事实；“建议 / 待办 / 未实现”会明确写出。旧的实测报告、`HARDENING.md` 与代码有少量漂移时，**以当前代码为准**（见 §7.4）。

---

## 0. 最短路径

- **要马上开新监听器**：先看 §6.2 复用矩阵和 §6.5 检查单，再按 §6.4 的顺序接入；原理按需回查 §2–§4。
- **只想了解 TCP 现有能力**：读 §1 的分层表，然后跳到 §7.1 的“常见说法 vs 准确说法”。
- **准备做测试**：重点读 §5；不要漏掉“maskscan 是自研验证工具、不是 360 扫描器”这一限制。
- **准备改生成器**：先读 §0.1（1.8.3 更新）、§0.2（1.9.0 x86/自动选型更新）、§0.3（1.9.1 睡眠混淆竞态加固）、§0.4（1.9.2 in-thread Sleep Mask 与 Cobalt Strike 对照）、§2.1 的“编译契约”和 §2.3 的“当前缺口”，尤其是配置注入、反射实例行为与静态构建元数据这几项。

**先记住五条结论：**

1. 这轮加固最有效的不是“加壳”，而是**砍行为特征**：去掉 `reg.exe` / `wmic` / `tasklist`，命令不再整条出现在命令行里，命令/程序执行的父进程不再直接挂在后门宿主下，远程内存不再申请 RWX（注：0xA3 克隆进程仍以后门宿主为父进程）。
2. **无窗口是编译期行为**（PE 子系统 GUI），不是运行期隐身；直接系统调用只绕用户态 hook，内核回调、ETW、内存审计仍然看得到。
3. **Sleep Mask 是内存扫描对抗**，不是密码学保密；它保护“睡着的后门”，但不掩盖进程、连接、启动时序，也不保证覆盖全部堆。
4. **网络侧是 TCP 监听器当前最薄弱的环节**：XTLP/1 的安全设计（PSK、HKDF、AES-256-GCM、防重放、严格序号）扎实，但没有 TLS、HTTP 伪装、流量填充或强时序混淆，握手元数据还是明文；1.8.3 起生成载荷已注入 `jitter_percent=20`，但重连退避仍固定 20% 抖动，且没有强时序混淆。
5. **复用的主体在后门模板（§3）和生成器契约（§2）**，不是 XTLP 线协议；新监听器应把“协议/任务/配置”与“宿主侧加固工具包”分开，避免复制一个协议后再复制一份 fork。

### 0.1 1.8.3 更新摘要（相对 1.8.2）

1.8.3 修复了「生成载荷/注入实例与手工二进制功能不等价」的一组缺口，**本文正文已按 1.8.3 代码更新**；若个别旧句仍写 1.8.2 行为，以本节与当前代码为准：

- **生成配置完整注入**：`trojan`、`windows_shellcode`、横向叶子统一从
  `GeneratePayloadReq.file_meta_json` 提取 `file_node.plugin_route`（`routes[1]`）与
  `push_route`（`routes[2]`），并补齐 `sleep_seconds=5`、`jitter_percent=20`、
  `startup_delay_seconds=2`、`sleep_mask_heap=auto`。缺路由/非法 meta_json 时**生成直接
  失败**（不再产出“能上线但 0xA8/0xA5/0xA6 不可用”的载荷）。`stager`（`payload` 服务）
  没有 `file_meta_json` 上下文，仍不带 `file_node`（见 §2.3）。
- **嵌入配置下 `-run-plugin` 可达**：启动最早期的 `internalargs.go` 预解析只识别
  `-run-plugin` / `-run-plugin-entry`，不把宿主 argv 交给 `flag.Parse`；因此生成载荷的
  PE（bof-pe）插件子进程隔离恢复可用。`-mask-test` **仍只在手工空配置构建中可用**：
  嵌入分支不引用自检入口，避免 `maskSelfTestMarker` / `XT_MASK_*` 调试串进入正式载荷。
- **反射/注入实例识别与 PE 回退**：`selfImageBase()` 与 `GetModuleHandleW(NULL)` 比较判定
  反射实例；反射实例的 bof-pe 插件改为**进程内执行**（`runPEPluginRegistered`，接入 0xAB
  输出/kill/单会话位），不再用 `os.Executable()` 把宿主 exe 当子进程拉起。已知代价：插件
  原生崩溃可能带走宿主。
- **宿主副作用**：反射实例跳过 `hideConsoleWindow()`（避免 `FreeConsole` 摘掉宿主控制台）；
  `stealthStart()` 仍保留（睡眠混淆需忽略 Ctrl+C、注入链路依赖 Nt 直调），已知副作用是
  宿主控制台 Ctrl+C 会被忽略。
- **jitter 缺省**：`config.applyDefaults` 在 JSON 省略 `jitter_percent` 时补 20；显式写 0
  仍表示关闭抖动（`UnmarshalJSON` 探针区分“省略/显式 0”）。
- **实测**：win10_360（360 主动防御开启、360 出站隔离）上，生成 trojan 与 `host.inject`
  注入 notepad.exe 的实例均成功加载 0xA8 BOF/PE 插件与 0xA5/0xA6 文件面；注入实例的 PE
  插件 `BeaconGetProcessId` 与宿主 PID 相同（进程内回退生效）。测试细节见
  `docs/win10_360_injection_plugin_parity_20261214.md`（本地实测报告，不入库）。

### 0.2 1.9.0 更新摘要（2026-12-15，x86 注入/反射加载与自动选型）

1.9.0 在不改变 XTLP/1 线协议与既有加固结构的前提下，补齐了 Windows x86 目标与 386 载荷支持；**本文正文中仍写“仅 x64 / 未做 WOW64 校验”的旧句，涉及注入/克隆与架构判定时以本节和 §3.5 的 2026-12-15 补充为准**：

- **生成器 / 菜单**：`windows_shellcode` 在 `windows/amd64` 与 `windows/386` 均启用；按请求的 `arch` 用 go 工具链编译对应后门（PE32+ / PE32）；产物元数据 `extra` 的架构段为实际 `targetArch`（`operator|386|beacon_id`）。arm64 与非 Windows 仍禁用/拒绝（见 `listener/tcp-listener/README.md` §5.1 与 1.9.0 CHANGELOG）。
- **逐进程架构上报**：beacon 进程快照 v2 的 `arch` 从“全写成 `runtime.GOARCH`”改为逐进程判定：`IsWow64Process2` 优先（区分 ProcessMachine/NativeMachine），Win7 无该导出时回退 `IsWow64Process`（386 后门用当前进程是否 WOW64 区分原生 x64）。Windows 后门新增 `proc_arch_v1`。实测 360 的 5 个进程全部上报 `x86`，原生 x64 进程为 `x64`，SysWOW64 的 `WmiPrvSE.exe` 为 `x86`。
- **master 自动选型**：`host.inject` / `host.clone` 从最近一次进程快照读取目标 PID 的 `arch`：`x86→386`、`x64→amd64`；缺失/非法/目标不在快照时返回可读 400（要求刷新进程列表）；`amd64` 主机可注入 x64/x86 目标，`386` 主机仅可注入 x86 目标；无 `proc_arch_v1` 的旧后门回退主机 `Cpu`。master 把判定结果传入 `GeneratePayloadReq.Arch`，并在执行日志中带 `[amd64]`/`[386]`。**注意**：架构与目标有效性均来自最近一次进程快照，注入前需刷新进程列表；master 不会隐式替操作员刷新 0xA2。
- **PE32 反射加载**：新增 `reflectload_pe32_windows.go`，支持 PE32 解析/节映射/HIGHLOW 重定位/32 位模块导出解析（含 forwarder）/按节保护/入口线程；x64 后门向 WOW64 x86 目标注入 PE32，386 后门仅注入 x86 目标；PE32+ 仍走原 `reflectload_windows.go`（现为 `windows && amd64`）。0xA3 克隆 32 位模板时，导入解析使用**模板进程**的 32 位模块表（挂起子进程的模块表可能尚未初始化），写入/起线程针对挂起子进程。
- **386 注入/克隆**：`windows/386` 构建声明并实现 `proc_inject_v1` / `proc_clone_v1`，`bof_pe_v1` 仍仅 amd64。386 远程原语（`inject_windows_other.go`）优先直调 ntdll 的 NtAllocate/NtWrite/NtRead/NtProtect/NtFree/NtCreateThreadEx，失败才回落 kernel32；实测向克隆的 360 镜像进程注入时，纯 kernel32 路径在起线程阶段被拒（`0xC0000022`），全链路 Nt 后成功。
- **实测结果**（Win10 19045 + 360 14.0.1.1530，详见 `docs/win10_360_x86_injection_20261215.md`）：
  - 0xA3：x64 后门按 386 载荷克隆运行中的 `360leakfixer.exe`（PID 11208）→ 克隆 PID 6032 以 386 后门上线，`whoami` 成功；
  - 0xB4（运行中 360）：由 386 克隆后门（运行在 360leakfixer 镜像中）向原始 PID 11208 注入成功，新主机 `current_process=11208`、`cpu=386`，`whoami` 成功；**该结果依赖调用方为 360 镜像克隆，不能推广到任意调用方**（2026-12-14 非 360 镜像调用方的拒绝结论仍有效）；
  - 0xB4（x64 目标）：x64 后门按 amd64 载荷注入 notepad64（PID 11964）成功，新主机 `cpu=amd64`；
  - 收尾：测试主机进程退出，360leakfixer 由 360 自动重启（PID 6656），360 进程恢复 5/5；无新增 Defender 1116/1117；360 规则未变。
- **边界**：本次未在 Win7 32 位实机验证；386 后门无 Sleep Mask；运行中 360 注入仅对 `360leakfixer` 在“360 镜像克隆调用方 + 全链路 Nt”条件下验证，未对 360Safe/360Tray/safesvr/ZhuDongFangYu 复测；也未隔离“镜像身份”与“Nt 直调”各自贡献。

### 0.3 1.9.1 更新摘要（2026-12-15，睡眠混淆竞态加固与生成载荷默认关闭）

**问题**：1.9.0 生成的后门在多轮空闲/重连睡眠混淆后偶发静默退出（`0xC0000005` / `0xC0000096` / `0xC000001D` / `0xC0000409`），用户侧表现为“上线后执行一条指令或约 20–30 秒掉线”，本地开发机与 Win10 + 360 目标均可复现；关闭杀软界面不改变结果。1.9.0 的 0xA1/A2 功能逻辑本身正常（修复前/后均有任务成功），问题在 Sleep Mask 线程挂起窗口。

**根因**：仅由掩码线程逐个 `NtSuspendThread` 存在竞态。线程尚未全部停稳时，其它 Go 线程可能新起 OS 线程；新线程不在句柄列表与 TEB/栈排除范围内，随后会执行已加密的映像/堆。另有三处次要窗口：调用方从 `NtResumeThread` 返回到进入 `WaitForSingleObject` 之间仍执行 Go 代码；掩码线程自身 TEB/栈依赖线程快照，存在被漏排的可能；线程栈只排除了当前已提交页，规划之后栈增长新提交的页仍可能进入堆加密范围。

**加固**（`sleepmask_windows_amd64.go`，供手工配置或显式开启使用）：

- 调用方先对除自身与掩码线程外的全部线程做 `NtSuspendThread` 并静置 50ms，再恢复掩码线程；掩码线程只挂起调用方（其余线程做第二次挂起计数，随后平衡恢复）；掩码线程结束后调用方恢复预挂起线程。加密窗口内除掩码线程外没有可运行的用户线程。
- 挂起前/后各校验一次线程集合；若出现新线程则跳过本轮混淆并回退普通睡眠，由下一轮重试。
- 显式排除掩码线程自己的 TEB/栈；线程栈按 TEB `DeallocationStack` 排除整段保留区。
- 调用方也被纳入掩码线程的挂起列表，关闭“恢复→进入等待”窗口；`NtSuspendThread` 后保留 50ms 静置。

**残余竞态与默认策略**：加固后仍需面对“检查之后出现新 OS 线程”的窗口：在崩溃现场观测到 `Wait/LpcReply` 状态的新线程不在句柄/排除列表中，可能来自 Go runtime 进行中的 `CreateThread` 或系统/安全软件；同一构建有时稳定运行 >90s 并可跨监听器重启重连，有时约 30s 复现 `0xC0000005`。因此 **1.9.1 起所有生成载荷默认写入 `disable_sleep_mask=true`**（`builderConfig.EnableSleepMask=false`）：`trojan`、注入克隆 `windows_shellcode`、横向叶子与 stager 均不再进入睡眠混淆路径。需要时在 `tcp.json` 的 `lateral.builder` 下设置 `"enable_sleep_mask": true` 显式开启（残余崩溃风险自担）；手工 `beacon.json` 默认行为不变。

**验证**：

- Win10 19045 + 360 14.0.1.1530（`360Tray`/`ZhuDongFangYu` 运行中）：1.9.1 默认生成载荷（Sleep Mask 关闭）、默认文件名 `xt-beacon-windows-amd64.exe` 直接 WMI 启动（父进程 `WmiPrvSE`），稳定运行 90s，完成 `whoami`（A1）与进程列表（A2）；修复前同条件约 24–30s 退出，或执行 A1/A2 后约 1–16s 掉线。
- 独立开发机（Win11 26200，Defender RTP 关闭）：默认生成载荷（Sleep Mask 关闭）、默认文件名 80s 通过；睡眠混淆预挂起构建多数轮次 80–90s 通过，但新构建仍可约 30s 复现崩溃，改名/增加额外内存映射等改变堆布局的操作有时能偶然规避，故“改文件名/关杀软”均不是可靠修复。
- 仍保留的边界：`WaitForSingleObject` 不校验掩码线程完成标志，`threadInfo` 失败的线程仍静默跳过；后台长驻任务（0xB3/0xB5/0xB6/异步 BOF）仍不持有 `taskBusy`。这些留待后续版本，见 §3.7。

### 0.4 1.9.2 更新摘要（2026-12-15，参考 Cobalt Strike 的 in-thread Sleep Mask）

**CS 的做法**：Cobalt Strike 的 `sleep_mask(PSLEEPMASK_INFO, PFUNCTION_CALL)` 由 Beacon 线程**自己调用**，在**同一线程**上完成 mask → sleep → unmask；不创建独立的“掩码线程”，因此不存在挂起/恢复调用方的跨线程问题。CS 的默认 Sleep Mask（4.9+，4.11 增强）只处理显式给出的 **Beacon 映像节、`HEAP_RECORD` 列表中的堆分配、以及 Sleep Mask 自身**（[Sleep Mask Kit](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/artifacts-antivirus_sleep-mask-kit.htm)、[Sleepmask-VS](https://github.com/Cobalt-Strike/sleepmask-vs)），不会把进程的**全部私有内存**（包括未知/新起线程栈、系统私有页）一锅端。1.9.1 的失败点恰好在于“独立掩码线程 + 全私有堆加密”：检查后新出现的 OS 线程不在排除列表，其栈/页被加密后崩溃。

**1.9.2 的改动**：

- **in-thread 执行**：新增 `maskcall_windows_amd64.s` 的 `callMaskStub`，在调用方 Go 线程上直接 `CALL` 机器码；机器码在同一线程执行加密 → `NtDelayExecution` → 解密 → 返回。不再创建掩码线程，不再挂起/恢复调用方，不再使用 `WaitForSingleObject`；也不经过 Go 的阻塞系统调用封装，避免 Go runtime 因 `entersyscall` 新起 M 线程。
- **Go 线程处理**：进入机器码前，由调用方预挂起除自身外的其它 Go 线程并静置 50ms、校验线程集合；返回后恢复。这是 Go 多线程 runtime 相对 CS 单线程 Beacon 的必要补充。
- **默认堆范围收窄**：`auto` 由“小进程 full”改为 **needles**（只加密敏感字符串所在页 + 映像节）；`full` 改为显式 opt-in。与 CS “只处理已知记录”的原则一致。
- **重新默认开启**：生成载荷默认启用 Sleep Mask；`tcp.json` 的 `lateral.builder.disable_sleep_mask=true` 可关闭（取代 1.9.1 的 `enable_sleep_mask`）。

**验证**：独立开发机 in-thread + needles 多轮 100s 通过；显式 `full` 仍可约 30s 复现 `0xC0000005`，不作为缺省；Win10 19045 + 360（360Tray/ZhuDongFangYu/safesvr 运行中）默认生成载荷、默认文件名直接 WMI 启动持续在线 >10min（含监听器升级重启后自动重连）并完成 `whoami`/A2。**残余边界**：线程集合校验之后仍可能新起 OS 线程，若其执行到加密映像仍有极小概率异常；需要绝对稳定时可关闭 Sleep Mask。

---

## 1. 威胁模型：免杀到底在和谁对抗

### 1.1 检测面分层

| 层 | 检测方可能观察什么 | TCP 1.8.3 当前措施 | 主要入口 |
|---|---|---|---|
| 静态 / 构建 | 文件哈希与云查、PE 结构、字符串、Go 构建信息、配置内容、构建路径、测试标记 | 默认 GUI 子系统；`-trimpath -s -w`；无 Donut；stage1 极小加载器；配置经 overlay 注入、不进命令行 | `builder.go`、`stage1/`、`beacon-tcp` |
| 投递 / 加载 | 下载行为、落盘文件、PowerShell `IEX`、HTTP 明文、加载器特征 | `windows_shellcode` 由后门反射加载；`stage1` 内存下载；`payload` 服务为 CS 风格下载；无文件测试路径在仓库外 | `builder.go`、`stager.go`、`reflectload_windows.go`、`tools/stage1/` |
| 宿主行为 | 子进程链、命令行、父进程、注册表子进程、进程枚举、窗口/控制台 | 去 `reg.exe` / `wmic` / `tasklist`；`cmd.exe` 无参启动、命令走 stdin；父进程伪造；GUI 子系统无黑窗；子进程无窗口 | `spawn_windows.go`、`hidecmd_windows.go`、`console_windows.go`、`registry_windows.go`、`proc_*.go` |
| 注入 / 跨进程 | `OpenProcess` 权限、远程分配保护、远程线程、模块加载、句柄行为 | 最小权限 `0x043A`；远程分配先 RW 后按节 RX/RW/R；Nt 优先；反射 PE 加载 | `inject_windows_amd64.go`、`reflectload_windows.go`、`procops_windows.go` |
| 内存 | 映像/堆字符串扫描、配置与密钥、RWX 页、线程与模块异常 | Sleep Mask（映像节 + 堆，auto/full/needles）；任务期间自动降级；排除 TEB/栈/PEB/arena 等 | `sleepmask_windows_amd64.go`、`executor.go`、`client.go` |
| 网络 | 端口/协议指纹、首包与帧格式、握手明文、包长与周期、DNS、代理 | PSK + HMAC 握手、HKDF、AES-256-GCM、严格序号、防重放、加密会话错误；启动延迟与弱抖动；避免公网 DNS | `beacons/tcpproto/`、`ingress.go`、`client.go`、`stager.go` |
| 测试 / 运营 | 样本上传云查、AV 版本与规则、日志与审批记录、测试残留 | 隔离实验环境；不写真实目标数据；生成产物不含日志；`docs/` 报告默认不入库 | `docs/`、打包/安装脚本、测试流程 |

### 1.2 360 主动防御实测给出的优先级

以下来自 2026-12-13/14 的实验记录（360 安全卫士 14.0.1.1530 主动防御开启，Windows 10 19045；Win7 RTM 作兼容对照）。它是**单个产品、单个版本、有限时间**的观察，不是普适结论：

1. **子进程行为最强**：在承载后门的 PowerShell 里拉 `reg.exe`、`tasklist`、`wmic`、`netstat`、`findstr`、`csc.exe`，宿主会被直接终止；这类拦截不需要等到内存扫描。
2. **内存/行为扫描会清理样本，时间不稳定**：12-13 首轮 PowerShell 宿主约 20s–2min 内被清理，注入 notepad 实例约 1 分钟、克隆实例记录为存活约 2 分钟以上；12-14 第二轮加固后，三个实例在测试窗口（约 00:08–00:17）内仍在线。不能把一次成功当成长期驻留。
3. **远程注入会看权限与目标**：`PROCESS_ALL_ACCESS` + 经典 `VirtualAllocEx/WriteProcessMemory/CreateRemoteThread` 容易被拦；对 explorer 注入会连带目标被终止；**后门自己 0xB2 派生的进程**（同会话、同令牌）成功率高得多。
4. **HIPS 自保护会影响测试手段**：用 `netsh` 给 360 自身加规则会被杀；直接写注册表防火墙规则可能不生效；网络侧阻断是测试环境措施，不是后门能力。
5. **加固后的结果**：命令（含 `reg query`）、原生进程快照、0xB4 注入、0xA3 克隆在 360 开启时可完成；主后门在测试窗口内保持存活；Win7 与 Win10+360 上生成载荷无黑窗、无 `conhost` 子进程。

这些观察直接推导出 TCP 的设计选择：**先去掉最显眼的子进程/命令行/父进程/RWX 特征，再谈 Sleep Mask 和 Nt 直调**。

### 1.3 设计原则

- **能删掉的特征不要“隐藏”**：编译期 GUI 子系统优于运行期 `ShowWindow`；无参 `cmd.exe` + stdin 优于整条 `cmd /C <命令>`；注册表 API 优于 `reg.exe`。
- **每一层都要能降级**：Nt 不可用回 kernel32/Toolhelp；Sleep Mask 失败回 `NtDelayExecution` 或普通睡眠；父进程伪造被拒（`Access denied`）时回普通隐藏启动；能力声明 fail-closed。
- **最小权限、最小内存属性**：远程访问用 `0x043A`，不申请远程 RWX；远程线程只要同步/查询权限；OS 版本信息走注册表而不是子进程。
- **协议与加固分离**：XTLP/1 不依赖宿主加固文件；宿主加固也不应依赖任务号、配置结构或 PSK 的存放方式。否则换一个协议就要复制一遍 WinAPI 代码。
- **按层验证，带对照**：静态、行为、内存、网络分开测；不能拿“AV 没报”替代内存扫描、进程树、抓包和功能回归。
- **产物即秘密**：编译期配置是 base64 而不是加密；PSK / link_key 可从产物还原。产物应按密钥同等对待，测试与生产 PSK 分离。
- **不把运营建议写成代码能力**：“目标要自派生”“测试机阻断 360 上报”“WMI 脱离 SSH 会话”都是运营/环境措施，代码没有强制，也不应该被写成 payload 的保证。

---

## 2. 生成与投放侧

### 2.1 编译契约：生成器默认做了什么

入口在 [`builder.go`](../listener/tcp-listener/builder.go)：`GetBuilderMenu` → `GeneratePayload` → `payloadBuilder.compile`；注入/克隆走 `generateWindowsShellcode`。

| 控制项 | 现状（1.8.3） | 说明 / 坑 |
|---|---|---|
| Windows PE 子系统 | 默认 `-H=windowsgui`（GUI=2）；勾选 `console` 调试选项才保留控制台（CUI=3） | 由 `buildLDFlags` 实现；有单测 `TestBuildLDFlagsWindowsGUI` 与真实编译 + 解析 PE 的 `TestCompileWindowsSubsystem` |
| 路径与符号 | 编译命令固定带 `-trimpath`，`-ldflags` 固定含 `-s -w` | 菜单里的 `trimpath` 选项目前**不控制开关**；`-trimpath` 恒开，新生成器要么让选项生效，要么删掉以免误导 |
| Win7 兼容 | `win7` 选项要求 `target_go_bin` 指向 go 1.20；只配了 `target_go_bin` 时，Windows 目标即使不勾 `win7` 也会用它 | `go.mod` 的 `go 1.20` 只约束语言/标准库，不约束运行时；Go 1.21+ 编译产物在 Win7 启动即挂。builder 不校验目标工具链版本，需在部署时确认 |
| 配置注入 | 生成临时 `config_default.go`，通过 `go build -overlay` 替换；`embeddedConfigValue = base64(JSON)`；1.8.3 起 JSON 含完整运行参数与 `file_node` 路由（`buildLeafConfig` 从 `file_meta_json` 提取） | 不走 `-ldflags -X`，避免 PSK / link_key 进入 `/proc/<pid>/cmdline`；但 base64 **不是加密**；`-overlay` 路径仍在 argv（非秘密）；崩溃时临时目录可能残留；缺路由/非法 meta_json 时生成直接失败（stager 除外） |
| 配置优先级 | `embeddedConfigValue != ""` 时**完全替代** `beacon.json` | 新生成器不要把“载荷里没注入的字段”寄希望于旁置配置文件；必须注入完整 schema |
| 无参宿主 | 嵌入配置的载荷跳过 `flag.Parse()`，避免宿主命令行参数触发 `os.Exit(2)`；1.8.3 由 `internalargs.go` 预解析只识别 `-run-plugin*` 内部参数 | 注入/克隆载荷在宿主进程内跑时很关键。1.8.3 起 `-run-plugin`（PE 插件子进程隔离）在生成载荷中恢复可达；反射/注入实例不响应宿主 argv，并用 `selfImageBase` vs `GetModuleHandleW(NULL)` 判定后让 bof-pe 走进程内回退；`-mask-test` 仍只在手工空配置构建中可用（嵌入分支不引用，保持自检 marker 被 DCE）；`-init`/`-once`/`-c` 等 CLI 模式在嵌入配置下仍不可达 |
| 注入载荷 ID | `windows_shellcode` 每次构建用 `crypto/rand` 生成 16 字节随机 `beacon_id` | 注入/克隆实例必须作为独立主机上线；普通 trojan 仍按主机指纹派生 ID |
| 编译环境 | `GOOS/GOARCH`、`CGO_ENABLED=0`、`GOROOT`、`GOFLAGS=-mod=mod`、`GOPROXY=off`；缺省补 `GOCACHE/GOPATH/HOME` 到工作目录 | `gorootOf` 会先解析软链；systemd 下没有 `HOME`/缓存时会失败，已有处理；编译超时 300s。正常/失败时只清理本次 `workDir`；`GOCACHE` 缺省落在 `work_dir/gocache` 且跨构建保留、无清理逻辑，可能残留注入配置的中间物（未验证） |
| 未实现的构建强化 | **没有** garble、UPX、每次构建随机盐、加密 URL、HTTPS、TLS、`-buildvcs=false` | 安装脚本里出现过 `tools/garble`、`tools/upx` 的占位 `chmod`，但没有调用路径；不要写“已支持” |

**默认生成参数（1.8.3）**：`sleep_seconds=5`、`jitter_percent=20`、`startup_delay_seconds=2`（Win x64 上 ±25%）、Sleep Mask 默认开启、`sleep_mask_heap=auto`。`trojan` / `windows_shellcode` / 横向叶子从 `file_meta_json` 写入 `file_node.plugin_route`（`RAPI[1]`，0xA8 插件取件与 0xA5 共享）与 `push_route`（`RAPI[2]`，0xA6 回传）；缺路由/非法 meta_json 直接生成失败。`stager`（`payload` 服务）没有 `file_meta_json` 上下文，仍不带 `file_node`。

**生成器端到端契约（复用时必须同时满足）**：

- **模板契约**：overlay 固定替换 `<beacon_src>/config_default.go`；模板必须定义 `embeddedConfigValue`（非空时完全替代 `beacon.json`），否则注入不生效或编译失败。
- **源码树契约**：`beacon_src` 自带 `go.mod` 与被 `replace` 的协议模块；`GOPROXY=off` 意味着依赖必须本地可用；`-mod=mod` 下源码树需可写（`go.mod/go.sum` 可能被更新）；建议用绝对路径。
- **配置契约**：`tcp.json` 的 `lateral.builder` 字段为 `go_bin`、`beacon_src`、`work_dir`、`target_go_bin`；安装器会预填 `beacon_src=<安装目录>/beacons/beacon-tcp`、探测 `go_bin`、设 `work_dir` 并（存在时）填 `target_go_bin`。
- **推送契约**：`GeneratePayload` 要求 `push_grants`（`trojan_credential` + `beacon_addr`；`windows_shellcode` 还要求 `shellcode_credential`），路由取文件节点 `meta_json.Routes[IdxHTTPPush]`；缺任一即业务失败，产物不落本地。

### 2.2 静态面的现状：别把“有加固”说成“静态免杀”

当前生成物的静态特征主要靠“少加东西”：

- 默认 GUI 子系统、`-trimpath -s -w`、不用 Donut、没有第三方 loader；
- `windows_shellcode` 是**整份 PE 的 hex**，不是 PIC shellcode；体积约为 PE 的 2 倍（实测构建 6.1–6.2 MB → 12.2–12.3 MB）；
- `stage1` 才是极简加载器：约 2 KB，但它下载的 stage-2 仍是约 6.1 MB 的 PE；**“2 KB”仅指加载器**；
- Go 构建信息仍会暴露模块路径、依赖版本、Go 版本和构建设置。若 `beacon_src` 是 git 工作树（开发 checkout）且 git 可用，`go build` 默认会写入 `vcs=git`、revision 和时间（本地 go1.27 在仓库内构建已观察到；当前 builder 未传 `-buildvcs=false`）；安装包解出的 `beacons/` 不含 `.git`，不会带 VCS 戳记；
- 自检/调试字符串的留存取决于构建形态：**手工构建**（`embeddedConfigValue==""`）保留 `-mask-test` 与自检 marker、`XT_MASK_PHASE_FILE`；**builder 生成物**（嵌入配置非空）在 1.8.3 中仍会折叠自检分支（嵌入路径不引用 `runSleepMaskSelfTest`），自检 marker 与 `XT_MASK_PHASE_FILE` 被链接器作为死代码去掉——实测生成 trojan 中 `XT_IMAGE_ONLY_MARKER` / `mask-test:` / `XT_MASK_SELFTEST_MARKER` 均为 0 次。`-run-plugin`/`mask-test` 等 flag 名与 `XTRESULT:`、`XT_MASK_DEBUG_FILE`、`XT_NO_SLEEP_MASK`、`XT_SLEEP_MASK_HEAP`、`XT_KEEP_CONSOLE` 等 env 字符串仍在（本地 go1.27 手工/overlay 构建均已复现）。不要依赖 DCE 的偶然结果；
- 编译期配置是 base64(JSON)：**拿到产物即可还原回连地址和 PSK / link_key**。这不算漏洞，因为后门必须能自己解出配置；但意味着产物本身就是秘密，不能像普通 exe 一样公开分发或留在测试机上；
- PSK 是监听器级长期密钥，当前没有 per-build / per-beacon 派生；一旦样本被抓，PSK 即泄露，应换 PSK 并重编所有载荷。

**建议（未实现）**：生成器增加 `-buildvcs=false`；把自检/调试路径与 flag/env 一起拆到带 build tag 的独立测试二进制（本轮已把 `-mask-test` 留在手工构建、把 `-run-plugin` 做成可用的最小入口，但仍未彻底剥离 flag/env 字符串）；评估 garble/UPX 等方案时先测其自身特征与兼容性（UPX 本身常被查杀，不能盲加）；如需降低配置泄露影响，考虑 per-build 密钥或公钥封装，并由监听器侧支持多密钥/派生。

### 2.3 生成器当前的可配置性缺口（1.8.3 已修复项与剩余项）

1.8.2 里最容易被误以为“可配”的地方，1.8.3 已修复大部分；**新监听器仍应逐项对照**：

- **已修复（1.8.3）**：`buildLeafConfig` 统一注入 `listener_addr`、`psk`、`beacon_id`、
  `lateral`、`sleep_seconds`、`jitter_percent`、`startup_delay_seconds`、
  `sleep_mask_heap` 与 `file_node.plugin_route/push_route`。生成/注入载荷的
  `jitter_percent` 为 20（与 `-init` 一致），`file_node` 路由与手工 `beacon.json` 等价；
  缺 `file_meta_json` / 缺路由 / 非法 JSON 时生成直接失败，不再产出功能残缺的载荷。
  1.8.3 生成载荷实测可加载 0xA8 BOF/PE 插件并完成 0xA5/0xA6。
- **仍存在**：
  - `stager`（`payload` 下载服务）没有 `file_meta_json` 上下文，其载荷仍不带
    `file_node`（插件/文件面会报未配置路由）；需要插件/文件面时用
    `implant.generate`（trojan）或注入/克隆编排。
  - 生成菜单没有暴露 `sleep_seconds` / `jitter_percent` / `startup_delay_seconds` /
    `sleep_mask_heap` 的选项，当前为固定默认值（要改只能改源码或 `applyDefaults`）。
  - 嵌入配置下 `-init` / `-once` / `-c` / `-listener` 等 CLI 模式不可达；`-mask-test`
    仅手工空配置构建可用（有意为之，避免自检 marker 进入生成载荷）。
  - 静态构建强化（`-buildvcs=false`、garble/UPX、随机盐、配置加密）仍未实现。
- 双分区推送（trojan 分区 + shellcode 分区）**不是事务**：第二次推送失败会留下第一份对象，重试还会生成新的 `beacon_id`；注入编排要用到的凭据是一次性的，失败重试需要重新铸发。新生成器应设计清理/幂等/重试语义。
- `ModConfig` 只回写配置文件，不会刷新已启动的 `builder.listenerAddr` / `stager.publicHost`；改回连地址后需要重启节点，或在新监听器里显式刷新。
- `win7` 菜单项没有按平台门控；Linux 节点上的 `available()` 只检查 `go_bin`，不检查 Windows 专用的 `target_go_bin`，也从不校验工具链版本；新生成器最好在菜单阶段就 fail-fast。
- 自检/内部模式（1.8.3 后）：PE 插件子进程隔离 `-run-plugin` 在生成载荷中已恢复可达；反射/注入实例的 bof-pe 回退进程内执行；`-mask-test` 仍只在手工空配置构建中可用（有意保持自检 marker 被 DCE），`-init`/`-once` 等 CLI 模式在嵌入配置下仍不可达（见 §2.1、§5.3）。
- 测试方面：只有部分真实编译用例（`TestCompileWindowsSubsystem`、`TestBuildWindowsShellcodeProducesHex`）检查 `-short`；`TestCompileLeafInjectsLinkConfig`、`TestCompileTrojanCarriesListenerAddr`、`TestBuildStagerPayloadCompilesWindows` 与 `smoke_test` 在 `-short` 下仍执行（缺 `beacon_src` 时另行跳过），`-short` 不是离线/快速开关。没有 CI；`pushArtifact*` 双分区、`GOCACHE` 清理（无清理逻辑）、`payload` 真实编译后的端到端投放、`stage1`/`maskscan` 都没有自动化覆盖。

**给新监听器生成器的底线建议**：把“影响免杀/行为/可运维性”的字段全部纳入构建配置（回连地址、PSK/派生密钥、`beacon_id`、`sleep_seconds`、`jitter_percent`、`startup_delay_seconds`、睡眠混淆开关与堆模式、`file_node` 路由、控制台开关、Win7 目标），并用配置 parity 测试防止模板字段与生成器字段漂移。

### 2.4 投放方式对比：哪些落盘、哪些不落盘

| 方式 | 链路 | 目标落盘 | 传输/鉴权 | 定位与限制 |
|---|---|---|---|---|
| 常规 trojan | `implant.generate` 或手工构建 → 文件节点/人工投放 → 直接执行 | **会落盘**（取决于投放方式） | 文件节点凭据；执行后连 XTLP 数据面 | 基础形态；可以配合内存加载器使用 |
| 控制台 `payload <端口>` | 节点现场编译（只在内存）→ HTTP 下载 → 目标 `%TEMP%\xt-<随机>.exe` → `cmd /c start /b` | **会落盘** | 明文 HTTP、无鉴权；随机载荷路径、随机临时名、可选 `--allow` 来源白名单；短开短关 | CS Scripted Web Delivery 风格；PowerShell 2.0/Win7 可用；**不是 fileless**；`IEX(DownloadString)` 与 `-w hidden` 是经典脚本特征；`Content-Disposition` 会暴露载荷名；默认监听 `0.0.0.0` |
| `windows_shellcode`（注入/克隆） | `GeneratePayload` 生成 PE hex → 推送文件节点两个分区 → master 铸 PULL 凭据 → 0xB4/0xA3 → 后门 HTTP 拉取 → 校验 sha256 → PE 反射加载 | **目标不落盘**（载荷在内存与文件节点） | 文件节点一次性凭据；hex 文本 sha256；windows/amd64 与 windows/386（1.9.0 起，按目标进程 `arch` 选择） | 约 12–15 MB hex；需要 file 节点；注入目标/权限见 §3.5；`windows_shellcode` 是 PE 镜像 hex，不是 PIC shellcode；旧 donut shellcode 仍走后门兼容路径 |
| `tools/stage1` | 外部 loader 执行约 2 KB stage1 → PEB 解析 kernel32/wininet → 下载 stage-2 到内存 → 映射 PE 或执行裸 shellcode | **stage-2/载荷不落盘**（stage1 自身由外部 loader 承载，loader 形态取决于投放） | 明文 HTTP（WinINet，默认系统代理）；URL 编译期写死；stage-2 无完整性校验 | **人工工具，尚未接入 `implant.generate`/`payload`**；不是安装包内容；实测由外部加载器在 Win7/Win10+360 上验证；见 §2.5 |
| 外部 `.NET` PeLoad 加载器 | PowerShell 把 DLL 与后门 PE 读进内存 → 反射加载 | **目标不落盘** | 测试用 HTTP；仓库内没有该加载器 | 2026-12-13 实验室的无文件上线路径，仅作测试记录；不要当成平台能力或可复用交付件 |

**口径**：节点侧 `payload` 服务只在内存保存载荷（编译后立即删临时目录），但**目标侧会落盘**；`windows_shellcode`/PeLoad 的载荷与 `stage1` 的 stage-2 不落盘，但 `stage1` 自身仍需外部 loader 承载（loader 可能落盘或内存注入）。写文档或汇报时要分清“节点不落盘”“目标载荷不落盘”和“loader 形态”。

### 2.5 `stage1` 与 `maskscan`：两个验证/投放工具

**`stage1`（[`tools/stage1/`](../listener/tcp-listener/tools/stage1/)）**

- 平坦 x64 PIC：无 CRT、无导入表、无 Donut；PEB → `InLoadOrderModuleList` 找 kernel32 → 解析导出表拿 `LoadLibraryA/GetProcAddress/VirtualAlloc/CreateThread`；`LoadLibraryA("wininet.dll")` 后 `InternetOpenUrlA` 把 stage-2 读进内存；PE32+ 走内存映射（头/节、DIR64 重定位、IAT 修复、Go 栈桩），裸 shellcode 直接 `VirtualAlloc + CreateThread`。
- 构建前提：需要 **Linux x86_64 gcc/ld/objcopy**（以及脚本用到的 `xxd`/`sed`），无需 mingw；它不在节点 Go 构建链或安装包内，接生成器要额外引入 C 工具链。Win7 约束落在 **stage-2（beacon）用 go 1.20 构建**；`stage1` 自身是 Linux 生成的 x64 平坦 shellcode。1,985 / 3,970 字节是特定 gcc/ld 构建的实测值，大小随工具链变化。
- 实测记录：加载器约 1,985 字节、hex 约 3,970 字节；同一 beacon 的 Donut 产物约 6.16 MB；实测平台 Win7 x64、Win10 + 360。它解决的是**初始加载器体积和 Donut loader 特征**，不是把整个后门压到 2 KB。
- 限制：URL 明文且 `sed` 替换未转义（URL 含 `|`、`&` 可能破坏构建）；WinINet 默认走系统代理，UA 硬编码；只处理 PE32+ / DIR64 / 导入 DLL，不处理 TLS 回调/异常目录；stage-2 的 PE 映射与入口栈桩使用 `PAGE_EXECUTE_READWRITE`（stage1 自身如何被映射取决于外层 loader）；只支持 x64；无重试，失败自旋；**stage-2 没有 hash/签名/口令校验，也不检查 `InternetOpenUrlA` 的 HTTP 状态码/Content-Type**——明文 HTTP 下可被中间人替换；响应的 stage-2 只要 ≥64 字节且不是 `MZ`，就会被当作裸 shellcode 直接 `VirtualAlloc + CreateThread`。`stage1.bin` / `stage1.hex` 是可由源码重建的产物（非跨工具链完全可复现），已被 `.gitignore` 忽略，当前仓库只有源码；`tools/` 不进入安装包。
- 建议：若新监听器要把它作为正式交付方式，接入生成器，改成 HTTPS + stage-2 摘要/签名 + 状态码校验，按节设置保护，减少 RWX，并补测试；当前仍是“有源码的人工工具”。

**`maskscan`（[`tools/maskscan/`](../listener/tcp-listener/tools/maskscan/)）**

- 外部内存扫描器：`OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ)` + `VirtualQueryEx` + `ReadProcessMemory`，按 120 ms 间隔扫描目标进程可读已提交内存里的标记，结合 `XT_MASK_PHASE_FILE` 写的 `AWAKE/SLEEPING` 阶段与映像范围，统计 `hits` / `inImage`。
- 用途：配合**手工构建**（`config_default.go` 保持空值）的 `beacon-tcp -mask-test` 验证“睡眠窗口内映像里读不到标记”；记录过的组合：Win7 full、Win10 full+needles、Win10+360 宿主 auto→needles。构建时 Win7 目标同样必须用 go 1.20。
- **它不是 360 的内存扫描器**，也不是产品级检测；只扫 `RegionSize <= 64MB` 的区域，阶段同步靠文件，超时/边界情况自带判断；没有单测。把它当作**自研验证器和回归工具**，不要写成“通过 360 内存扫描”。

---

## 3. 后门宿主侧

这一节对应 `beacons/beacon-tcp/`，也是新监听器最值得复用的部分。按检测面分开看。

### 3.1 无窗口 / 无控制台

**检测面**：控制台窗口、`conhost.exe`、`ShowWindow` / `SetWindowPos` / `EnumWindows` / `FreeConsole` 一类“隐藏窗口”行为。

**实现**：

- 生成 Windows 目标时默认追加 `-H=windowsgui`，PE 子系统变成 GUI(2)；系统**根本不创建控制台**。运行期不调用窗口隐藏 API，因此 360/EDR 没有“隐藏窗口”行为可判。`console` 编译选项仅用于调试。
- 子进程：GUI 宿主没有控制台，如果直接启动 `cmd.exe`/`powershell.exe`/插件 exe，系统会给子进程新分配控制台（黑窗）。命令/程序执行、终端、落盘插件、PE 插件子进程创建点使用 `hideChildCommand()`：`CREATE_NO_WINDOW` + `STARTF_USESHOWWINDOW/SW_HIDE`。clone 路径单独处理：PE 克隆用 `CreateProcessW(CREATE_SUSPENDED|CREATE_NO_WINDOW)`，旧 donut 克隆用 `CREATE_NEW_CONSOLE + SW_HIDE`，二者不调用 `hideChildCommand`。
- 运行期兜底 `hideConsoleWindow()`：独立 GUI 构建下 `GetConsoleWindow()==0` 直接空转；控制台调试版会 `FreeConsole`（`XT_KEEP_CONSOLE=1` 保留）；1.8.3 起反射/注入实例跳过它（避免摘掉宿主控制台）；不碰 `ShowWindow` 等窗口隐藏 API。

**边界与坑**：

- 这是**编译期 PE 子系统**，不是运行期隐身：进程、命令行、网络、内存行为仍可被观察。手工编译控制台版或勾 `console` 会重新出现黑窗。
- 反射加载/克隆注入没有“独立 exe 启动”，窗口属性取决于宿主/模板进程，不能把 `-H=windowsgui` 当成注入后无窗口的证明。**宿主副作用**：1.8.3 起反射实例跳过 `hideConsoleWindow()`（避免 `FreeConsole` 摘掉宿主控制台）；`stealthStart()` 仍保留并作用到宿主（忽略 Ctrl+C、对宿主 ntdll 做 unhook），睡眠混淆窗口内忽略 Ctrl+C 是为稳定性所需，已知副作用需操作员知悉（见 §3.6、§7.3）。
- 旧版 donut shellcode 的克隆路径曾使用 `CREATE_NEW_CONSOLE + SW_HIDE`；当前 PE 反射克隆路径使用 `CREATE_NO_WINDOW`。如果保留旧兼容路径，要单独检查。
- 单文件复用注意：`hideChildCommand` 依赖 `spawn_windows.go` 里的 `createNoWindow` 常量；只复制 `hidecmd_windows.go` 会编译失败。
- 验证：Win10+360 上记录 `MainWindowHandle=0`、无黑窗、进程树无 `conhost` 子进程；Win7 RTM 上记录无黑窗、无 `conhost` 子进程、命令正常；`TestCompileWindowsSubsystem` 守护 PE 子系统 = 2 / 3。这些是人工/半自动证据，不是所有窗口场景的穷举；`CREATE_NO_WINDOW` 也不等于“绝无隐藏控制台对象”，若要证明需另做窗口/ConsoleWindowClass 检查。

### 3.2 启动、心跳与重连时序

**检测面**：进程启动后立即外联、固定周期心跳、重连风暴、启动前 DNS、长连接节奏。

| 参数 | 当前默认 / 行为 | 备注 |
|---|---|---|
| 首次回连延迟 | `startup_delay_seconds` 默认 2s（未配置/0 时回落 2s）；Win x64 实际在 `[0.75x, 1.25x]`，**基数上限 60s**（实际最长约 75s） | 只有 Windows x64 的 `startupDelay` 有抖动；非 Windows / 非 x64 固定延迟、不夹 60 |
| 空闲轮询 | `sleep_seconds=5`，`jitter_percent` 手工 `-init` 与 1.8.3 生成器注入均为 20；`jittered` 夹 90%，空队列等待下限 1s | 1.8.3 前生成器不注入 `jitter_percent`（实际 0），现已修复；显式 `"jitter_percent":0` 仍可关闭抖动；重连退避始终用 20% 抖动 |
| 重连退避 | 基数 3s 起倍增、30s 封顶，每次 ±20% 抖动（实际约 24–36s）；进程内单调，成功后不复位 | 长时间会话后再断线，可能从之前的高退避继续 |
| 心跳 | 当前 `beacon-tcp` **不发 PING**；空闲时每轮发 `POLL`，有任务/结果时连续轮询；监听器侧的 PING/PONG 仅协议支持 | 在线判定按最近一次收到任何帧刷新 |
| 监听器在线窗口 | `max(3 × sleep, 60s)`；读超时 = 窗口 + 30s 宽限（默认 90s）；写超时 30s | 后门单次 POLL/RESULT 超时 30s，只与宽限数值相同，**不等于在线窗口**；窗口取后门自报 sleep（握手 hostinfo 与 POLL/RESULT/PING 更新，0x002 后随之变化）；改 sleep/超时需联动 |
| 建连/握手/单次轮询超时 | 建连 10s；握手 15s；单次 POLL/RESULT 30s | 服务端握手超时也是 15s；会话满时会在认证前回明文 ERROR（见 §4.2） |
| DNS / 出口 IP | `localIP` 优先用 `listener_addr` 做 UDP 路由探测（不发包）；地址为空时先探测 `www.baidu.com:80`，失败再回退 `8.8.8.8:80`，最后报“未知” | 直连载荷通常传监听器地址；**横向叶子**构造时没有 `listener_addr`，会先走 `www.baidu.com`，可能产生公网 DNS。若监听器地址是域名，也会先解析该域名 |
| 启动信息采集时序 | `newBeacon`（含注册表、主机信息、`localIP`）发生在 `startupDelay` **之前** | 若担心启动早期 DNS/注册表行为，需要把延迟前移，或保证用 IP 且不在启动阶段做解析 |

**评价**：**启动延迟**的动机是打散“进程启动即外联”；**心跳/重连/0xB5 重试抖动**的主要动机是容量与防重连风暴。两者客观上都能打散节奏，但**不是强时序混淆**：没有分布建模、业务时段模拟、包长整形；有任务时仍会背靠背突发。不要把它们写成“时序免杀”。

### 3.3 主机信息与进程枚举：去子进程

**检测面**：`reg.exe`、`wmic`、`tasklist` 等子进程；公网 DNS；Toolhelp 快照句柄；批量 `OpenProcess`/令牌查询。

**实现**：

- 注册表读取改用 advapi32 API（`registry_windows.go`），读取 `MachineGuid`、`CurrentVersion`、`CurrentBuild`；不再拉 `reg.exe`，也不再用 `ver`（GBK 输出）。`osVersion` 返回纯 ASCII 版本串。
- 0xA2 进程快照主路径：`NtQuerySystemInformation(SystemProcessInformation)` 直接系统调用取 PID/PPID/映像名/会话，再按 PID `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` 补路径和 TokenUser；主路径不创建 Toolhelp 快照、不拉 `wmic/tasklist`。
- Nt 不可用/结果为空时回退 Toolhelp32；进程路径 `QueryFullProcessImageNameW`、账户用 advapi32 token API。
- 0xA2 结果仍会逐 PID 打开进程；内核/EDR 仍能看到一批 `OpenProcess`。这不是“零句柄/零访问”。
- 父进程伪造需要找 explorer/winlogon/services，`spawn_windows.go` 用 Toolhelp 快照找进程；Sleep Mask 枚举线程也用 Toolhelp 线程快照；克隆/模板路径定位同样可能走 Toolhelp 兜底。因此**不能写“进程里完全没有 Toolhelp 快照”**，准确说法是“0xA2 主路径不用 Toolhelp，也不拉 wmic/tasklist”。
- 0xA1 仍有 `cmd.exe` 子进程；0xA8 外部插件/PE 插件子进程、终端、旧版克隆路径仍会创建进程（PE 插件子进程仅对独立/非嵌入配置的 beacon 可用，见 §2.1）。去掉的是 `reg/wmic/tasklist` 这类“为采集信息而拉子进程”的路径。

**验证**：360 环境下 `host.cmd` 执行 `reg query`、`tasklist /fo csv /nh` 成功且后门存活；0xA2 返回百级进程，无 `tasklist/wmic` 子进程；命令执行时 `cmd.exe` 命令行仅为 `cmd.exe /Q /D`，父进程为 explorer。Win7 上也验证了全量进程快照。

### 3.4 命令 / 程序执行与父进程伪造

**检测面**：子进程命令行全文、父进程链、`cmd.exe /C <命令>`、窗口创建、父进程句柄权限。

**实现**：

- **0xA1 shell**：启动无参 `cmd.exe /Q /D`，把 `prompt XT<随机hex>`、实际命令、`exit` 写入 stdin；读回后剥掉标记、cmd 横幅和默认盘符提示符（按 ASCII 片段匹配，避免 GBK 中文问题）。命令行里只有 `cmd.exe /Q /D`。
- **0xB2 execute**：隐藏启动 + `CREATE_NO_WINDOW` + `STARTF_USESHOWWINDOW/SW_HIDE`；首试父进程伪造，父句柄同时带 `PROCESS_CREATE_PROCESS | PROCESS_DUP_HANDLE`（`0x80|0x40`）——只给 `CREATE_PROCESS` 时 Go 复制 stdio 句柄会 `Access is denied` 并静默退化。
- **父进程伪造**：按 explorer → winlogon → services 找一个可打开的父进程句柄，缓存复用；首次启动若因 `Access denied`/拒绝访问失败，会重试一次并退回普通隐藏启动；其他错误直接返回。仅覆盖 0xA1 / 0xB2；终端、插件执行只隐藏窗口、不伪造父进程。
- 0xB2 执行 GUI 程序时，在程序自行退出或到达 120s `shellTimeout` 前任务保持“执行中”；超时后 `exec.CommandContext` 会终止子进程并回报超时（如 `[执行超时：2m0s]`）。选目标/验收时要考虑这一点。
- 旧版 donut shellcode 的克隆路径与 0xA3 PE 克隆路径不同；后者创建挂起进程并注入，**没有父进程伪造**（见 §3.5）。

**边界**：

- 父进程伪造优先选同会话的 explorer，再尝试 winlogon/services；找不到/打不开任何候选或跨会话时退化。退化后命令行隐藏仍有效，但父子链不再伪装。
- 外层 `cmd.exe` 命令行干净，不代表子命令干净：`ping.exe` 等仍由 `cmd.exe` 创建，命令行仍可见；只是父链看起来更自然。
- 内核/EDR 的进程创建回调仍能看到真实创建者；用户态冒充父进程不等于内核视角无痕。

### 3.5 注入 / 克隆

**检测面**：`OpenProcess` 权限、远程内存保护（RWX）、远程线程起点、模块枚举、父子/令牌/会话、挂起进程 + `TerminateThread`、远程内存残留。

**实现**：

- **1.9.0 起** 0xB4/0xA3 在 `windows/amd64` 与 `windows/386` 声明与执行：x64 后门可注入 x64（PE32+）与 WOW64 x86（PE32）目标；386 后门仅注入 x86 目标（PE32+ 会被拒绝）。目标位宽由后门逐进程上报 `arch`（`proc_arch_v1`），master 按 `x86→386`、`x64→amd64` 自动选择载荷；`bof_pe_v1` 仍仅 amd64。旧版仅 x64、未做 `IsWow64Process` 校验的行为已由 1.9.0 取代（无 `proc_arch_v1` 的旧后门仍按主机 `Cpu` 回退）。
- 权限最小化：`reflProcessAll = 0x043A`（`PROCESS_CREATE_THREAD|QUERY_INFORMATION|VM_OPERATION|VM_WRITE|VM_READ`，不含 `PROCESS_ALL_ACCESS`）；远程线程句柄只要 `SYNCHRONIZE|QUERY_INFORMATION`。
- 关键原语优先 Nt 直调（见 §3.6）：`NtOpenProcess` / `NtAllocateVirtualMemory` / `NtWriteVirtualMemory` / `NtProtectVirtualMemory` / `NtCreateThreadEx`；失败回 kernel32。模块查找仍走 psapi `EnumProcessModules` + `GetModuleBaseNameW`，必要时远程 `LoadLibraryA`（Go 后门通常只导入 kernel32）。
- 反射 PE 加载：x64 目标走 PE32+（解析 → 远端分配 RW → 拷贝头/节 → DIR64 重定位 → 修复导入表 → 按节 RX/RW/R → 入口线程）；x86 目标走 PE32（节映射、HIGHLOW 重定位、通过目标/模板 32 位模块导出表解析导入含 forwarder、按节保护；`reflectload_pe32_windows.go`）。两者均等待 2 秒判断入口线程是否存活。
- 0xA3 克隆：取模板进程完整映像路径（失败回落 Toolhelp 基名）→ `CreateProcessW` 以 `CREATE_SUSPENDED | CREATE_NO_WINDOW` 创建新进程（**不伪造父进程**）→ 注入 PE → 终止模板主线程，让载荷线程接管；PE 克隆注入失败/载荷线程退出时终止子进程。32 位模板克隆时，PE32 导入解析读取**模板进程**的 32 位模块表（挂起子进程模块表可能为空），写入/起线程针对子进程。
- 旧版 donut shellcode 路径：走同一组 Nt 优先封装，分配 RW → 写入 → 改 RX → 起远程线程；兼容旧监听器产物。

**实测与运营条件**：

- 360 开启时，0xB4 注入**后门自己 0xB2 派生的 notepad** 成功，新主机上线并可执行命令；0xA3 克隆同一模板成功；主后门存活。
- 反例：注入 explorer 后线程退出、explorer 被重启；SSH 启动的 notepad 报 `Access is denied`。这说明成功依赖目标进程的令牌、会话、来源和行为链，**不是“Nt 直调就一定成功”**；代码也没有强制“目标必须自派生”，这只是运营建议。
- 360 清理时间不稳定：12-13 首轮注入实例约 1 分钟后被清理、克隆实例记录为存活约 2 分钟以上；12-14 第二轮主后门在测试窗口（约 00:08–00:17）内保持存活。不能把一次成功当长期驻留，也不要声称 Win7 上的注入已实测（Win7 验证的是运行、上线、命令、0xA2、Sleep Mask；注入/克隆主要在 Win10+360 验证）。
- **2026-12-14 WOW64 实测补充**：实测 360 14.0.1.1530 的 5 个运行中进程（360Safe/360Tray/360leakfixer/safesvr/ZhuDongFangYu）全部为 `wow64=YES`（32 位）。因此 x64 的 0xA3/0xB4 对这些 360 进程不成立：x64 0xA3 克隆的 `0xC0000005` 首先源于位宽不兼容；0xB4 在远程分配阶段即被 360 自保护以 `0xC0000022` 拒绝（x64/x86 调用者、High 完整性调用者结果相同）。用 MSVC x86 工具验证：360 镜像挂起克隆 + 32 位 `LoadLibraryA` 可加载 DLL 并执行 DllMain（标记为克隆 PID），但**运行中** 360 进程的 `NtAllocateVirtualMemory`/`NtCreateThreadEx`/`NtSuspendThread` 均被自保护拒绝，32 位 Hook（线程级/全局）也未使 DLL 进入 `360Tray`。详见 `docs/win10_360_selfprocess_injection_20261214.md`。
- **2026-12-15 x86 实测补充**：1.9.0 后，x64 后门以 386 载荷 0xA3 克隆运行中的 `360leakfixer`（PID 11208）成功（克隆 PID 6032 上线为 386 主机、`whoami` 成功）；随后由该 386 克隆后门（运行在 360leakfixer 镜像内）向**原始运行中的 PID 11208** 执行 0xB4 成功（新主机 `current_process=11208`、`cpu=386`、`whoami` 成功）；x64 notepad64 的 0xB4（自动选 amd64）亦成功。**条件限定**：该 0xB4 成功的调用方是 360 镜像克隆的 386 后门，且远程原语全部直调 Nt；2026-12-14 的“非 360 镜像调用方被拒”仍成立，不能推广为任意调用方都能注入运行中 360 进程；其余 4 个 360 进程未复测。386 全链路 kernel32 路径起线程被拒（`0xC0000022`），切换为 Nt 优先后通过。详见 `docs/win10_360_x86_injection_20261215.md`。
- 清理并非统一：0xB4 失败只报错、不回收远端内存；PE 克隆失败会终止子进程；旧 donut 克隆失败只关句柄/返回错误，**不终止**已启动的模板进程；所有远程分配都不回收。这些是可靠性与痕迹取舍。

**残余特征**（不要漏写）：

- 远程原语已尽量少用 RWX，但**进程内仍有 RWX**：Nt 跳板池（`writeStub` 把页面置为 RWX 且未恢复）、BOF/PE 插件映像（`pageRWX`）、Sleep Mask 加密窗口内**所有参与加密的范围**（映像节、PE 头页、堆页）。所以只能说“远程分配不申请 RWX”，不能说“进程无 RWX”。另外，Sleep Mask 的堆排除范围不含 BOF/PE 插件映像与 Nt 跳板池，`full` 模式可能把它们一并加密，需评估。
- 0xA3 克隆进程的父进程是后门宿主（不是 explorer）；排查时会被进程树看到。
- 模块枚举、远程 `LoadLibraryA` 兜底、远程线程创建、逐 PID `OpenProcess`、Toolhelp 找父进程/枚举线程仍可能被监控。
- 内核回调、ETW、内存审计、云查杀仍能看到跨进程操作；360 的成功不代表其他 EDR 能过。

### 3.6 直接 / 间接系统调用层

**检测面**：用户态 ntdll inline/IAT hook；`syscall` 来源；unhook 行为；内核回调；ETW/内存审计。

**实现**（`ntdll_windows_amd64.go`）：

- 从磁盘读取干净 `System32\ntdll.dll`，自解析 PE32+ 导出；SSN 按标准入口 `4C 8B D1 B8 <u32>` 解析，失败时用 Halo's Gate 思路在按 RVA 排序的 `Nt*` 导出里找邻居反推（最多 200 个邻居）。
- 只恢复可执行节（`IMAGE_SCN_MEM_EXECUTE`）的干净内容，不碰数据节；统计并记录被改字节数；unhook 过程中会把这部分节临时设为 RWX 再恢复旧保护（本身是可观测行为）。
- 在干净代码节里找 `syscall; ret` gadget；生成间接跳板：`mov r10,rcx; mov eax,SSN; mov r11,<ntdll gadget>; jmp r11`；找不到 gadget 时退化为直接 `syscall; ret` 跳板。跳板缓冲池 64KB。
- 封装了本次需要的 Nt*：OpenProcess/OpenThread、Allocate/Protect/Write/Read/FreeVirtualMemory、CreateThreadEx、Suspend/ResumeThread、DelayExecution、QueryInformationProcess/SetInformationThread/QuerySystemInformation；另有 NtClose、NtQueryInformationThread（Sleep Mask 取线程 TEB/栈用）。
- 启动期 `stealthStart()`：忽略 Ctrl+C（避免睡眠混淆窗口内 Go 信号处理踩到被加密的代码）、初始化 Nt 层、unhook、`ThreadHideFromDebugger`（仅当前线程）、`debuggerAttached`（DebugPort/DebugObjectHandle/DebugFlags，只记录不退出）。注入/反射到宿主时也会执行，可能让宿主忽略 Ctrl+C、对宿主 ntdll 做 unhook（见 §3.1）。
- 失败按层/按调用降级：读盘或取 ntdll 基址失败时 `ntAvailable()` 为 false，调用方回 kernel32/Toolhelp；gadget 缺失时退直接 syscall；单个 stub 解析/分配失败只影响该调用；部分 unhook 失败不会让整层失效。

**边界**：

- 只绕**用户态** hook；内核回调、内存审计、ETW、云查杀、行为基线仍能观察。360 实测成功只能说明“与用户态 hook 假设一致”，不是对所有 360 版本或所有 EDR 的证明。
- 防调试是轻量的启动期动作，不是进程级、持续的反调试；不退出、不反沙箱/反 VM。
- 并发安全：`ntL.stubCache`（map）与 `writeStub` 的 `poolUsed` 无锁；任务 goroutine 与主循环/睡眠路径并发首次调用 Nt 时，可能触发 map 并发写或池区域竞争；当前依赖调用时序，未用 `-race` 验证。共享模块应加锁或启动时预生成 stub。
- 跳板池页面是 RWX；unhook 会临时把可执行节设为 RWX；unhook 只恢复可执行节，数据节 hook 不在覆盖范围。
- 非 Windows x64 没有这一层，退回普通 API/Go 计时器。

### 3.7 Sleep Mask：原理、模式与边界

**检测面**：内存扫描（映像里的 Go 符号、配置/PSK、主机名、用户名、C2 地址；堆上的字符串副本）、RWX 页、模块外线程入口、线程挂起/恢复、Nt 调用、工具快照。

**执行模型**（`sleepmask_windows_amd64.go`）：

1. 用 `VirtualQuery` 锚点定位自身映像基址（支持反射加载），解析 PE 节表。
2. 排除自身映像、上下文 arena、机器码页、PEB、`KUSER_SHARED_DATA`、所有线程 TEB 与**整段线程栈保留区**（TEB `DeallocationStack` 起，含调用方）。1.9.2 不再创建掩码线程，因此没有“掩码线程 TEB/栈”这一项。
3. 枚举进程线程并打开全部线程句柄（含调用方）；规划堆范围、把页保护改为 RWX（保留执行位）并记录旧值；把上下文/句柄数组/范围数组放在独立 `VirtualAlloc` arena（0x8000），不能放 Go 堆。
4. 调用方预挂起除自身外的全部线程并静置 50ms；再校验一次线程集合，出现新线程就跳过本轮。此时除调用方外没有可运行的 Go 线程。
5. 调用方线程直接 `CALL` 进入机器码（`maskcall_windows_amd64.s` 的 `callMaskStub`）：在**同一线程**上加密映像/选定堆页 → `NtDelayExecution` → 解密 → 返回；随后调用方恢复预挂起线程、恢复页保护、关闭句柄。不再创建掩码线程，不再挂起/恢复调用方，也不再使用 `WaitForSingleObject`。
6. 机器码调用不经过 Go 的阻塞系统调用封装，避免 Go runtime 误判 M 进入阻塞 syscall 而在加密窗口内新起 M 线程——这是对 Cobalt Strike in-thread sleepmask 的关键对齐点。
7. `callMaskStub` 之后到机器码返回之间不执行 Go 代码；返回后先恢复其它 Go 线程再做日志/分配/页保护恢复。线程集合校验之后仍可能新起 OS 线程（残余窗口）；`full` 模式对此更敏感。

**加密范围**：

- **映像节**：只加密有文件内容的部分 `min(VirtualSize, SizeOfRawData)`；纯 bss（`RawSize==0`）跳过；PE 头页单独成段，不能与 `.text` 合并（`VirtualProtect` 的旧保护取整段第一页属性，合并后恢复会把 `.text` 变成不可执行，实测会崩）。头页超过 4 页时不加密（`imageHeadersRegion` 上限）。
- **堆模式**（`sleep_mask_heap` / `XT_SLEEP_MASK_HEAP`）：
  - `auto`（默认，1.9.2 起）：**needles**（只加密敏感字符串页；不再因私有内存小就全堆加密）；
  - `full`：加密全部可枚举私有堆，但单区 >32MB 跳过、总量封顶 64MB（不是“绝对全堆”）；失败可退回 `needles`；
  - `needles`：扫描私有内存中的敏感字符串（PSK、listener 地址、主机名、用户名、local IP、横向 link_key 中长度 ≥8 的项），加密命中页及前后各一页；每轮重扫（`cacheTTL=0`），扫描用 `NtReadVirtualMemory` 分块读取，1MB 块 + 重叠；上限 256MB / 1024 页。`beacon_id`、file_node 路由、一次性凭据、remark、任务输出/插件缓冲未列入清单；<8 字节的字符串被跳过；base64/派生/会话密钥不在覆盖范围；
  - `off`：只加密映像节。
- **堆加密的排除范围**（不是“这些都不加密”的列表；映像节/头页仍按上文加密）：自身映像分配、arena、掩码机器码页、PEB、各线程 TEB 与用户栈（按 `DeallocationStack` 排除整段保留区）、`KUSER_SHARED_DATA`（`0x7FFE0000`，内核共享只读页；实测加密它会让掩码线程立刻异常）。排除范围**不含** BOF/PE 插件映像与 Nt 跳板池，`full` 模式可能把它们一并加密；`full` 也无法排除未来新起线程的栈/TEB。
- **密钥流**：64 位种子（`UnixNano ^ pid<<17`）+ 每字节 LCG 推进；加解密同一段机器码，对称可逆。这是**轻量混淆**，不是 AES 等密码学保护；密钥/算法和掩码代码在进程内仍可被逆向/读取。

**护栏与降级**：

- 手工配置默认开启；**1.9.2 起生成载荷默认开启**（in-thread + auto→needles），`tcp.json` 的 `lateral.builder.disable_sleep_mask=true` 可关闭；手工配置可用 `disable_sleep_mask` 或 `XT_NO_SLEEP_MASK=1` 关闭；`sleep_mask_heap` 配置/环境变量；`XT_SLEEP_MASK_VERBOSE=1` 日志；`XT_MASK_DEBUG_FILE` 排障文件；`XT_MASK_NO_HEADER=1` 跳过头页；`XT_MASK_FULL_MAX_REGION` 调 `full` 单区上限。
- `sleepContext`：`taskInFlight()` 为真时只做 `NtDelayExecution`，不做混淆（避免挂起任务线程、避免任务新起 Go 线程撞上加密窗口）；睡眠时长 <500ms 不混淆；`sleepMaskUsable()` 需 Nt 可用、能定位映像、能构造掩码机器码；失败逐级回退。
- `taskBusy` 只在 `executor.dispatch` 同步执行期间计数：0xB3 终端、0xB5 转发、0xB6 中继这类“受理即回执”的后台长驻任务**不持有** `taskBusy`；0xA8 BOF 的 `phase=async`/入口超时后线程也可能继续跑而不持有计数；`pluginSlot` 只是单会话位，不阻止混淆。它们仍可能在后续空闲时被混淆挂起/加密；新监听器应把 busy 计数扩展到任务生命周期（或明确关闭混淆）。
- `-mask-test` 直接调 `sleepMasked`，绕过 `disable_sleep_mask`/`taskInFlight`，且**不读 `beacon.json`**（不调用 `loadConfig`/`setSleepMaskPolicy`）：要测 `off/full/needles` 只能设 `XT_SLEEP_MASK_HEAP=off|full|needles`，`XT_NO_SLEEP_MASK` 不会被自检遵守；默认 30 轮，`XT_MASK_TEST_SECONDS` 可调。**只在空配置手工构建中可用**：1.8.3 嵌入配置分支仍跳过 `flag.Parse` 且有意不引用自检入口（保持自检 marker 被 DCE）；保留控制台需 `XT_KEEP_CONSOLE=1`；仅调试使用。
- 失败路径是“页保护恢复”级别，不是事务；1.9.2 为 in-thread，机器码异常直接带走当前线程/进程，不再存在等待超时后“密文残留在进程里继续跑”的掩码线程路径，但仍**没有解密完成标志**；`maskThreadExclusions` 对 `threadInfo` 失败的线程静默跳过，不会中止本轮。建议后续增加完整标志与失败终止策略；`NtDelayExecution` 的 NTSTATUS 也未检查。
- 线程枚举仍用 `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)`；挂起/恢复依赖 `NtSuspendThread/NtResumeThread`。1.9.2 的 in-thread + needles 显著缩小了“检查后新起 OS 线程”窗口，但并非数学零风险；**同步 execute 期间**已禁用混淆，0xB3/0xB5/0xB6/BOF 异步等后台阶段仍不保证（见上）。
- 加密窗口内**所有参与加密的范围**（映像节、PE 头页、堆页）都会被设为 RWX（内容已加密），不只是 `.text`；RWX 页本身可能被高级 EDR 标记。新模板可考虑对纯数据/堆范围用 `PAGE_READWRITE`、仅对执行页保留执行位；`full` 的 auto 阈值与 `needles` 覆盖范围都有边界。

**实测证据（来自仓库记录，非本文新测）**：

- 仅映像加密时，外部扫描在 `SLEEPING` 阶段映像内命中 0，但堆副本仍命中；加入堆加密后，Win10 本地 full/needles 的 `SLEEPING` 总命中 0，清醒时命中（映像 + 堆副本）；Win7 31 次采样 `SLEEPING` 总命中 0、AWAKE 命中映像内；PowerShell 宿主 `auto→needles` 下 PSK 在睡眠窗口命中 0。
- 成本参考：15.8MB 堆 / 32 区域，3s 睡眠额外约 59ms；64MB 私有内存的 needles 扫描约 120ms；实际随主机状态变化。
- **重要限制**：这些是 `maskscan`（自研 `ReadProcessMemory` 扫描）与 `-mask-test` 的结果；没有用 360 自身内存扫描器做对照。`maskscan` 的 `inImage` 与 `hits` 要分开看：`off` 模式睡眠时总命中可能非 0，但映像内应为 0；`needles` 也只保证清单内字符串的命中页被加密。

### 3.8 平台 / 降级矩阵

| 平台 | Nt 层 | Sleep Mask | 0xB4/0xA3 | 父进程伪造 | 启动抖动 | 结论 |
|---|---|---|---|---|---|---|
| Win7 x64 | ✅ go 1.20 构建 | ✅（TEB/栈竞态修复后） | 代码支持；**Win7 注入/克隆未单独验证** | 取决于会话；session 0 会回退 | ✅ ±25%；基数上限 60s（实际约 75s） | 已验证运行/上线/命令/0xA2/Sleep Mask/kick 重连 |
| Win10 x64 + 360 14.0.1.1530 | ✅ | ✅ | ✅（x64/x86 目标；自派生目标 + 最小权限；x86 另需 PE32/386 载荷） | ✅（同会话） | ✅ | 主要实测环境；注入/克隆实例仍可能被清理；2026-12-15 起 x86 PE32 克隆/注入与自动选型已实测 |
| Win11 x64 | 预期可用（x64 代码路径；偏移未验证） | 预期可用 | 预期可用 | 预期可用 | ✅ | **未测试** |
| Windows 386（64 位系统上的 WOW64） | ❌ 无 x64 Nt 层；注入用 ntdll 导出优先 + kernel32 回退 | ❌ | ✅ 仅 x86 目标；PE32 反射加载；386 后门与 360leakfixer 克隆/注入已实测 | 取决于会话 | ❌ 固定延迟、不夹 60 | 2026-12-15 实测 C2/0xA2/x86 注入/克隆；无 Sleep Mask；Win7 32 位未验证 |
| Windows arm64 | ❌ 回退普通 API | ❌ | ❌ 不声明/不支持 | 取决于会话 | ❌ 固定延迟、不夹 60 | 只保证编译/基础功能；未加固 |
| Linux | ❌ | ❌ | ❌ | ❌ | ❌ 固定延迟 | 基础后门功能；不在本轮加固范围 |

**降级语义**：Nt 层缺失 → kernel32/Toolhelp；Sleep Mask 不可用/失败 → `NtDelayExecution` → Go 计时器（但失败可能已损坏密文，见 §3.7，不能视为安全回滚）；父进程伪造被拒 → 普通隐藏启动；0xB4 失败只报错、不回收远端内存；PE 克隆失败终止子进程；旧 donut 克隆失败不终止已启动模板进程。能力声明按平台/架构 fail-closed。

**Go 1.20 约束**：配套后门和共享加固代码必须保持 `go 1.20` + 纯标准库（`syscall`、`unsafe`、`debug/pe`），不得引入 `golang.org/x/sys` 或 Go 1.21+ API（`min/max`、`slices`、`maps`、`math/rand/v2` 等）；Win7 必须用 go 1.20 工具链实际编译，`go.mod` 版本号不够。

---

## 4. 网络与线协议侧

### 4.1 XTLP/1 的安全基线（先分清“安全”与“免杀”）

XTLP/1 是 TCP 监听器与后门之间的数据面接入协议（README 称数据面；代码注释有时称控制面，指同一条通道），实现在 [`beacons/tcpproto/`](../listener/tcp-listener/beacons/tcpproto/)；监听器接入在 [`ingress.go`](../listener/tcp-listener/ingress.go)。它的设计目标是认证、机密性、完整性与可靠性，**不是传输伪装**。

| 机制 | 实现 | 备注 |
|---|---|---|
| 帧格式 | 24B 明文头（magic `XTLP`、version=1、type、flags/reserved、seq、length）+ 密文体；头作为 AEAD AAD | `MaxPayload=1MiB`；握手明文帧上限 64KiB |
| 握手 | HELLO/HELLO_ACK 明文 body + HMAC-SHA256；HELLO 绑定 `nonce_c`、时间戳、beacon_id、caps、hostinfo；ACK 的 MAC 绑定 `nonce_c`；ERROR 明文 body 无 MAC | 握手阶段 HELLO/ACK 是**明文 + HMAC**，不是加密；ERROR 明文且未认证，on-path 可伪造让后门误判“被拒绝”而重连 |
| 会话加密 | HKDF-SHA256（salt = `nonce_c` 拼接 `nonce_s`，ikm=PSK）派生双向密钥；AES-256-GCM；nonce = 方向码(4B) 拼接 seq(8B) | 方向码 c2s=1/s2c=2；同一连接内 nonce 不重复；`length` 校验 + AAD 覆盖头 |
| 序号与重放 | 发送从 1 递增（写锁内自增）；接收要求 `seq` 严格等于期望；不连续即断链，不重传；握手时间窗 ±300s；`ReplayCache` 记 `sha256(nonce_c)[:8]`，窗口 300s，进程内缓存 | 防重放是**基线**：重启丢失；不挡窗口内“攻击者自己先发起一次合法握手再重放”（需 PSK/本身就是合法后门）；**监听器重启后 300s 内，抓到的旧 HELLO 可无 PSK 重放（MAC/时间戳仍有效、nonce 缓存为空）并顶掉真实会话**；持久化 nonce 缓存或服务端 challenge 可缓解 |
| 会话内错误 | 会话建立后只收加密帧；错误走加密 `FrameSessionError`（0x16）；握手阶段的 ERROR 明文且无 MAC，会话满等错误也在此阶段 | 会话内加密防中间人注入 DoS；握手期明文 ERROR 未认证，是边界；不要写“所有错误帧都认证” |
| 应用保护 | 结果超限由 `FitToBudget` 裁剪；任务摘要/凭据脱敏；单连接 panic 隔离；白名单；会话上限 | 属安全/健壮性，不是免杀 |
| 监听器约束 | 握手 15s 超时；失败多静默或统一错误（见 §4.2 响应矩阵）；`allow_from` 空=不限且仅作用于 27901；`max_sessions` 默认 256；在线窗口 `max(3×sleep,60s)` + 30s 宽限；写超时 30s；同 `beacon_id` 新会话顶旧连接 | 在线窗口取后门自报 sleep；读超时取窗口+宽限，单次轮询超时是另一回事；改 sleep/超时需同步 |

**可复用的部分**：`tcpproto` 的纯标准库、go 1.20、与 SDK/beacon 解耦；帧头+AAD、方向/序号 nonce、HKDF、严格序号、加密会话错误、长度边界、错误码、脱敏、golden vector 测试，都是新监听器线协议的可靠起点。**但请按新协议需求重新评估握手元数据是否明文、是否要 TLS/HTTP 封装。**

### 4.2 当前网络检测面（必须如实写）

| 观察点 | 现状 | 影响 |
|---|---|---|
| 协议/端口指纹 | 默认数据面 `0.0.0.0:27901`；横向中继 `0.0.0.0:27902`（仅 `lateral.enabled=true` 时监听）；帧头固定 magic `XTLP`；无 TLS | 端口扫描/DPI/主动探测可快速识别；可配但无随机/常见端口/敲门/复用 |
| 横向中继 | 启用时独立 TCP 端口（默认 27902）；明文单行握手（以 `hello` 开头、含 `xtlateral-relay/v1`；行上限 1KiB、20s 超时）；格式非法/超长/超时静默；route/凭据不符统一 404 错误行；节点级随机 route + per-link 凭据；无 IP 白名单、无 TLS | 随机 route 与 per-link 密钥是安全设计，不是流量伪装；中继端口仍是可被扫描的暴露面 |
| 主动探测 | 响应取决于首帧类型（见下表）；会话满、来源已放行时在认证前回明文 `会话数已达上限`；`allow_from` 拒绝静默 | 不同响应本身可指纹；错误文案/是否回包都可观察 |
| 握手元数据 | HELLO 明文携带 beacon_id、caps、hostinfo JSON（主机名、用户名、OS 类型/版本、local IP 等）；HMAC 只保证完整性，不保密 | 被动抓包即可读主机信息与能力；对隐私/检测都不利 |
| 帧头与包长 | 每帧 24B 明文头保留 type/seq/length；密文长度 = 明文 + 16B tag；无填充 | 可看协议类型/序号/大致长度；无长度桶/填充 |
| 流量特征 | 每个后门实例一条长连接（注入/克隆/横向叶子可各自建立）；握手后立即首轮 POLL，空闲时 4–6s 一轮（生成载荷固定 5s），有任务/结果时背靠背；首次连接前有启动延迟（Win x64 2s±25%，基数上限 60s） | 周期性小包 + 长连接；活跃期突发；时序措施弱 |
| 加密边界 | 仅会话帧体 AES-256-GCM；握手、帧头、主机信息、握手期错误不加密（ERROR 无 MAC，可被注入伪造） | **不要写“全程加密”**；准确说法是“会话帧体加密，握手元数据、帧头与握手期 ERROR 明文/未认证” |
| 传输伪装 | **未实现** TLS/HTTPS、HTTP/WebSocket 伪装、流量填充、强时序混淆、端口伪装/敲门、代理/域前置、SNI/证书管理 | 面向 NIDS/EDR 联网检测时是最短板；内网直连测试不能证明网络侧抗检测 |
| 附属通道 | 0xB3/0xB5/0xA8/0xA5/0xA6 走明文 `ws://`，0xA3/0xB4 走明文 `http://`；0xB3/0xB5 的会话/转发 key 在 URL 查询串；不支持 `wss`；0xB5 控制首帧 `hello`（含 `proxyv1`）、约 25s WS Ping，数据帧是 AES-128-CBC + 固定 IV（=key）的 hex 文本；0xB3 载荷为 AES-128-GCM v3，但 key 在明文 URL；文件/取件面有应用层帧加密但无 TLS | 传输层/URL/握手明文；应用层有加密不等于传输安全；新监听器应统一到 TLS/wss + AEAD，密钥不放 URL |
| DNS 行为 | 直连优先用 `listener_addr` 做 UDP 路由探测；监听器地址为域名时仍会解析；横向叶子无 `listener_addr` 时回落 `www.baidu.com:80` | 直连用 IP 可避免公网 DNS；叶子需要修 `localIP` 或显式传地址 |
| 生成载荷的 jitter | 1.8.3 起 `buildLeafConfig` 注入 `jitter_percent=20`；`applyDefaults` 对省略字段也补 20 | 显式 `"jitter_percent":0` 仍可关闭；见 §2.3 |
| 重连退避 | 3→30s，±20%；成功后不复位 | 可被观察到重连节奏；不会形成固定周期但也不是强混淆 |
| 附属错误/日志 | 监听器日志有会话/任务/主机信息，但节点日志不写 PSK；错误回执避免细分认证失败/重放 | 日志/错误不要回显密钥；测试时注意不要泄漏任务内容 |

**主动探测的实际响应（按当前代码，容易写错）**：

- 合法 24B 头 + `HELLO_ACK` 或 `ERROR`：回明文 ERROR（`首帧必须是 HELLO`）。
- 合法头 + 非明文类型（加密帧 0x10–0x16、未知类型）、HTTP 请求、坏 magic/version/length：**静默断开**。
- 合法头 + HELLO 但 body 空/短/坏 MAC：`握手认证失败`；时间戳超窗：对应文案；重放：同 `握手认证失败`；缺 beacon_id：`缺少 beacon_id`。
- `allow_from` 拒绝：静默断开；会话已满且来源已放行：读取首帧之前回明文 `会话数已达上限`。

**不要把这些当成网络免杀证据**：360 主动防御实验是内网直连、没有 TLS 解密、没有 NIDS；阻断 360 云上报是测试环境措施；`docs/winapi-sleepmask-hardening-20261214.md` 也明确写了“无窗口不是运行期隐身，网络行为仍可被 EDR 观察”。

### 4.3 给新监听器的网络设计选项（建议，当前未实现）

| 选项 | 收益 | 代价/注意 |
|---|---|---|
| TLS（自签 + pin，或公网 CA + 真域名） | 消除控制通道的明文握手/帧头；侧通道仍需各自 wss/TLS 化；裸 `net.Dial` 无代理支持，要过代理需另加实现 | 自签证书/JA3/JA4 可指纹；公网 CA 需域名/证书运维；TLS 解密设备仍可见 SNI；引入 SNI/证书/JA3/JA4 新检测面；必须对齐 TLS 版本/cipher/ALPN |
| HTTP/WebSocket 封装 | 藏进常见协议，便于过代理/防火墙 | 要模仿头序、UA、路径、状态码、心跳语义；Go 默认 HTTP 栈有指纹；长轮询/WS 也有节奏特征 |
| 域前置 / CDN | 隐藏真实回连域名/IP | 需要可前置域名、CDN 容忍 SNI/Host 不一致；成本、封禁、合规风险高；HTTP/2/3 更复杂 |
| 帧填充 / 长度桶 | 降低长度侧信道 | 带宽/延迟成本；固定填充规则本身也会成为指纹；需版本协商 |
| 时序整形 | 打散周期/突发 | 操作延迟、在线窗口、超时都要联动；复杂且不应牺牲任务响应；核心目标应先是“不做固定周期” |
| 握手元数据最小化 | 减少明文泄漏 | 只留 `beacon_id+nonce+ts`，hostinfo/caps 移到加密后首帧；需要改协议/兼容性评估 |
| 端口与入口 | 避免默认 27901/27902 | 443/8443/80、端口复用、与业务同口随机路径；所有端口加白名单/限速；payload 下载服务也应避免默认长期开放 |
| 附属通道统一 | 消除 ws/http/URL key 等旁路指纹 | 0xB3/0xB5/0xA8/0xA5/0xA6 改 wss/TLS + 证书校验、密钥不放 URL；0xA3/0xB4 载荷拉取改 HTTPS；0xB5 数据帧升级 AEAD；stage1 URL 改 HTTPS/加密 |
| stager/下载服务 | 降低“CS 风格”特征 | 去 `/a` 与 `IEX(DownloadString)` 模板；HTTPS + 一次性令牌 + 来源限制；优先内存加载/短 stager；`payload` 服务用完即停 |

**推荐顺序**：如果目标环境有 NIDS/EDR 联网检测，先把**传输**升级到 TLS 或真实业务协议封装，并最小化握手明文；如果只是内网/实验环境，可以保留 XTLP 作为基线，但必须在文档中标注“网络侧仅加密、不伪装”。不要在没有测试的情况下宣称“TLS 就免杀”——证书、SNI、JA3/JA4、流量节奏都是新的检测面。

### 4.4 网络侧检查清单

1. 协议指纹：magic/版本/端口/首包/错误帧是否能被主动探测识别？能否藏进 TLS/HTTP/业务协议？
2. 加密边界：哪些字段明文（帧头、握手、hostinfo、错误）？AAD 是否覆盖头？未认证连接是否有回包？
3. 帧格式：type/seq/length 是否明文？有无填充/长度桶？最大帧、分片、结果裁剪是否会导致异常包？
4. 认证与重放：PSK 长度/轮换；双向 nonce/challenge；时间窗；nonce 缓存作用域/持久化/上限；窗口内自建握手重放；限速/封禁；错误文案是否统一。
5. 时序：默认 sleep、分布、**生成器是否真的注入 jitter**；空闲下限；活跃期突发；启动延迟的平台差异；退避是否重置/抖动。
6. 连接：长/短连接、连接数/超时、在线窗口、顶号、重连风暴、DNS 行为、代理兼容。
7. 伪装：TLS 版本/cipher/ALPN/SNI/证书；HTTP 头序/UA/路径/状态码；CDN/域前置；WS 子协议；填充/整形；端口选择。
8. 附属面：payload 下载、中继、终端、转发、文件面的协议/加密/密钥位置/来源限制/是否常驻。
9. 测试：主动指纹（按 §4.2 响应矩阵记录静默/ERROR；中继 27902 如启用；TLS 指纹）+ 被动（抓包首包/包长/周期）+ 主机侧（DNS/外联/进程链）；**不要用“AV 没告警”替代网络检测结论**。
10. 文档：逐项标注“已实现/未实现/仅弱效果”；安全设计与抗检测分栏；写明测试前提（直连/代理/无 TLS 解密/无 NIDS）。

---

## 5. 验证方法：怎么证明“确实有效”

### 5.1 环境与对照

最小验证矩阵：

| 环境 | 用途 | 说明 |
|---|---|---|
| Windows 10 + 360 主动防御 | 行为/注入/无窗口/PSK needles 观测的主要实测 | 记录 360 版本、规则库/升级时间、主动防御是否开启；本次为 360 14.0.1.1530，Win10 19045；内存扫描对照主要在 Win10 开发机与 Win7 上做 |
| Windows 7 RTM | 兼容与 Sleep Mask 回归 | 必须用 go 1.20 构建；验证上线、命令、0xA2、Sleep Mask、kick 重连 |
| Windows 10 开发机 | 单测、mask 自检、注入本地自测 | 可跑 `go test`、空配置手工构建的 `-mask-test`、`maskscan` |
| 对照样本 | 防止误判 | 正面对照：已知会触发的行为（如旧版 `reg.exe` / `tasklist` 路径）应被拦；负面对照：无害 Go 程序（实测可稳定存活 120s）。不要只看“样本没报” |

记录并固定：OS 版本、AV/EDR 版本与规则、Go 工具链、commit、构建参数、产物 sha256、测试时间、审批记录（如适用）。不要把真实目标信息/密钥写进报告或提交。

### 5.2 自动化测试现状

当前可跑的测试（命令以仓库为准；节点侧需要 `sdk/`）：

```bash
# 线协议（纯标准库，无 SDK）
cd listener/tcp-listener/beacons/tcpproto && go test ./...

# 后门模板：在 Windows x64 上运行；含 Nt/Sleep Mask 专项测试（TestMain 默认关闭混淆，仅专项用例开启）
cd listener/tcp-listener/beacons/beacon-tcp && go test ./...

# 节点（需要仓库根有 sdk/；编译集成用例需要 Go 工具链）
cd listener/tcp-listener && gofmt -l . && go vet ./... && go test ./...
```

已覆盖的关键行为：

- `builder_test.go`：`buildLDFlags` 默认 GUI；真实编译并解析 PE 子系统（`TestCompileWindowsSubsystem`）；overlay 注入配置（link_key / listener_addr / beacon_id）；`windows_shellcode` 的 hex、sha256、`MZ` 头、base64 配置存在性；菜单 Console 选项。
- `stager_test.go`：`payload` 多端口、幂等复用/替换、允许名单、`rebuild` 热替换、脚本形状、无 PSK 输出、参数校验；真实编译用例 `TestBuildStagerPayloadCompilesWindows` 在 `builder_test.go`。
- `stealth_windows_amd64_test.go`：Nt 层/SSN/跳板、`NtDelayExecution`、掩码机器码加解密对称、`sleepMasked` 两轮后映像复原、`NtQuerySystemInformation` 进程快照。
- `inject_windows_amd64_test.go` 的注入本地自测：`XT_INJECT_PE=<一个只导入 kernel32 的 x64 PE> go test -run TestInjectPELocal -v .`（默认跳过）。
- **1.9.0 新增**：`arch_windows_test.go`（`winArch(self)` 与可选外部目标 `XT_ARCH_PID`/`XT_ARCH_WANT`）；`reflectload_pe32_windows_test.go`（PE32 机器识别、最小 PE32 解析/映像构造）；`inject_pe32_integration_test.go`（环境变量 `XT_PE32_TARGET_PID`/`XT_PE32_PAYLOAD`、`XT_PE32_CLONE_TEMPLATE_PID`/`XT_PE32_CLONE_PAYLOAD`、`XT_INJECT_PE_PID`/`XT_INJECT_PE_PAYLOAD`、`XT_CLONE_PE_TEMPLATE_PID`/`XT_CLONE_PE_PAYLOAD`，默认跳过，人工在测试机执行）；`procops_test.go`/`config_test.go` 覆盖 386 平台能力与 `proc_arch_v1`/`bof_pe_v1` 口径；listener 的 `TestBuildWindowsShellcodeProducesHex` 真实编译 amd64 与 386 并校验 PE Machine。
- `tcpproto`：握手/密钥派生/golden vector、帧加解密、序号/重放、消息编解码、结果预算、脱敏等。
- 其他：`pull_test.go`（HTTP 取件/hex 解码/sha256(hex 原文) 校验/凭据脱敏）、`reflectload_windows_test.go`（`isPEPayload`/PE 解析）、`procops_test.go`（PID 护栏/提前失败）、`smoke_test.go`（Linux 叶子真实编译 + 协议端到端；Windows 跳过）、`builder_test.go` 的菜单/非法选项/缺 `push_grants`/`GOROOT`/`compileEnv` 用例。

> `main_test.go` 的 `TestMain` 默认关闭 Sleep Mask；只有 `stealth_windows_amd64_test.go` 等专项用例自行打开。不要误以为整套 `go test` 都在混淆下执行。

**未被自动化覆盖 / 只靠人工**：Win7/Win10+360 的无黑窗、无 conhost、`MainWindowHandle`；子进程无窗口；0xB4/0xA3 在 360 的成功条件与调用方身份效应；双分区推送与 `artifact_role`；`stage1`/`maskscan` 的实测；`payload` 真实端到端投放；`argv` 不含密钥；临时目录清理（有 defer）/`GOCACHE` 清理（无清理逻辑）；`ModConfig` 刷新。Sleep Mask 的 auto/full/needles 选择、堆/线程排除、Win7 TEB/栈修复、失败路径没有自动化断言（`TestSleepMaskedRestoresImage` 只验映像复原，不验堆）；宿主副作用、Nt 层并发（未跑 `-race`）、嵌入配置/注入宿主下 PE 插件子进程行为、旧 donut clone 清理也未覆盖；1.9.0 的逐进程架构判定、PE32 解析/派发有单测与目标机 env-gated 集成自测，但“目标进程为新起/不在快照”和 360 自保护条件仍靠人工。只有部分真实编译用例（`TestCompileWindowsSubsystem`、`TestBuildWindowsShellcodeProducesHex`）检查 `-short`；`TestCompileLeafInjectsLinkConfig`、`TestCompileTrojanCarriesListenerAddr`、`TestBuildStagerPayloadCompilesWindows`、`smoke_test` 在 `-short` 下仍执行（缺 `beacon_src` 时另行跳过），`-short` 不是离线/快速开关；当前没有 CI 工作流。

**基线核对**（编写本文时）：在 Windows 开发机上 `beacons/tcpproto` 与 `beacons/beacon-tcp` 的 `go test ./...` 通过；本机未放置 `sdk/`，节点侧测试未重跑。`go test` 不能替代目标环境实测，尤其是 Windows 7 与 360。

### 5.3 Sleep Mask 验证（`-mask-test` + `maskscan`）

**必须用手工构建（`config_default.go` 保持空值）验证。** builder 生成的载荷 `embeddedConfigValue` 非空，`main` 会跳过 `flag.Parse()`，且 1.8.3 有意不在嵌入分支引用自检入口（避免自检 marker 进入正式载荷），因此 `-mask-test` 不会进入自检、也不会写 `XT_MASK_PHASE_FILE`；此时 `maskscan` 会把空阶段当作 AWAKE，得出“未观察到差异”。手工构建（控制台版，便于看输出）：

```bash
cd listener/tcp-listener/beacons/beacon-tcp
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o beacon-selftest.exe .
```

在目标机（Win7 上 `beacon-selftest.exe` 与 `maskscan.exe` 都必须用 go 1.20 构建）：

```bat
set XT_KEEP_CONSOLE=1
set XT_MASK_PHASE_FILE=%TEMP%\maskphase.txt
start "" /b beacon-selftest.exe -mask-test
rem 记下输出里的 pid / image base / image size，然后：
maskscan.exe <pid> XT_IMAGE_ONLY_MARKER_7b2e84c1d5a90f632e41 8 "%TEMP%\maskphase.txt" 0x400000 0x64A000
```

注：`image base/size` 用 `-mask-test` 实际打印值，上面是示例。`-mask-test` 会反复 `AWAKE → SLEEPING → AWAKE`（默认 30 轮，`XT_MASK_TEST_SECONDS` 调单轮秒数），并把阶段写到 `XT_MASK_PHASE_FILE`；`maskscan` 按阶段统计 `hits` / `inImage`。**自检不读 `beacon.json`**（不调用 `loadConfig`/`setSleepMaskPolicy`）；要测堆模式只能在启动前设 `XT_SLEEP_MASK_HEAP=off|full|needles`，`XT_NO_SLEEP_MASK` 不会被自检遵守。

`hideConsoleWindow()` 对控制台构建也会调用 `FreeConsole`（除非 `XT_KEEP_CONSOLE=1`），所以手工自检要设 `XT_KEEP_CONSOLE=1` 保留控制台，否则看不到 `-mask-test` 输出；如果用 GUI 构建自检，需自行重定向/记录输出。在同等/更高权限下运行 `maskscan`（否则可能打不开目标进程）；生产 GUI 构建不便于采集自检输出。

判读：

- 仅映像加密（`XT_SLEEP_MASK_HEAP=off`）：`SLEEPING` 的 `inImage` 应为 0；`hits` 可能仍大于 0（堆上的副本），这正是需要堆加密的原因。
- `full`/`needles`：期望 `SLEEPING` 的 `hits` 与 `inImage` 都接近 0；`AWAKE` 有命中，证明标记确实存在、扫描器有效。
- 如果 `AWAKE` 都扫不到标记，先检查 marker/映像范围/阶段文件，别直接下“混淆成功”结论。
- 成本：记录单轮 `sleepMasked` 耗时、`-mask-test` 中的 `plan=[...]`、`XT_SLEEP_MASK_VERBOSE=1` 日志；大堆/宿主进程下注意心跳延迟。
- `maskscan` 是自研扫描器，`phaseFile` 同步是粗粒度；它不能证明 360 的内存扫描器一定看不到，也不能覆盖全部内存（只扫 ≤64MB 的区域）。

### 5.4 行为与网络验证要点

- **进程树**：执行 0xA1/0xB2 时抓 `Win32_Process`（ParentProcessId、CommandLine、ExecutablePath）；确认 0xA1 的 `cmd.exe` 命令行为 `cmd.exe /Q /D`、父进程为 explorer（同会话时）；确认 0xA2 无 `tasklist/wmic` 子进程；确认 0xB2 新进程父进程与窗口状态；确认进程树无 `conhost` 子进程（进程树口径；`CREATE_NO_WINDOW` 不等于绝无隐藏控制台，需要时补窗口/`ConsoleWindowClass` 检查）。同时观察宿主控制台是否被 `FreeConsole`、宿主 Ctrl+C 是否被忽略（见 §3.1 宿主副作用）。
- **注入/克隆**：优先用后门 0xB2 自派生的非关键进程（如 notepad）；确认目标与模板为 x64 或 WOW64 x86，并先刷新 0xA2 让进程快照包含目标 PID 与 `arch`（1.9.0 起自动选型依赖该快照；目标不在快照会被 master 拒绝）；确认目标线程存活、新主机上线且 `cpu`/`current_process` 符合预期、命令可执行；x64 主机可测 x64/x86 目标（x86 目标用 PE32），386 后门可测 x86→x86（PE32）；再测 explorer/外部进程作为反例；记录 `Access denied` / 线程退出码等失败信息；观察失败后远端内存是否残留、旧 donut clone 模板进程是否残留。注入/克隆在平台侧通常需要审批，按流程执行。
- **网络（XTLP / 中继）**：抓包看首个应用层字节（24B 头；`WritePlainFrame` 分两次写，抓包可能看到两段）、握手是否明文、帧长/周期、是否有填充、是否 TLS；按 §4.2 矩阵测主动探测（静默/ERROR 分别记录），启用横向时探测 27902 的非法行/合法随机 hello（应静默/404）；用抓包或轮询看连接节奏（单次 `Get-NetTCPConnection` 看不出周期）；检查目标是否在启动延迟前发起 DNS/外联。**这些检查会暴露当前网络侧缺口**，不要只看“连接成功”。
- **附属通道 / 重放 / 时序**：抓 0xB3/0xB5/0xA8/0xA5/0xA6 的 `ws://` Upgrade 及 0xB3/0xB5 的 `?type=t&key=...`、0xB5 首帧 `hello` 与约 25s WS Ping、0xB5 数据帧 hex CBC；0xA3/0xB4 的 `POST http://.../api/v1/<route>` + `X-VB-Session`；stager 的 `GET /a` 与 `/<hex>.exe`。重放：抓 HELLO 在 300s 内重放应被拒（同认证失败文案）；重启监听器后再测一次（见 §4.1）。观察握手后是否**立即**首个 POLL、随后才 4–6s（生成载荷 5s）。
- **功能回归**：`host.cmd`（含 `reg query`/`tasklist`）、`host.proc.list`、`host.exec`、`host.inject`/`host.clone`、`host.kick` 后自动重连、心跳间隔修改（0x002）、文件/插件能力（需要 `file_node` 路由）。每改模板或生成器都要重跑。
- **Win7**：必须实机（或真实 Win7 VM）；确认用 go 1.20 编译、启动不挂、命令/快照/Sleep Mask/kick 重连正常。Win7 上的注入/克隆若要作为承诺能力，需单独补测。

### 5.5 测试卫生与证据

- 测试机放隔离网络；样本不落盘或短时投放；注意 360 云查/样本上传会污染结论。现有 `docs/xt_block_360_upload.ps1` 是**实验环境**脚本（阻断 360 进程出站 + 关闭 Defender 样本提交），不是后门能力；测试后应清理规则与 Defender 设置。使用前确认授权与实验范围。
- 报告写清：AV/EDR 版本、样本构建方式、工具链、是否落盘、是否审批、是否有人值守、测试窗口多长、是否被清理过。注意 `maskscan` 的统计口径与轮次：汇总里的“命中”是**有命中的采样数**，不是总出现次数；`AWAKE 19/19` 既出现在 README 示例，也出现在 `docs/winapi-...` 3.1 的“仅映像加密”首轮输出（该轮 `SLEEPING` 27/27 采样仍有堆副本命中、`inImage=0`）；`HARDENING`/winapi 5.3 的 Win10 full 轮记录的是“清醒命中 6（1 映像 + 5 堆副本）”（轮次/口径与 19/19 不同）。引用时注明轮次、模式与口径，不要把 README 示例当唯一来源。
- 截图/日志/产物中的 PSK、路径、主机名、用户名、审批号、内部 IP 在对外文档中要打码或移除；`docs/` 下原始报告默认不入库（见 `.gitignore`）。
- 失败结果同样要记录：explorer 注入失败、外部 notepad `Access is denied`、被 360 清理的时间点，是后续选择目标/权限/时序的重要依据。

---

## 6. 复用到新监听器

### 6.1 目录与边界

TCP 监听器的职责划分可以直接借鉴：

```
listener/<new-listener>/
  README.md  config.example.json  VERSION  CHANGELOG.md
  builder.go / stager.go / service.go / ...   # 节点：菜单、编译、投放、gRPC
  beacons/<new-beacon>/                       # 配套后门（package main，go 1.20）
  beacons/<new-proto>/                        # 线协议（独立 go module，go 1.20，纯标准库）
  tools/stage1/  tools/maskscan/              # 可选投放/验证工具（当前不进安装包）
```

- **协议/任务/配置**属于各监听器：`main.go`、`client.go`、`config.go`、`executor.go`、`tasks.go`、`procops*.go`、`beacons/<proto>/` 按新协议实现。
- **宿主侧加固**应尽量与协议无关：Nt 层、Sleep Mask、进程枚举、命令/父进程、注入/反射加载、无窗口/子进程、注册表/网络探测卫生。
- **监听器侧**：`builder.go` 的编译契约/overlay/Win7/独立 ID/双分区语义，`stager.go` 的投放服务设计，`tools/` 的 stage1/maskscan，都是可复用模式。

### 6.2 复用矩阵

| 组件 | 复用判断 | 需要改什么 / 注意 |
|---|---|---|
| `ntdll_windows_amd64.go` | **近乎直接复制**（建议入共享模块） | 自包含；注意 64KB 跳板池 RWX、仅可执行节 unhook、只绕用户态；测试 `TestNtLayerReady` 等 |
| `inject_windows_amd64.go` + `inject_windows_other.go` | 可复制（随 `winOpenProcess`/常量/`procEntry` 一起） | 依赖 `proc_windows.go` 的权限与页常量；非 amd64 兼容实现；远程线程权限 `SYNCHRONIZE` + `QUERY_INFORMATION` |
| `reflectload_windows.go` | 可复制/重构成库 | 依赖 PE32+、DIR64、IAT、入口点起线程；含 psapi 模块枚举、远程 LoadLibraryA 兜底、PE clone；依赖 `proc` 的模板路径/快照兜底与 `inject` 的 `winOpenProcess`；旧 donut 兼容在 `procops_windows.go`，不在此文件 |
| `proc_nt_windows_amd64.go` / `proc_nt_windows_other.go` / `proc_windows.go` | 可复制/重构成库 | 定义自己的 `ProcEntry`；仍逐 PID `OpenProcess`；Toolhelp 兜底；固定 x64 偏移需随 Windows 版本验证 |
| `sleepmask_windows_amd64.go` | **最值得抽成共享模块** | 去掉与 `config`/`taskInFlight`/`pageRW`/`-mask-test` 的耦合：显式传入 heap mode、needles、busy 判定、启动延迟、自检开关；自检入口不要绑在“嵌入配置跳过 flag.Parse”的分支后面；补齐失败/退出码/解密完成校验、Nt 层并发保护与 BOF 异步 busy；测试与迁移成本最高 |
| `stealth_windows_other.go` / `stealth_other.go` | 可复制 | 注意非 amd64/非 Windows 的启动延迟没有抖动；若要求一致需补齐 |
| `spawn_windows.go` / `spawn_other.go` | 适配后复制 | 0xA1 的 stdin `prompt` 标记、GBK 过滤、0xB2 的父进程伪造与 0xB2 语义是 TCP 任务层约定；其他协议可保留“隐藏+父伪造+stdin”模式，但任务接口要重写 |
| `hidecmd_windows.go` / `hidecmd_other.go` | 可复制 | 依赖 `createNoWindow`（在 `spawn_windows.go`）；覆盖命令/终端/插件等子进程创建点（clone 路径单独处理）；新监听器要逐点核对 |
| `console_windows.go` / `console_other.go` | 可复制 | 仅兜底；默认无黑窗靠 builder 的 `-H=windowsgui`；`XT_KEEP_CONSOLE` 调试保留 |
| `registry_windows.go` / `registry_other.go` | 可复制 | 纯 advapi32；注意只读字符串值；`osVersion` 可沿用 |
| `main.go` / `config.go` / `client.go` / `executor.go` | **按协议重写** | 保留模式：启动最早 `hideConsoleWindow`/`stealthStart` → `newBeacon` → `startupDelay` → 回连；嵌入配置跳过 `flag.Parse`；`sleepContext`；`taskBusy`；`setSleepMaskPolicy`。注意：① 内部模式（PE 插件子进程/自检）不能只放在 `flag.Parse` 之后，改用环境变量/显式 argv 预解析；② 反射/注入下 `os.Executable()` 是宿主 exe，PE 插件子进程会启动宿主；③ `hideConsoleWindow`/`stealthStart` 会作用到宿主（可门控）；④ 自检模式不读配置 |
| `tasks.go` / `procops*.go` | **按任务号/协议重写** | 0xA1/0xA2/0xA3/0xB2/0xB4 等是 TCP 监听器的任务约定；新协议应保持语义而不是照抄 opcode；注入/克隆的入口接线可复用 |
| `ingress.go` + `ledger.go` | 可复用模式 | 首帧 HELLO、15s 握手超时、`allow_from`、`max_sessions`、`ReplayCache`、在线窗口、同 ID 顶号、握手期明文 ERROR 边界；协议字段/会话对象需重写 |
| `beacons/tcpproto/` | 作为新协议基线 | 如果新监听器就是 XTLP/1 或兼容协议，可复用；若是 HTTP/DNS/其他，按 §4.3 重新设计；不要为了复用硬套 XTLP 的明文握手/固定 magic |
| `builder.go` 编译核心 | 可抽出复用 | `toolchain`/`gorootOf`/`compileEnv`/`compile`/`overlay`/`buildLDFlags`/`fileSHA256`；overlay 固定替换 `config_default.go`，模板必须定义 `embeddedConfigValue`；`leafConfig` 必须按新后门配置完整实现；`pushArtifact` 推送层可抽象（webshell-listener 已重复实现同一套 push_grants→FSClient→PushObject） |
| `stager.go` 投放服务 | 可复用设计/代码 | `payloadCompiler` 接口 + 多端口/幂等/来源白名单/热替换/停止；脚本与默认头按新环境替换；默认 HTTP/无鉴权不适合高防护目标 |
| `tools/stage1/` | 可复用/上移共享工具 | 当前是人工工具，未接入生成器；需 Linux gcc/ld/objcopy 构建链；新监听器若用，建议 HTTPS + stage-2 摘要/签名/状态码校验、按节保护、Nt 化、补测试 |
| `tools/maskscan/` | 可复用/上移共享工具 | 验证 Sleep Mask 的外部扫描器；跟随 beacon 模板测试；非产品检测器 |
| `HARDENING.md` / 实测报告 / 本文 | 文档模板 | 原理/开关/平台限制放共享模块 README；各监听器差异与实测放各自 docs；不要复制实验室 IP/密钥/任务号 |

### 6.3 共享模块怎么抽：先复制，后抽象

当前 `listener/` 下每个实现是独立 Go module，`listener/` 根没有 `go.mod`；因此不能直接靠 `listener/internal/...` 目录让多个 module import。推荐两阶段：

1. **先复制并保持同步**：新监听器的 `beacons/<new>/` 直接拷贝一套宿主侧文件，按清单接线、跑测试。好处是不用先做架构重构；代价是两份代码会漂移。
2. **出现第二个消费者后再抽模块**：把纯宿主侧代码抽成 go 1.20、纯标准库的独立 module，例如：

```
listener/pkg/beaconharden/
  go.mod                 # module xuantong/beaconharden; go 1.20
  nt/                    # ntdll unhook / SSN / syscall stubs / Nt 封装
  mask/                  # sleep mask、堆加密、启动延迟、自检；显式接收配置
  proc/                  # Nt/Toolhelp 快照、ProcEntry
  inject/                # 远程原语、PE 反射、clone
  win/                   # console、hidecmd、registry、spawn 辅助
```

每个 beacon module 通过 `require xuantong/beaconharden v0.0.0` + `replace` 引用（与现在 `beacons/tcpproto` 的模式一致）；仓库约定里“多实现共用代码放该类型目录的 `internal/` 或 `pkg/`”也满足（`pkg/`）。`internal/` 也可行，但需要统一 module path 前缀才能满足 Go 的 `internal` 规则。

**抽模块时必须解耦的全局状态**：

- `sleepmask` 目前依赖 `config`（`setSleepMaskPolicy` 由 `client.newBeacon` 调）、`taskInFlight()`（`executor.go`）、`pageRW`（定义在 `plugin_windows.go`）；`-mask-test` 是 `main.go` 的全局入口；`ntL` 的 `stubCache`/`poolUsed` 无锁，`maskMutex` 声明未使用；抽取时需显式加锁/预生成 stub。
- `hidecmd_windows.go` 依赖 `spawn_windows.go` 的 `createNoWindow`；`ntdll`/`inject`/`proc` 共享权限与页常量；`reflectload` 依赖 `proc` 的模板路径/快照兜底和 `inject` 的 `winOpenProcess`；`procops` 才包含旧 donut 兼容路径。
- 建议 API 形态（示意，不是现有代码）：

```go
type MaskPolicy struct {
    HeapMode string        // auto/full/needles/off
    Needles  []string      // 由监听器按自己的密钥/地址/主机信息组装
    Busy     func() bool   // 长驻后台任务也算 busy
    MinSleep time.Duration
}
func (m *Mask) Sleep(ctx context.Context, d time.Duration, disable bool) error
func (m *Mask) StartupDelay(seconds int) // 平台差异由实现处理
```

- `TaskInFlight` 要覆盖所有会同时使用线程/网络的长驻任务（终端、转发、中继），不能只包 `execute()` 的同步部分。
- 不要跨监听器 import `beacon-tcp/internal/...`；Go 的 `internal` 规则会拒绝，且协议/BOF/横向代码本就与 TCP 耦合。

### 6.4 接入顺序（建议）

1. **定义威胁模型与传输**：先决定网络侧是裸协议、TLS 还是 HTTP/WS；是否需要握手元数据保护；目标平台（Win7/x64/其他）。
2. **复制宿主侧基础**：`ntdll`、`sleepmask`、`stealth_*`、`console`、`hidecmd`、`registry`（含测试）；在 `main` 最早接入 `hideConsoleWindow`/`stealthStart`，首次回连前 `startupDelay`，空闲/重连走 `sleepContext`；同时保留可用的自检与 PE 插件子进程入口（不要只靠 `flag.Parse`）。
3. **重写主机信息与进程/命令行为**：注册表 API、无公网 DNS、进程快照 Nt 优先/Toolhelp 兜底；命令走 stdin + 无窗口 + 父进程伪造；明确哪些任务还会创建子进程。
4. **接入注入/克隆（如需要）**：复制 `inject`/`reflectload`/`proc`；最小权限、RW→RX、反射 PE；若支持克隆，检查父进程与模板主线程处理；保留能力 fail-closed 与失败清理。
5. **重写生成器**：默认 GUI；`-trimpath -s -w`；Win7 工具链校验；overlay 注入**完整**配置（含 jitter、启动延迟、睡眠混淆、file_node 等）；`windows_shellcode` 独立 `beacon_id`；`-buildvcs=false`；用 build tag 剥离自检/调试路径，同时验证嵌入配置下内部模式仍可达（或提供独立测试二进制）。
6. **选择投放方式**：优先内存/短 stager；若保留 `payload` 服务，至少加 HTTPS/一次性令牌/来源限制/用完即停；`stage1` 若接入，需引入 Linux gcc 构建链并补 HTTPS + stage-2 完整性/状态码校验、按节保护；不要把“节点不落盘”写成“目标不落盘”。
7. **网络层**：认证/加密/防重放/严格序号/加密错误；按 §4.3 选择 TLS/HTTP/填充/端口；附属通道统一；在文档中如实标注已实现/未实现。
8. **测试与文档**：按 §5 跑矩阵；补自动化与手动记录；把“已知限制/踩坑/未验证项”写进自己的 docs；更新入口文档。

### 6.5 新监听器验收检查单

> 以下是**新监听器目标态**。当前 TCP 1.8.3 未全部满足（缺口见 §7.3/§7.4），不要把它当成现状清单。
> 与当前基线的主要差距：`stager` 仍无 `file_node`、发布构建 flag/env 残留（`-run-plugin`/`XTRESULT:` 等必要入口仍在，`-mask-test` 不进生成物）、Win7 版本未校验、网络侧未伪装、远程内存未回收、双分区非事务、嵌入配置下 `-init`/`-once` 不可达等；1.8.3 已补齐配置注入、jitter、`-run-plugin` 与反射实例 PE 回退。

**构建 / 静态**

- [ ] Windows 默认 GUI 子系统，`console` 仅调试；真实编译解析 PE 子系统 = 2 / 3。
- [ ] 默认 `-trimpath -s -w`；Win7 必须用 go 1.20 且 builder 有校验/明确报错（当前 TCP 仅在选中 `win7` 且缺 `target_go_bin` 时报错，不校验版本）。
- [ ] 配置经 overlay/模板注入，不进 argv；配置字段完整（PSK/地址/beacon_id/sleep/jitter/启动延迟/睡眠混淆/file_node 等）。
- [ ] 发布构建不包含自检标记/调试入口/内部模式 flag 与调试 env（用 build tag，不依赖 DCE）；空配置手工构建仍可自检；嵌入配置下 PE 插件子进程/自检入口可达（或走独立测试二进制）；`-buildvcs=false` 或清理 VCS 信息；产物视为秘密。
- [ ] 空配置手工构建可 `-mask-test`；嵌入配置下 `-run-plugin` 等运行必需内部模式可达或明确 fail-closed；反射/注入下 `os.Executable()` 不会误启动宿主；嵌入/注入模式对 `hideConsoleWindow`/`stealthStart` 做宿主副作用门控（1.8.3 已做 `hideConsoleWindow` 与 PE 回退；`stealthStart` 仍未门控）。
- [ ] 没有把 garble/UPX/随机盐等未实现构建项写进文档或菜单；网络未实现项按 §4.3 标注。

**投放 / 加载**

- [ ] 明确每种投放方式是否落盘（节点侧 vs 目标侧）；默认不依赖明文 HTTP 与 `IEX(DownloadString)`。
- [ ] 若启用 `payload` 服务：短开短关、来源限制、令牌/鉴权、TLS；默认不长期开放 0.0.0.0。
- [ ] stage1/短 stager 若使用：HTTPS、stage-2 摘要/签名与状态码校验、最小 RWX、错误处理、构建链依赖说明、与生成器集成/测试。
- [ ] `windows_shellcode`/反射加载有 sha256 校验、明确失败清理/双分区事务、目标架构限制（当前 TCP 远程内存未回收、双分区非事务）。

**宿主行为**

- [ ] 主机信息/进程枚举不依赖 `reg.exe`、`wmic`、`tasklist` 子进程；公网 DNS 可控（直连用 IP；叶子不回落公网 DNS）。
- [ ] 命令执行命令行不携带敏感命令；子进程无窗口；父进程伪造被拒（Access denied）时能回退；明确哪些任务仍有子进程。
- [ ] 0xA2 主路径无 Toolhelp/子进程；记录逐 PID `OpenProcess` 与 Toolhelp 兜底/线程枚举/找父进程的残余。
- [ ] 父进程伪造覆盖范围写清楚（只 0xA1/0xB2；clone/终端/插件不伪造）；跨会话回退已测试。
- [ ] 无窗口验证包含 conhost/子进程/`MainWindowHandle`，并注明只是编译期行为。
- [ ] 注入/克隆按目标进程真实架构选型（`proc_arch_v1` + 逐进程 `arch`；x64/x86 组合与 386 主机拒绝 x64 目标有测试）；记录 0xB4/PE32/PE32+ 克隆/旧 donut 克隆各自的失败清理语义与 360 调用方条件。
- [ ] BOF 异步/超时等后台线程计入 busy 或禁用混淆；0xB3/0xB5/0xB6 等长驻任务覆盖。

**内存 / 注入**

- [ ] Nt 层有降级路径、unhook/SSN/gadget 失败可回退；防调试只记录不退出；测试在 Windows x64 上运行；stub 缓存/跳板池并发安全（加锁/预生成，跑 `-race`）。
- [ ] 远程权限最小；远程分配先 RW 后按节保护；不申请远程 RWX；反射 PE 解析/重定位/IAT 测试。
- [ ] 注入目标优先自派生非关键进程；失败信息可读；0xA3 父进程/主线程/失败清理有文档。
- [ ] Sleep Mask：映像节/头页/堆策略、排除范围（含 BOF/PE 插件、跳板池）、掩码线程先创建后规划、`taskInFlight`（含后台长驻任务）、失败/退出码/解密完成校验、`-mask-test` 只用于空配置手工构建、不用于生产。
- [ ] 自研内存扫描验证记录 `inImage`/`hits`/模式/成本；不宣称“通过 360 内存扫描”。
- [ ] 明确进程内仍可能 RWX（跳板池/插件/混淆窗口全部加密区域，含堆页）与内核可见性；纯数据/堆优先用 `PAGE_READWRITE`。

**网络**

- [ ] 握手有认证/时间窗/重放防护；会话 AEAD、方向/序号 nonce、严格序号；会话内错误加密；明确握手期 ERROR 未认证的边界。
- [ ] 明确握手/帧头/hostinfo 是否明文；若保持明文，文档明确标注“仅加密、不伪装”，否则改 TLS/HTTP 封装。
- [ ] 时序：jitter 真正进入生成配置；启动延迟/退避平台差异；在线窗口与超时联动；首个 POLL 是否立即；附属通道统一/标注。
- [ ] `allow_from` 默认与作用域、`max_sessions`、同 ID 顶号、重放缓存重启丢失/可重放风险有说明；中继端口与握手（如启用）有白名单/限速/探测记录。
- [ ] 主动探测（按 §4.2 矩阵）、默认端口/magic、错误文案、DNS、包长/周期、附属通道抓包都做了检查；不把 360 内网测试当网络侧证据。

**验证 / 发布**

- [ ] 单元/集成测试通过（Windows 测试在 Windows 实机跑；`-short` 不代表全量；节点测试需 SDK）。
- [ ] Win10+AV、Win7 实机矩阵；正/负对照；行为/注入/网络/功能回归有记录。
- [ ] 记录 AV/EDR 版本、工具链、commit、sha256、测试窗口；敏感信息脱敏；原始报告不入库。
- [ ] README/CHANGELOG/本文档同步；已知限制、未验证项、运营建议与代码能力分开写。

### 6.6 不要照搬的东西

- XTLP 的固定 magic/端口/明文握手，除非你就是实现同一协议；新协议应按 §4.3 评估。
- TCP 的任务号/内容格式（0xA1/0xB2/0xB4 等）和监听器能力声明；按新协议的语义重新设计。
- 与 TCP 强耦合的 `internal/bof`、`internal/lateral`、`tcpproto`、`tasks.go`、`procops_windows.go`（任务五段/取件逻辑）。
- 实验室 IP、PSK、link_key、审批号、任务 ID、真实主机名/用户名；以及 `docs/` 里的原始测试报告（默认不入库）。
- 自检标记、调试开关、`-mask-test`、`XT_MASK_*` 调试文件；发布构建应剥离或明确仅测试。
- “无窗口 = 隐身”“Nt 直调 = 过 EDR”“Sleep Mask = 加密通信”“默认 jitter 20%”等错误前提。
- 把运营建议（目标自派生、测试机阻断 360 上报、WMI 脱离会话）写成代码契约/产品保证。

---

## 7. 已知边界、反模式与改进优先级

### 7.1 常见说法 vs 准确说法

| 常见说法 | 准确说法 |
|---|---|
| “生成载荷无窗口，所以隐身” | 只是编译期 PE 子系统为 GUI；进程、命令行、网络、内存仍可见；注入/克隆的窗口取决于宿主/模板；`console` 会恢复黑窗 |
| “Nt 直调 / unhook 能过 EDR” | 只绕用户态 hook；内核回调、ETW、内存审计、云查杀、行为基线仍可见；360 的成功依赖目标/权限/来源，不是普适证明 |
| “Sleep Mask 通过 360 内存扫描” | 是自研 `maskscan` + 空配置手工构建 `-mask-test` 的结果；没有 360 自身扫描器对照；只覆盖列出的内存范围；`full` 有上限，`needles` 只覆盖清单字符串 |
| “`-mask-test` 能验证任意构建” | 只在空配置手工构建生效；1.8.3 的嵌入配置分支有意不引用自检入口（避免 marker 进入生成物），生成载荷不会自检；自检不读 `beacon.json`（堆模式用 `XT_SLEEP_MASK_HEAP`，`XT_NO_SLEEP_MASK` 不生效）；看输出需 `XT_KEEP_CONSOLE=1` |
| “睡眠期间堆也全加密了” | `full` 跳过 >32MB 单区、总量 64MB 封顶；`auto` 按排除前总量判；`needles` 仅精确匹配 ≥8 字节的清单字符串；不覆盖派生密钥/编码副本/任务缓冲/栈 |
| “0xA2 完全无快照、无 OpenProcess” | 主路径无 Toolhelp、无 wmic/tasklist；仍逐 PID `OpenProcess` + token；Toolhelp 兜底、线程枚举、找父进程仍用 Toolhelp |
| “Windows 上不再有任何子进程” | 去掉的是 `reg/wmic/tasklist` 采集子进程；0xA1 仍有 `cmd.exe`，0xA8/终端/旧克隆仍有子进程 |
| “父进程伪造全覆盖” | 只覆盖 0xA1/0xB2；0xA3 克隆不伪造；终端/插件只隐藏；跨会话/session 0 会回退 |
| “注入/克隆对宿主无副作用” | 1.8.3 起反射实例跳过 `hideConsoleWindow()`，但 `stealthStart()` 仍无条件执行：会忽略宿主 Ctrl+C、对宿主 ntdll 做 unhook；`-H=windowsgui` 不保护宿主；`stealthStart` 仍未门控 |
| “任务执行期间 Sleep Mask 一定降级” | 只覆盖 `executor.dispatch` 的同步 `execute`；0xB3/0xB5/0xB6、BOF 异步/超时等后台线程不持有 `taskBusy` |
| “注入/克隆失败会自动清理” | 0xB4 只报错、不回收远端内存；PE 克隆失败会终止子进程；旧 donut 克隆失败不终止已启动模板进程；远端内存均不回收 |
| “防调试已实现” | 仅启动期当前线程 `ThreadHideFromDebugger` + 三项 `QueryInformationProcess` 检查，只记录不退出；不是进程级、持续的反调试 |
| “0xB4/A3 目标可任意” | 1.9.0 起按 `arch` 自动选 amd64/386：x64 主机可注 x64/x86，386 主机仅 x86；目标必须在最近进程快照中，架构缺失/非法会被报错拒绝；Win7 32 位与 360 自保护调用方条件仍未完整验证 |
| “所有远程操作都走 Nt” | 远程内存/线程原语走 Nt 优先；模块枚举走 psapi `EnumProcessModules`，必要时远程 `LoadLibraryA` 兜底；内核仍可见 |
| “远程无 RWX，所以进程无 RWX” | 远程分配改为 RW→RX；进程内跳板池、BOF/PE 插件、Sleep Mask 窗口内所有加密区域（含堆页）仍可能 RWX |
| “XTLP 全程加密” | 只有会话帧体 AES-256-GCM；帧头 24B 明文、HELLO/HELLO_ACK 明文+HMAC、ERROR 明文且无 MAC、hostinfo 明文；没有 TLS |
| “beacon 靠 PING/PONG 心跳” | `beacon-tcp` 不发 PING；空闲心跳是 POLL；PING/PONG 仅协议/监听器支持 |
| “默认 jitter 20%” | 1.8.3 起手工 `-init`、`applyDefaults`（省略字段）与生成器注入均为 20；显式 `"jitter_percent":0` 仍可关闭；重连退避固定 20% |
| “启动延迟 2s ±25%” | 仅 Windows x64 有 ±25%；基数上限 60s（实际最长约 75s）；非 Windows/非 x64 固定延迟且不夹 60；主机信息采集发生在延迟前 |
| “0xB4 目标必须自派生” | 代码未强制，只是 360 实测下的运营建议；explorer/外部 notepad 失败是重要反例 |
| “0xB4 证明 360 拦截只在用户态” | 只能表述为“与用户态 hook 假设一致”；内核回调/其他 EDR/其他 360 版本未验证 |
| “投放全程无文件” | `payload` 服务节点侧不落盘，但目标写 `%TEMP%\xt-*.exe`；`windows_shellcode`/PeLoad 载荷与 `stage1` 的 stage-2 不落盘；`stage1` 自身由外部 loader 承载（loader 可能落盘或内存注入）；PeLoad 不在仓库 |
| “stage1 只有 2KB，整包 2KB” | 2KB 是加载器；stage-2 仍是约 6.1MB 的 PE，经 HTTP 下载；stage1 未接入生成器，URL 明文、无 stage-2 完整性/状态码校验、映射 RWX、仅 PE32+/x64，构建需 Linux gcc/ld/objcopy |
| “静态免杀已经做了” | 有 GUI、trimpath、无 Donut、可选 stage1；但无 garble/UPX/随机盐/配置加密，Go build info/模块路径仍在（VCS 仅在 git 工作树构建时出现）；测试标记在手工构建中仍在，嵌入配置生成物会因 DCE 去掉自检 marker，但 flag/env 字符串仍在；base64 配置可还原 PSK |
| “Win7 全部验证过” | Win7 验证了运行/上线/命令/0xA2/Sleep Mask/kick 重连；注入/克隆主要在 Win10+360 验证；Win7 x64 注入未单独确认，Win7 32 位未验证 |
| “生成载荷只是多了内嵌配置，其他行为与手工构建一致” | 1.8.3 已补齐 `file_node`/jitter/启动延迟/混淆参数，并让 `-run-plugin` 在生成载荷中可达、反射实例 bof-pe 走进程内回退；但嵌入配置仍完全替代旁置配置，`-init`/`-once`/`-c` 等 CLI 模式不可达，`-mask-test` 仅手工构建可用，stager 载荷仍无 `file_node`；不能宣称“完全等价” |
| “max_sessions<=0 不限制” | `config.go` 注释这么写，但 `newIngressServer` 对 <=0 回落到 256；文档以实际实现为准（待修） |

### 7.2 反模式

- 用运行期 `ShowWindow/EnumWindows/FreeConsole` 去“藏窗口”，而不是编译期 GUI 子系统。
- 为所有任务保留 `cmd /C <整条命令>`、`tasklist/wmic/reg` 子进程，只做静态混淆。
- 远程注入申请 `PROCESS_ALL_ACCESS` 或 RWX；用 explorer 等关键进程做默认目标。
- 只依赖一层（只 Nt、只 Sleep Mask、只 TLS、只改端口），没有降级和对照测试。
- 把 PSK/`link_key` 写进日志/错误/命令行；用生产 PSK 做实验；把测试样本当普通文件流转。
- 依赖链接器 DCE“顺手”去掉自检 marker，却保留 `run-plugin`/`mask-test` flag 名与 `XT_MASK_DEBUG_FILE` 等字符串；把自检/插件子进程入口绑死在 `flag.Parse` 后面。
- 用 builder 生成载荷做 `-mask-test` 自检（不会进入自检），或把“生成载荷”当成与手工构建等价。
- `payload` 服务长期开放、无鉴权、`0.0.0.0`；测试后不关闭/不清理。
- 把 360 14.0.1.1530 的一次结果泛化为“所有 EDR 都能过”；不记录测试条件/版本。
- 文档把“未实现/建议/运营措施”写成已有能力。

### 7.3 改进优先级（建议，均未实现，除非另注）

**P0（上线其他监听器前应处理）**

1. ~~生成器配置补齐~~（1.8.3 已做：`buildLeafConfig` 注入 `jitter_percent=20`、`startup_delay_seconds`、睡眠混淆参数与 `file_node` 路由，并有 parity/编译断言测试）；剩余：`stager` 仍无 `file_node`、菜单不暴露这些参数。
2. ~~嵌入配置下 PE 插件隔离与反射实例 `os.Executable()`~~（1.8.3 已做：`-run-plugin` 预解析可达、反射判定 + bof-pe 进程内回退、`hideConsoleWindow` 门控）。剩余：用 build tag 把自检/调试路径（含 flag 名与调试 env）彻底拆出发布构建，加 `-buildvcs=false`；`stealthStart` 对宿主 ntdll/Ctrl+C 的副作用仍未门控。
3. 网络侧给出明确路线：至少 TLS/HTTPS 封装或真实业务协议封装；握手元数据最小化/加密；否则在文档中明确“网络侧仅加密、不伪装”。
4. `payload` 服务默认安全化：HTTPS、一次性令牌、来源限制、用完即停；stage1 URL HTTPS/加密；避免默认明文 HTTP + `IEX(DownloadString)`。
5. 修横向叶子 `localIP` 的 `www.baidu.com` 回退；明确监听器地址为域名时的 DNS 行为。
6. Win7 工具链校验（`go version`）、`target_go_bin` 在当前节点可用性检查；maskscan 的 Win7 构建说明；stage1 需 Linux gcc 工具链、stage-2 需 go 1.20 构建，且补齐 stage-2 摘要/签名与 HTTP 状态码校验。1.9.0 已做目标 `arch` 预检与 386 载荷/PE32；剩余：Win7 32 位实机、386 Sleep Mask/32 位 Nt 层、以及“360 镜像克隆调用方”之外运行中 360 注入的对照测试。
7. 统一文档口径：按 §7.4 修正 `HARDENING.md`、旧报告、README、代码注释中的漂移。

**P1（下一轮加固）**

8. 抽共享 `beaconharden` 模块；把 `taskInFlight` 覆盖到终端/转发/中继、BOF 异步/超时等后台线程；Sleep Mask 增加失败退出码/解密完成标志检查、排除插件映像/跳板池或明确风险；Nt 跳板缓存/池加锁或预生成；对反射/注入模式门控宿主侧初始化（`hideConsoleWindow`/`stealthStart`）；`hidecmd`/`sleepmask` 依赖常量一并迁移。
9. stage1 正式接入生成器并加固（接入 Linux gcc 构建链、stage-2 完整性/签名/状态码校验、按节保护、减少 RWX、Nt/间接 syscall、HTTPS、重试、URL 编码）；补测试。
10. 统一附属通道到 wss/TLS + AEAD，移除 URL 中的 key；0xB5 数据帧升级；限制中继/下载端口默认暴露。
11. 双分区推送事务化/失败清理；0xB4 远端内存回收；旧 donut clone 失败终止模板进程；注入凭据重试；`GOCACHE`/临时目录的残留清理（当前只清理 `workDir`）；`ModConfig` 刷新 builder/stager 或明确重启要求。
12. 补自动化/CI：Windows 测试、`-race` 并发、无窗口/宿主副作用、父进程/子进程、Sleep Mask 失败路径、嵌入配置内部模式、stage1/maskscan、真实 payload 端到端；目标 x64/WOW64/386 的单测与 env-gated 集成自测 1.9.0 已补，但需人工在测试机执行，CI 仍缺；记录测试矩阵。
13. 网络时序：修复 jitter 注入后评估真实分布；退避成功后复位；可选填充/长度桶/业务时段（注意新指纹）。

**P2（按需评估）**

14. garble/UPX/随机盐等静态多样化：先测自身特征与兼容性，不盲加；可能影响 Win7/调试/稳定性。
15. 更高级的检测面（AMSI、ETW、脚本块日志、内核回调、内存扫描、沙箱/VM、Win11、ARM64/WOW64、其他 EDR）——当前均未系统验证，需单独立项评估授权与风险，不要默认承诺。
16. 防沙箱/反虚拟机、持久化、自删除、签名/PE 头处理等——当前不在模板范围；若业务需要应作为独立能力设计并测试，而不是混进“免杀”口号。

### 7.4 文档漂移（截至本文基线）

- `HARDENING.md` 2.2 节内部自相矛盾：53–57 行已写“先挂起创建、再规划”，71 行仍写“规划之后创建”；`docs/winapi-sleepmask-hardening-20261214.md` 5.2 节也保留旧顺序。当前实现以 `sleepMasked` 为准（先 `CREATE_SUSPENDED`、排除 TEB/栈、再规划，见本地报告 §5.10）。
- `AWAKE 19/19` 同时出现在 `tools/maskscan/README.md` 示例与 `docs/winapi-...` 3.1 首轮输出；后者是**仅映像加密**轮的按采样计数（`SLEEPING` 27/27 采样仍有堆副本命中、`inImage=0`）。`HARDENING.md` 与 `docs/winapi-...` 5.3 的 Win10 full 轮记录的是“清醒命中 6（1 映像 + 5 堆副本）”（轮次/口径与 19/19 不同）；Win7 full 轮是“SLEEPING 31 采样命中 0、AWAKE 命中 1（映像内）”。不要混用轮次/模式/口径，也不要把 README 示例当唯一实测来源。
- `config.go` 的 `max_sessions` 注释（<=0 不限制）与实现（回落 256）不一致；`beacons/tcpproto/frame.go` 顶部“三类明文帧 body 自带 HMAC”与实现（ERROR 无 MAC）不一致；`tasks.go` 仍留“Windows 的 tasklist”旧注释。
- 旧报告/文档：`docs/360-optimization-summary.md`、`docs/win10_360_tcp_test_report.md` 仍把 `stage1.bin`/`stage1.hex` 写成随仓库/工具包存在，并写“TCP builder 只有二进制”“菜单只有 trimpath/win7”；当前 `stage1` 源码已入库但产物被 `.gitignore` 忽略，TCP builder 已在仓库中、菜单已有 `console`（stage1 仍未接入）。`tools/stage1/README.md` 仍称换短 stager 需要 builder 源码；`config_default.go` 注释仍引用 `SDK/examples/listener-tcp/builder.go`；`service.go` 注释称 `ModConfig` 会在本进程内更新生成载荷，实际只写盘。
- `HARDENING.md` / `docs/winapi-...` / `tools/maskscan/README.md` 还有几处旧口径：`full` 写成“加密全部私有堆”（实际有 32MB 单区 / 64MB 总量上限）、任务执行期间自动降级（只覆盖同步 `execute`）、`-mask-test` 未注明仅空配置手工构建可用且不读配置、Sleep Mask 只写 `.text` 为 RWX（实际所有参与加密的映像节/头页/堆页都设为 RWX）、`HARDENING`/CHANGELOG 的“所有子进程创建点”未列 clone 例外。
- `listener/tcp-listener/README.md` 的 `payload` 示例大小（约 3.30 MB）与实测 6.1–6.2 MB 不一致；引用体积时注明具体构建。
- 1.8.3 已修复本文指出的 `jitter_percent` 缺口、生成载荷缺 `file_node` 路由、嵌入配置下 `-run-plugin` 不可达、反射实例 `os.Executable()` 指向宿主与 `hideConsoleWindow` 宿主副作用；自检 marker 仍保持被 DCE（嵌入分支不引用 `-mask-test`）。VCS 戳记、`-buildvcs=false`、flag/env 字符串残留、clone 不伪造父进程、`full` 上限等仍未处理；若后续修复，请同步更新本文。

---

## 8. 参考与文件索引

### 8.1 代码

| 主题 | 位置 |
|---|---|
| 生成器 / 菜单 / overlay / Win7 工具链 | [`listener/tcp-listener/builder.go`](../listener/tcp-listener/builder.go) |
| 注入载荷（PE→hex、独立 beacon_id） | [`listener/tcp-listener/shellcode.go`](../listener/tcp-listener/shellcode.go) |
| 控制台 payload 下载服务 | [`listener/tcp-listener/stager.go`](../listener/tcp-listener/stager.go) |
| 数据面接入 / 握手 / 会话 / 重放 | [`ingress.go`](../listener/tcp-listener/ingress.go)、[`beacons/tcpproto/`](../listener/tcp-listener/beacons/tcpproto/) |
| 后门入口 / 配置 / 回连 / 任务执行 | [`beacons/beacon-tcp/`](../listener/tcp-listener/beacons/beacon-tcp/) |
| Nt 层 / Sleep Mask / 注入 / 反射加载 | `ntdll_windows_amd64.go`、`sleepmask_windows_amd64.go`、`inject_windows_amd64.go`、`reflectload_windows.go`（同上目录） |
| 命令 / 父进程 / 子进程 / 无窗口 / 注册表 | `spawn_windows.go`、`hidecmd_windows.go`、`console_windows.go`、`registry_windows.go`（同上目录） |
| 进程快照 / 注入克隆任务 | `proc_windows.go`、`proc_nt_windows_amd64.go`、`procops_windows.go`（同上目录） |
| 回连时序 / 心跳抖动 / 重连退避 | `beacons/beacon-tcp/client.go` |
| 横向中继握手 / 404 错误行 | `listener/tcp-listener/lateralrelay.go` |
| stage1 / maskscan | [`tools/stage1/`](../listener/tcp-listener/tools/stage1/)、[`tools/maskscan/`](../listener/tcp-listener/tools/maskscan/) |

### 8.2 文档与实测记录

- 跟踪在库：[后门模板加固说明 HARDENING.md](../listener/tcp-listener/beacons/beacon-tcp/HARDENING.md)、[TCP 监听器 README](../listener/tcp-listener/README.md)、[Changelog](../listener/tcp-listener/CHANGELOG.md)、[listener README](../listener/README.md)。
- 本地实测报告（默认被 `.gitignore` 忽略，**不随仓库分发**；如不在你的 checkout 中属正常）：
  - `docs/winapi-sleepmask-hardening-20261214.md`：WinAPI/Sleep Mask/无窗口四轮加固与证据；
  - `docs/360-optimization-summary.md`：360 检测点、模板优化、stage1、网络阻断；
  - `docs/win10_360_tcp_test_report.md`：完整测试时间线、注入/克隆与审批记录；
  - `docs/xt_block_360_upload.ps1`：测试环境用的 360 出站阻断脚本（非后门能力）。
- 跨引擎参考：[WebShell 免杀与对抗测试记录](../listener/webshell-listener/docs/evasion-and-detection.md)、[xuantong_webshell 流量伪装](../listener/webshell-listener/docs/xuantong-webshell.md)。

### 8.3 任务号 / 术语速查

| 标识 | 含义 |
|---|---|
| `0xA1` / `0xB2` | 执行系统命令 / 直接执行程序（TCP 后门任务号） |
| `0xA2` | 进程快照 |
| `0xA3` / `0xB4` | 进程克隆 / 注入 Shellcode（Windows x64） |
| `0x001` / `0x002` | 下线 / 修改心跳间隔 |
| `0xA8` / `0xA5` / `0xA6` | 插件取件 / 文件投递 / 文件回传 |
| `0xB3` / `0xB5` / `0xB6` | 终端 / 端口转发 / 横向中继 |
| XTLP/1 | TCP 监听器与后门之间的数据面接入协议（README 称数据面，代码注释亦称控制面；非 TLS；AES-256-GCM、HKDF、HMAC 握手） |
| PSK | 32 字节预共享密钥，监听器-后门 XTLP 的长期秘密；横向模式另有 32 字节 `node_secret` 与派生出的每链路 `link_key`/`relay_key` |
| 重放 / ReplayCache | ±300s 时间戳 + `sha256(nonce_c)[:8]` 进程内缓存；重启丢失；非完整防重放 |
| PING/PONG | 协议与监听器支持；`beacon-tcp` 不发，空闲心跳是 POLL |
| 明文握手 / 帧头 | 无 TLS；HELLO/HELLO_ACK 明文+HMAC，ERROR 明文且无 MAC，每帧 24B 头明文 |
| SSN | Windows 系统调用号（System Service Number） |
| Nt 直接/间接系统调用 | 绕过用户态 ntdll hook 的 syscall 调用方式；经 ntdll 内 `syscall;ret` gadget 为间接，直接执行 `syscall` 为直接 |
| Halo's Gate | 用相邻 `Nt*` 导出的 SSN 反推被 hook/解析失败项的技术 |
| Sleep Mask | 睡眠期间挂起其他线程、加密自身映像/堆，醒来解密的内存混淆 |
| GUI 子系统 | PE `Subsystem=2`；Windows 不为其创建控制台窗口 |
| 反射 PE 加载 | 不通过 `LoadLibrary` 映射 PE（自做头/节、重定位、IAT、入口线程；非 kernel32 导入可回退远程 `LoadLibraryA`） |
| 父进程伪造 | 用 `ParentProcess`/父句柄让子进程在进程树上呈现为 explorer 等父进程；优先同会话 explorer，找不到/跨会话回退；0xA1/0xB2 使用，0xA3 clone 不伪造 |
| 行为基线 / 内核回调 | EDR 通过内核通知、ETW、内存审计等观察真实行为，用户态绕过对其无效 |

---

*本文基线：`tcp-listener` 1.8.3（commit `91a2dbe` + 1.8.3 工作区改动）。代码或测试版本变化后，请以实际代码为准并更新本文的“文档漂移”和“改进优先级”。*
