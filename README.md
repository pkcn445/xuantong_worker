# 玄同 Worker 节点库（xuantong_worker）

本仓库收录**基于玄同 Worker SDK 开发的 worker 节点实现**：官方维护的节点变体与第三方贡献的节点，
按当前支持的节点类型分目录存放。

- 平台主仓（master / 控制台 / 内置 worker）：<https://github.com/pkcn445/xuantong>
- Worker SDK：`xuantong/sdk`（独立 Go 模块，含五类节点 SDK、协议规范与示例）
- 接入方式：worker 启动不注册、无心跳；操作员在控制台「节点管理」按 IP、gRPC 端口与 16 位接入
  密钥添加，master 在业务调用时按需拨号、用完即关。
- 节点发布包：GitHub [Releases](https://github.com/pkcn445/xuantong_worker/releases)（`xt-package/1`
  标准安装包，按实现分开发布，例如 [`listener_tcp`](https://github.com/pkcn445/xuantong_worker/releases/tag/listener_tcp)）。

> 与主仓相同，本仓库只用于取得明确书面授权的资产与隔离实验环境。

## 目录分类

| 目录 | 节点类型 | 规范标识 | SDK 包 | 说明 |
|---|---|---|---|---|
| [`listener/`](listener/) | 监听器节点（协议中立） | 内置 `http/v1`；第三方可自声明 `tcp/v1` 等 | `sdk/listenerworker` | 后门回连监听、主机台账、任务队列、后门编译菜单 |
| [`pty/`](pty/) | 终端节点 | `pty/v1` | `sdk/ptyworker` | 浏览器 ↔ 被控端终端会话中继 |
| [`file/`](file/) | 文件管理节点 | `file/v1` | `sdk/fileworker` | 对象存储、凭据本、curl 上传、直传凭据 |
| [`nc/`](nc/) | NC 节点 | `nc/v1` | `sdk/ncworker` | 裸 TCP 反弹 shell 接管与终端 |
| [`proxy/`](proxy/) | 代理节点 | `proxy/v1` | `sdk/proxyworker` | 端口转发 / SOCKS5 / 互联通道 / 横向中继 |

## 目录约定

每个类型目录下，**一个实现一个子目录**：

```
listener/
  <worker-name>/
    README.md             # 协议、端口、回连方式、能力清单、配置字段
    config.example.json   # 无密钥配置模板（真实配置由首启 --init 生成）
    *.go
    <companion>/          # 可选：与实现强耦合的配套源码（后门、线协议、模板等）
```

- 目录名用小写短横线（如 `my-tcp-listener`），必要时加作者/组织前缀（如 `acme-dns`）；
- 每个实现必须有 README 与 `config.example.json`；
- **与实现强耦合的配套源码不分离**：配套后门、线协议模块、构建/安装模板等属于节点实现
  自身，放在实现目录的子目录里随仓库提交（如 `listener/tcp-listener/beacons/`），
  并随 `xt-package/1` 安装包分发；只有共享 SDK（`xuantong/sdk`）不提交；
- 需要独立 Go module 的实现把 `go.mod` 放在实现目录内，通过 `replace xuantong/sdk => …` 引用 SDK；
- 约定的 SDK 放置位置是**仓库根的 `sdk/`**（如 `replace xuantong/sdk => ../../sdk`）。SDK 源码
  **不随本仓库提交**（`.gitignore` 已忽略 `/sdk/`），构建前自行放置：解压平台交付包的 `SDK.zip`，
  或从主仓复制 `xuantong/sdk`。

## 已收录实现

| 目录 | 协议 / 规范标识 | 说明 |
|---|---|---|
| [`listener/tcp-listener/`](listener/tcp-listener/) | `tcp/v1`（XTLP/1 over TCP） | TCP 监听器节点 **1.9.2**：主机台账与任务队列、节点控制台（含 payload 下载服务）、后门指令集、文件投递/回传、注入/克隆/终止进程/端口转发/文件治理、横向链路与载荷生成；**生成的 Windows 载荷默认无控制台窗口（GUI 子系统）**，配套后门为 Nt 直调 + Sleep Mask（映像/堆加密）+ 子进程无窗口加固；**1.9.2 参考 Cobalt Strike 改为 in-thread Sleep Mask**（调用方线程直接加密→休眠→解密，不再创建掩码线程；默认堆模式 `auto→needles`，`full` 仅显式 opt-in）；1.9.1 先做预挂起/线程集合校验/整段线程栈排除并临时默认关闭生成载荷混淆，1.9.2 重新默认开启，`tcp.json` 的 `lateral.builder.disable_sleep_mask=true` 可关闭；1.8.3 起生成载荷（含注入/克隆用的 `windows_shellcode`）内嵌完整的 `file_node` 插件/文件面路由与运行参数，嵌入配置下内部模式可达、反射实例 bof-pe 插件进程内回退，功能与常规二进制模板对齐；**1.9.0 起注入/克隆支持 Windows x86（386）目标**：`windows_shellcode` 按目标进程架构生成 amd64/386 载荷，配套后门逐进程上报 `x86`/`x64`（`proc_arch_v1`）并新增 PE32 反射加载，master 在 `host.inject`/`host.clone` 时按目标位宽自动选型（x64 主机覆盖 x64/x86，386 主机仅 x86；目标需在最近一次进程快照中）；**配套后门源码（`beacons/beacon-tcp/`）与线协议模块（`beacons/tcpproto/`）随实现目录收录并打进安装包**，第三方装完即可直接用节点生成载荷。安装包见 release [`listener_tcp`](https://github.com/pkcn445/xuantong_worker/releases/tag/listener_tcp) |
| [`listener/webshell-listener/`](listener/webshell-listener/) | `webshell/v1`（WebShell：哥斯拉 / 冰蝎 / 玄同） | WebShell 监听器节点 **1.0.0**：把哥斯拉（14 加密器 × 4 语言）、冰蝎（php/jsp/jspx/aspx/ashx/asp）与玄同 xuantong_webshell（六种脚本，流量伪装成 LLM 流式对话，生成即随机混淆）接成标准监听器——主机台账、命令/进程/目录/文件任务、文件中继（0xA5/0xA6，字节不经 master）、Builder 生成 14+6+4 种载荷；**三个引擎的加密器与载荷模板随实现目录内嵌收录**，另含 `gzl` / `bh` / `xtcli` 引擎 CLI。安装包见 release [`listener_webshell`](https://github.com/pkcn445/xuantong_worker/releases/tag/listener_webshell) |

## 快速部署（以 tcp-listener 为例）

```bash
# 1) 从 Releases 下载对应安装包并上传到目标 Linux 机（x86_64 + systemd + root）
tar -xzf listener_tcp-v1.9.2-linux-amd64.tar.gz
cd tcp-listener

# 2) 一键安装（跨机部署时把 gRPC 监听改成 master 可达地址）
sudo XT_RPC_LISTEN=0.0.0.0:7970 XT_LISTEN_DATA=0.0.0.0:27901 sh ./install.sh

# 3) master 控制台「节点管理 → 添加节点」：IP + gRPC 端口 + 16 位接入密钥（<安装目录>/key.txt）

# 4)（可选）要让节点“现场编译载荷”，目标机需 Go 1.27+；重跑 install.sh 会自动探测
# 5) 升级：重跑 install.sh（幂等）；卸载：sudo sh ./uninstall.sh [--purge]
```

详细参数、防火墙、升级/回滚/卸载与排障见安装包内 `README.md`（源文件
[`packaging/README-package.md`](listener/tcp-listener/packaging/README-package.md)）。

## 开发一个 worker

1. 阅读 SDK 说明与规范：`sdk/README.md`、`sdk/spec/`（RPC 总则与五类服务逐方法规范）；
2. 在对应类型目录下创建实现，实现 `Service` 接口并调用 `Run` 启动 gRPC 服务；
3. 在 `GetStatus` 的 `WorkerStatus.spec` 声明规范标识，在 `capability_json` 上报能力清单
   （`xt-caps/v1`），在 `meta_json.features` 声明可选特性；
4. 本地自检：`gofmt`、`go vet ./...`、`go test ./...`；启动节点后用 SDK 的 `workercheck` 做
   黑盒合规检查；
5. 按 [CONTRIBUTING.md](CONTRIBUTING.md) 提交 PR。

> SDK 内的 `sdk/examples/listener-tcp` 与 `sdk/examples/beacon-tcp` 是一对可运行的最小示例
> （私有 TCP 行协议），可作为新节点实现的起点。

> 需要给新监听器做免杀 / 反检测加固时，先读
> [`docs/tcp-listener-evasion-guide.md`](docs/tcp-listener-evasion-guide.md)：以 tcp-listener 1.9.2
> 为基线（正文主体为 1.8.3 加固，§0.2 为 1.9.0 x86/自动选型增量，§0.3/§0.4 为 1.9.1→1.9.2 Sleep Mask 修复与 Cobalt Strike 对照），总结了生成/宿主/网络三层的做法与边界、验证方法，以及其他监听器的复用清单和验收检查单。
> x86 注入/反射加载与 360 回归实测见本地报告 `docs/win10_360_x86_injection_20261215.md`（按仓库约定不入库；关键结论已并入上述指南与 CHANGELOG）。

## 代码提交标准

与主仓 `pkcn445/xuantong` 保持一致：

- `main` 受保护：必须走 Pull Request、至少 **1 个 approval**、需解决 review 对话，禁止强推与删除；
- 外部开发者走 **Fork → 分支 → PR**；官方维护者从本仓拉分支提 PR（管理员保留 bypass 权限）；
- 分支命名：`feat/<type>-<name>`、`fix/<type>-<name>`、`docs/<...>`；
- 提交信息沿用主仓风格（Conventional Commits）：`feat(listener): ...`、`fix(pty): ...`、`docs: ...`；
- 提交前跑 `gofmt`、`go vet ./...`、`go test ./...`；行为变更同步更新 README 与配置示例；
- 不提交任何密钥、`key.txt`、数据库、本地配置或日志（见 `.gitignore`）；
- 贡献代码默认以 MIT 许可证授权。

## 许可证

[MIT](LICENSE)，Copyright (c) 2026 script boy。

## 免责声明

本仓库与玄同平台一样，只应用于取得明确书面授权的资产与隔离实验环境。使用者需自行确认授权范围
并遵守当地法律法规；作者不对任何未授权使用或由此造成的损失负责。
