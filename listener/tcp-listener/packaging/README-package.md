# 玄同 TCP 监听器节点（`tcp-listener`）安装与运维说明

- 节点版本：**v{{VERSION}}**
- 构建日期：{{BUILD_DATE}} · 代码提交：{{GIT_COMMIT}}
- 安装包：`{{ASSET_NAME}}`（`xt-package/1` 标准安装包，目标平台 `linux/amd64`）
- 包内清单名：`{{PKG_NAME}}` · 台账类别：`listener` · 协议标识：`spec=tcp/v1`

> 本节点是玄同（Xuantong）平台的 TCP 协议监听器（`kind=listener`）：master 通过 gRPC
> 调用它管理主机与任务，被控端（后门）通过它自有的 XTLP/1 数据面回连。master 不关心
> TCP 侧的帧、握手与加密细节。
>
> 玄同是授权红队 / 渗透测试工具，**只能**在取得明确书面授权的资产与隔离实验环境中使用。

---

## 1. 这个包是什么

```
master ──gRPC 7970（单令牌鉴权）──▶ 本节点 ──TCP 27901（XTLP/1，AES-256-GCM）──▶ 后门
```

一个安装包描述**一个**监听器节点。装好之后在 master 控制台「节点管理 → 添加节点」按
目标机 IP、gRPC 端口与 16 位接入密钥登记，之后由 master 按需拨号调用。

包根即安装根，内容包括：

| 文件 | 说明 |
|---|---|
| `package.json` | `xt-package/1` 清单（kind/name/version/arch/binary/sha256） |
| `install.sh` | 本安装脚本（幂等；重复执行即升级） |
| `install-systemd.sh` | systemd 单元安装器（把单元模板渲染成 `/etc/systemd/system/<单元名>.service`） |
| `config.json` | 节点**初始配置模板**（无任何密钥；首次安装落盘为运行配置） |
| `tcp.example.json` | 数据面配置 `tcp.json` 的字段示例（文档用，含占位符，勿直接使用） |
| `xt-listener` | 节点二进制（Linux/amd64） |
| `xt-listener.service` | systemd 单元模板（安装器渲染，不手工改） |
| `beacons/beacon-tcp/` | **配套后门源码树**（含其 `go.mod` 与构建配置模板；节点现场编译载荷用，安装后落在 `<安装目录>/beacons/`） |
| `beacons/tcpproto/` | **XTLP/1 线协议模块**（被后门的 `go.mod` replace 引用） |
| `README.md` | 本说明 |

---

## 2. 环境要求

| 项 | 要求 |
|---|---|
| 系统 | Linux（x86_64 / `amd64`；安装脚本是 POSIX sh） |
| 服务托管 | **systemd**（唯一方式；目标机没有 systemd 会明确失败，不提供自管进程回退） |
| 权限 | **root**（安装 systemd 单元需要） |
| 磁盘 | 包体两倍余量；带编译工具链的包额外约 1 GB（本包不携带工具链） |
| 网络 | 数据面端口需对**被控端**（后门）可达；gRPC 端口需对 **master** 可达（跨机部署时） |
| 防火墙/安全组 | 按需放行 gRPC 端口（master → 节点）与数据面端口（被控端 → 节点）；云主机安全组同理 |
| Go 工具链（可选） | 仅「载荷生成 / 注入 / 克隆」需要：Go 1.27+（本节点 `go.mod` 要求）；Windows 7 目标另需 go 1.20 作为 `target_go_bin`。不安装不影响上线、命令、文件与横向功能 |

端口矩阵（缺省值，均可在安装时或配置里修改）：

| 用途 | 缺省监听 | 谁能访问 | 配置位置 |
|---|---|---|---|
| 控制面 gRPC | `127.0.0.1:7970` | master（跨机部署需改成 `0.0.0.0:7970` 或指定内网 IP） | `config.json` 的 `rpc_listen` |
| 数据面 XTLP/1 | `0.0.0.0:27901` | 被控端（后门） | `tcp.json` 的 `listen`（优先）/ `config.json` 的 `listen` |
| 横向链路中继 | `0.0.0.0:27902`（启用横向时） | 父级后门 | `tcp.json` 的 `lateral.listen` |
| payload 下载服务 | 临时端口（操作员在节点控制台执行 `payload <端口>` 时才开放） | 投放目标 | 不落盘、不持久化 |

---

## 3. 快速安装

```bash
# 1) 上传安装包到目标机并解包
tar -xzf {{ASSET_NAME}}
cd {{PKG_NAME}}

# 2) 以 root 安装（跨机部署时把 gRPC 监听改成可达地址）
sudo XT_RPC_LISTEN=0.0.0.0:7970 \
     XT_LISTEN_DATA=0.0.0.0:27901 \
     sh ./install.sh

# 3) 从安装输出末行的 xt-deploy/1 JSON（或 <安装目录>/deploy-result.json）取 access_key
#    到 master 控制台「节点管理 → 添加节点」填写：IP + 7970 + 16 位接入密钥
```

安装脚本结束后会打印：

```
安装完成：/opt/xuantong/tcp-listener
  gRPC 监听：0.0.0.0:7970（master 拨号用）
  数据面监听：0.0.0.0:27901（后门回连用）
  对外地址：<自动推导的 IP>:27901
  systemd：xuantong-tcp-listener.service（systemctl status ...）
  接入密钥：见 /opt/xuantong/tcp-listener/key.txt（16 位；不在此输出，在 master「节点管理 → 添加」里填写）
  部署日志：/opt/xuantong/tcp-listener/logs/install.log

{"schema":"xt-deploy/1","status":"success",...}
```

> 末行必须是那份 JSON（master 自动部署时从输出兜底解析）。`access_key` 只写进
> 0600 的 `deploy-result.json` 与 `key.txt`，不打印到标准输出。

### 3.1 安装脚本做了什么

1. 预检：Linux / 架构 / 磁盘 / systemd / root / 端口占用（gRPC、数据面、横向中继）；
2. 停旧服务（升级路径），复制二进制、单元模板、安装器、说明、示例与
   **配套后门源码树 `beacons/`**；
3. 首次安装时落盘 `config.json`（0600）与 `tcp.json`（0600，随机 PSK），并把
   `lateral.builder` 预填成「包内源码树 + 探测到的 Go + `<安装目录>/build`」，
   装完即可在 master 直接生成载荷；
4. 执行 `<二进制> --init` 幂等引导：补齐配置、生成 `key.txt`（16 位接入密钥，升级不换）；
5. 推导并写回 `public_addr`（对外地址）；
6. 渲染并安装 systemd 单元，`enable` + 启动；
7. 就绪判定：**单元恰为 active 且 gRPC 端口与数据面端口都在监听**才成功；
8. 回读接入密钥，写 `deploy-result.json` 并在标准输出末行回显同一份 JSON。

失败时写 `status=failed` 的结果并给出可读原因；不会留下反复重启的服务。

### 3.2 安装前预览（可选）

不需要 root、不改系统，只渲染出配置与单元供核对：

```bash
sh ./install.sh --render-only /tmp/tcp-render
# /tmp/tcp-render/{config.json,tcp.json,xt-listener.service}
```

---

## 4. 安装参数（环境变量）

全部可选；`install.sh` 从环境变量读取。

| 变量 | 缺省 | 说明 |
|---|---|---|
| `XT_INSTALL_DIR` | `/opt/xuantong/tcp-listener` | 安装目录（二进制、配置、密钥、日志、数据都在它下面） |
| `XT_NAME` | 清单里的 `tcp-listener` | 节点名（master 台账按 `(kind,name)` 幂等更新；同时决定 systemd 单元名 `xuantong-<name>`） |
| `XT_RPC_LISTEN` | 包内 `config.json` 的 `127.0.0.1:7970` | gRPC 监听地址。**master 在别的机器上时必须填可达地址** |
| `XT_RPC_ADDR` | 空 | 节点自述的对外 gRPC 地址（跨机部署建议填 `<IP>:7970`） |
| `XT_LISTEN_DATA` | 包内 `config.json` 的 `0.0.0.0:27901` | 数据面（后门回连）监听地址 |
| `XT_PUBLIC_ADDR` | 自动推导 | 后门回连的对外地址 `IP[:端口]`；不给则按默认路由地址 + 数据面端口推导 |
| `XT_NO_AUTO_PUBLIC_ADDR` | `0` | 设为 `1` 关闭对外地址自动推导 |
| `XT_ALLOW_FROM` | 空（不限制） | 数据面对端白名单：IP 或 CIDR，逗号分隔（如 `198.51.100.0/24,10.0.0.5`） |
| `XT_MAX_SESSIONS` | `256` | 数据面并发会话上限 |
| `XT_LATERAL_ENABLED` | `0` | 设为 `1` 启用横向链路（另开中继端口，见 §7） |
| `XT_LATERAL_LISTEN` | `0.0.0.0:27902` | 横向中继监听地址（首次安装时生效） |
| `XT_LATERAL_PUBLIC_HOST` | 取 `public_addr` 主机部分 | 横向中继对外地址 |
| `XT_BUILDER_GO_BIN` | 自动探测系统 `go`（找不到则留空） | 载荷编译用 Go（见 §8）；建议绝对路径 |
| `XT_BUILDER_BEACON_SRC` | 包内 `beacons/beacon-tcp` | 后门源码树（载荷编译用；安装后落在 `<安装目录>/beacons/beacon-tcp`） |
| `XT_BUILDER_WORK_DIR` | `<安装目录>/build` | 编译工作目录（缓存跨重启复用） |
| `XT_BUILDER_TARGET_GO_BIN` | 空 | Windows 7 兼容编译用 go 1.20（Go 1.21 起不支持 Win7）；需要 Win7 载荷时指向本机 go 1.20 |
| `XT_SKIP_TOOLCHAIN` | `0` | 设为 `1` 不展开包内 `tools/` 编译工具链 |
| `XT_SKIP_MINGW` | — | 兼容旧安装脚本保留；本节点不依赖 mingw |
| `XT_PACKAGE_ROOT` | `install.sh` 所在目录 | 安装包根目录 |

> `config.json` / `key.txt` / `tcp.json` 在**升级时不会被覆盖**：节点身份、接入密钥、
> 数据面 PSK 与既有配置都保持不变。需要改端口时编辑配置后重启服务（改数据面端口
> 用 `tcp.json` 的 `listen`；改 gRPC 用 `config.json` 的 `rpc_listen`）。

---

## 5. 配置文件

安装目录下有两个配置（均为 0600，由节点生成并在首次启动时补齐）：

### 5.1 `config.json`（节点配置，SDK 管理）

| 字段 | 说明 |
|---|---|
| `name` | 节点名（master 台账按 `(kind,name)` 幂等更新） |
| `rpc_listen` | gRPC 监听地址，master 按 `host:port` 拨号 |
| `rpc_addr` | 节点对外 gRPC 地址；跨机部署时填目标机可达地址 |
| `public_addr` | 后门回连的对外地址（进 `meta_json`，也是 `payload` 上线指令的缺省 host） |
| `listen` | 数据面监听地址的**回落值**（`tcp.json` 的 `listen` 优先） |
| `keys.access_key` | 接入密钥的种子；**`key.txt` 是唯一事实来源**，升级不换 |

> 手工部署时节点缺省读写 `listener_sdk.json`；本安装包统一用 `config.json`
> （`-c/--config` 指向它，两种方式等价）。安装脚本会把存量 `listener_sdk.json`
> 认领为 `config.json`，不会丢密钥。

### 5.2 `tcp.json`（数据面配置，本节点管理）

| 字段 | 说明 |
|---|---|
| `listen` | XTLP/1 数据面监听地址（后门回连端口），优先于 `config.json.listen` |
| `psk` | 32 字节预共享密钥的 hex（64 字符）。**与后门共享的唯一长期秘密**，首次安装随机生成、0600 落盘，不进日志/应答 |
| `allow_from` | 可选对端白名单（IP/CIDR）；空表示不限制（仍要求 PSK 握手） |
| `max_sessions` | 并发会话上限，缺省 256 |
| `lateral.enabled` | 是否启用横向链路（缺省 `false`；只控制横向中继，**不影响载荷生成**；启用后声明 `lateral_v1` 能力） |
| `lateral.listen` | 横向中继端点监听地址 |
| `lateral.public_host` | 横向中继对外地址；空则取 `public_addr` 的主机部分 |
| `lateral.route` / `lateral.node_secret` | **节点首启自动生成并落盘**，之后保持不变（变了会使命中继地址/未撤销链路失效） |
| `lateral.builder.go_bin` | 载荷编译用 Go 工具链（可为软链，节点会先解析符号链接再推导 GOROOT） |
| `lateral.builder.beacon_src` | 配套后门源码树目录（安装器预填 `<安装目录>/beacons/beacon-tcp`；编译常规/叶子/注入载荷用） |
| `lateral.builder.work_dir` | 编译工作目录（缺省 `beacon_src` 同级 `build/`） |
| `lateral.builder.target_go_bin` | Windows 7 目标专用工具链（go 1.20） |

字段示例见包内 `tcp.example.json`。**不要**把示例里的占位符直接当配置用——真实
`tcp.json` 由安装脚本/节点首启生成。

---

## 6. 装好之后（master 侧）

1. 打开 master 控制台 →「节点管理 → 添加节点」：
   - IP：目标机可达 IP；端口：`rpc_listen` 的端口（缺省 `7970`）；
   - 密钥：`<安装目录>/key.txt` 里的 16 位接入密钥；
2. 点「探活」，台账里应看到：
   - `kind=listener`、`spec=tcp/v1`、`version=v{{VERSION}}`；
   - `features=["console_v1","host_command_v1","builder_v1"]`（启用横向后另加 `lateral_v1`）；
   - 能力清单 **31 个操作**（启用横向后 36 个；载荷生成常驻声明，不依赖横向开关）；
   - `meta_json.extra` 里 `transport=tcp` / `proto=xtlp/1` / `port=<数据面端口>`；
3. 被控端（后门）按 `tcp.json` 的 `listen` 与 `psk` 回连后，主机会自动上线。

---

## 7. 可选能力：横向链路（按需启用）

横向链路让一个已上线的主机作为父级，经本节点的**独立中继端口**把叶子后门接进台账
（控制面跑在链路上，主机台账/任务队列与直连一致）。

启用方式（首次安装时一次给全）：

```bash
sudo XT_LATERAL_ENABLED=1 \
     XT_LATERAL_LISTEN=0.0.0.0:27902 \
     sh ./install.sh
```

> 载荷生成参数（`builder.*`）与横向链路开关**无关**：安装器已用包内
> `beacons/beacon-tcp` 预填 `beacon_src`、自动探测 Go 填 `go_bin`；只在需要自定义
> Go 工具链（如 Win7 的 go 1.20）时才用 `XT_BUILDER_GO_BIN` /
> `XT_BUILDER_TARGET_GO_BIN` 覆盖。

已经装好的节点：编辑 `<安装目录>/tcp.json` 的 `lateral` 段（`enabled: true` 并填好
`listen` / `public_host` / `builder.*`），然后 `systemctl restart xuantong-tcp-listener`。

要点：

- 启用后节点声明 `lateral_v1`（`builder_v1` 常驻，不随开关变化）；横向叶子载荷
  **必须由本节点编译**（需要 Go 工具链 + 包内自带的 beacon 源码树，缺任一项时
  「创建链路」返回可读原因）；
- `lateral.route` 与 `lateral.node_secret` 首启自动生成并落盘，**不要手工改**：
  路由变了父级手里的中继地址会失效，秘密变了所有未撤销链路会失效；
- 中继端口需对父级后门可达；`lateral.public_host` 填父级能访问到的地址。

---

## 8. 可选能力：载荷生成 / payload 下载服务（开箱可用）

本节点能把后门载荷**现场编译**并投放：

- **控制台 `payload <端口>`**（CS Scripted Web Delivery 风格）：在节点控制台执行后，
  节点临时开放一个 HTTP 下载端口，返回 PowerShell 上线指令；支持多端口并存、
  `payload list` / `status` / `stop [端口]` / `rebuild`。端口不持久化，用完即关。
- **`implant.menu` / `implant.generate`**（master 载荷生成页）：常规后门载荷、
  横向叶子载荷，以及进程注入（0xB4）/ 进程克隆（0xA3）使用的
  `windows_shellcode` 注入载荷的生成入口。**常驻可用，不依赖横向链路开关**。

两者共用 `tcp.json` 的 `lateral.builder` 编译配置，**安装包已把参数配好**：

1. **配套后门源码树**：包内自带 `beacons/beacon-tcp`（含其 replace 的
   `beacons/tcpproto`），安装时整棵复制到 `<安装目录>/beacons/`，并预填
   `builder.beacon_src=<安装目录>/beacons/beacon-tcp`——**不需要再单独放 SDK 源码**；
2. **Go 工具链**：安装器自动探测系统 `go` 并填 `builder.go_bin`（探测不到则留空，
   编辑 `tcp.json` 指定绝对路径后重启即可）；Windows 7 目标另需
   `builder.target_go_bin` 指向 go 1.20（Go 1.21 起不支持 Win7）；
3. **编译工作目录**：`builder.work_dir` 缺省 `<安装目录>/build`（systemd 环境没有
   `HOME`，节点会自动把 `GOCACHE`/`GOPATH` 补到该目录下）。

安装完成后，第三方使用者只要在 master「载荷生成」页选择目标系统/架构与载荷类型
即可直接生成；注入/克隆（`host.inject` / `host.clone`）也走同一条生成链路
（master 现场调 `GeneratePayload(windows_shellcode)`，产物直推文件节点）。

目标机没有 Go 时，先装好再生成载荷（示例：Linux x86_64）：

```bash
curl -fL https://go.dev/dl/go1.27.4.linux-amd64.tar.gz -o /tmp/go.tgz
tar -C /opt -xzf /tmp/go.tgz
ln -sf /opt/go/bin/go /usr/local/bin/go
go version    # 需要 go1.27 及以上
```

装好 Go 后重跑一次 `sudo sh ./install.sh`（幂等升级，安装器会重新探测并写入
`builder.go_bin`），或在 `tcp.json` 里手填 `lateral.builder.go_bin` 后重启服务。
是否就绪可在安装输出的「载荷生成能力」一行看到。

> 需要自定义后门源码或工具链时才用 `XT_BUILDER_BEACON_SRC` / `builder.beacon_src`
> 覆盖（源码树必须自带 `go.mod` 与被它 replace 的 `tcpproto` 模块）。
> `payload` 的载荷只驻留内存、不落盘，命令输出与日志都不含 PSK。

---

## 9. 升级 / 回滚 / 卸载

### 升级（幂等）

```bash
tar -xzf <新版本安装包>.tar.gz
cd tcp-listener
sudo sh ./install.sh        # 保留 config.json / key.txt / tcp.json / 日志与数据
```

升级只替换二进制与系统单元；节点身份（16 位接入密钥）与数据面 PSK 不变，master 无需重录。

### 回滚

```bash
systemctl stop xuantong-tcp-listener
cp -a /opt/xuantong/tcp-listener/backup/xt-listener-<旧版本> /opt/xuantong/tcp-listener/xt-listener
systemctl start xuantong-tcp-listener
```

建议每次升级前手工备份二进制与配置：

```bash
install -d -m 0700 /opt/xuantong/tcp-listener/backup
cp -a /opt/xuantong/tcp-listener/{xt-listener,config.json,key.txt,tcp.json} /opt/xuantong/tcp-listener/backup/
```

### 卸载

包内自带 `uninstall.sh`（与 `install.sh` 使用同一套名称/目录规则）：

```bash
cd tcp-listener

# 停服务 + 删除 systemd 单元，保留安装目录（配置、密钥、台账、日志都在）
sudo sh ./uninstall.sh

# 连同安装目录一起删除（不可恢复）
sudo sh ./uninstall.sh --purge
```

自定义安装过（改过 `XT_NAME` / `XT_INSTALL_DIR` / `XT_UNIT_NAME`）时，卸载也要带同样的环境变量：

```bash
sudo XT_NAME=my-node XT_INSTALL_DIR=/opt/xuantong/my-node sh ./uninstall.sh
```

手工等价操作（脚本不可用时）：

```bash
systemctl disable --now xuantong-tcp-listener.service
rm -f /etc/systemd/system/xuantong-tcp-listener.service
systemctl daemon-reload
rm -rf /opt/xuantong/tcp-listener
```

> 卸载后记得在 master「节点管理」里删除对应节点记录。

---

## 10. 自检与排障

### 基本自检

```bash
systemctl status xuantong-tcp-listener.service     # 应为 active (running)
ss -lnt | grep -E ':(7970|27901)\b'                # gRPC 与数据面端口都在监听
tail -n 50 /opt/xuantong/tcp-listener/logs/worker.log
cat /opt/xuantong/tcp-listener/key.txt             # 16 位接入密钥（勿外泄）
```

若手头有 SDK 的 `workercheck`（合规检查工具）：

```bash
./workercheck -addr <节点IP>:7970 -key "$(cat key.txt)" -kind listener
# 期望：至少 L2；本节点应全部 PASS（20/22 项方法集 + 能力清单）
```

### 常见问题

| 现象 | 原因与处理 |
|---|---|
| 安装报「端口已被占用」 | gRPC/数据面/中继端口被别的进程占用；换端口（`XT_RPC_LISTEN` / `XT_LISTEN_DATA`）或停掉占用进程 |
| 安装报「目标机没有 systemd」/「需要 root」 | 本节点只支持 systemd 托管；换有 systemd 的机器并用 root 安装 |
| 安装报「服务启动后未就绪」 | 看 `logs/worker.log` 与 `logs/install.log`；常见为配置里端口非法、PSK 非法、public_addr 缺失 |
| master 添加节点后探活失败 | 检查 `rpc_listen` 是否绑到 master 可达的地址（缺省只绑回环）、防火墙是否放行 gRPC 端口、接入密钥是否填对 |
| 后门连不上数据面 | 检查 `tcp.json.listen` 是否对后门可达、防火墙、后门配置里的 `listener_addr` 与 `psk` 是否与节点一致 |
| 主机在台账里但显示离线 | 在线判定只看数据面最近心跳（`max(3×sleep, 60s)`）；检查后门进程是否存活、网络是否稳定 |
| 「创建链路」报编译不可用 | `tcp.json` 的 `lateral.builder` 未配置或 Go/源码树缺失；按 §7/§8 配置后重启 |
| `payload` 报未配置回连地址 | `public_addr` 为空：在 `config.json` 填 `IP:数据面端口` 后重启（或重装时给 `XT_PUBLIC_ADDR`） |
| Windows 7 载荷跑不起来 | 必须用 go 1.20 工具链编译（`target_go_bin`）；Go 1.21+ 产物在 Win7 上启动即挂 |
| 控制台看不到终端入口 | 终端（超级终端）由 pty 节点 + 后门 `dp_key_v1` 承载，不在本节点能力内；部署 pty 节点并升级配套后门 |

---

## 11. 校验与来源

```bash
# 安装包完整性（与 release 页的 SHA256SUMS.txt 对照）
cd <安装包所在目录>
sha256sum -c SHA256SUMS.txt

# 包内清单与二进制一致性（可选）
tar -xzf {{ASSET_NAME}}
cat {{PKG_NAME}}/package.json
sha256sum {{PKG_NAME}}/xt-listener      # 应等于 package.json 的 binary_sha256
```

- 节点版本：`v{{VERSION}}`；构建提交：`{{GIT_COMMIT}}`；构建日期：`{{BUILD_DATE}}`
- 对应源码与构建脚本：`pkcn445/xuantong_worker` 的 `listener/tcp-listener/`（version 见 `VERSION`）
- 版本变更：见同目录 `CHANGELOG.md`（源码仓库内）

---

## 12. 安全说明

- 本节点是**授权红队工具**，仅用于取得明确书面授权的资产与隔离实验环境；
- `key.txt`（接入密钥）与 `tcp.json`（数据面 PSK）是敏感凭据：安装目录权限 0700、
  配置文件 0600；不要通过聊天工具/工单明文传递，不要提交进 Git；
- 明文 gRPC 管理端口缺省只绑回环；跨机部署请走内网 / VPN / SSH 隧道，不要暴露到公网；
- `payload` 下载服务是明文 HTTP 且无鉴权，只应在投放时短开短关，并尽量配合
  `--allow` 来源白名单；
- 日志目录与部署结果文件含节点运行信息（不含 PSK），按需控制访问权限。
