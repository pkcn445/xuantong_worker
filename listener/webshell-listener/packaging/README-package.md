# 玄同 WebShell 监听器节点（`webshell-listener`）安装与运维说明

- 节点版本：**v{{VERSION}}**
- 构建日期：{{BUILD_DATE}} · 代码提交：{{GIT_COMMIT}}
- 安装包：`{{ASSET_NAME}}`（`xt-package/1` 标准安装包，目标平台 `linux/amd64`）
- 包内清单名：`{{PKG_NAME}}` · 台账类别：`listener` · 协议标识：`spec=webshell/v1`

> 本节点是玄同（Xuantong）平台的 WebShell 监听器（`kind=listener`）：master 通过 gRPC
> 调用它，由它去连**目标站点的 webshell**（哥斯拉 / 冰蝎 / 玄同引擎）。webshell 没有
> 出站回连能力，所有请求都是本节点主动发起，文件字节也由本节点中继，不经 master。
>
> 玄同是授权红队 / 渗透测试工具，**只能**在取得明确书面授权的资产与隔离实验环境中使用。

---

## 1. 这个包是什么

```
master ──gRPC 7970（单令牌鉴权）──▶ 本节点 ──HTTP(S)──▶ 目标站点上的 webshell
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
| `webshell-listener` | 节点二进制（Linux/amd64） |
| `webshell-listener.service` | systemd 单元模板（安装器渲染，不手工改） |
| `CHANGELOG.md` | 版本变更 |
| `README.md` | 本说明 |

---

## 2. 环境要求

| 项 | 要求 |
|---|---|
| 系统 | Linux（x86_64 / `amd64`；安装脚本是 POSIX sh） |
| 服务托管 | **systemd**（唯一方式；目标机没有 systemd 会明确失败，不提供自管进程回退） |
| 权限 | **root**（安装 systemd 单元需要） |
| 磁盘 | 包体两倍余量（节点是纯 Go 静态二进制，无需 Go 工具链） |
| 网络 | gRPC 端口需对 **master** 可达（同机部署可只绑回环）；本节点到目标 webshell 的 HTTP(S) 需可达 |

端口矩阵（缺省值，均可修改）：

| 用途 | 缺省监听 | 谁能访问 | 配置位置 |
|---|---|---|---|
| 控制面 gRPC | `127.0.0.1:7970` | master（跨机部署改成 `0.0.0.0:7970` 或内网 IP） | `config.json` 的 `rpc_listen` |

> 同机已经装过 `tcp-listener`（缺省也占 7970）时，本节点必须换端口：
> `sudo XT_RPC_LISTEN=127.0.0.1:7980 sh ./install.sh`。

---

## 3. 快速安装

```bash
# 1) 上传安装包到目标机并解包
tar -xzf {{ASSET_NAME}}
cd {{PKG_NAME}}

# 2) 以 root 安装（跨机部署时把 gRPC 监听改成可达地址）
sudo XT_RPC_LISTEN=0.0.0.0:7970 \
     XT_RPC_ADDR=<目标机IP>:7970 \
     sh ./install.sh

# 3) 从安装输出末行的 xt-deploy/1 JSON（或 <安装目录>/deploy-result.json）取 access_key
#    到 master 控制台「节点管理 → 添加节点」填写：IP + 7970 + 16 位接入密钥
```

安装脚本结束后会打印：

```
安装完成：/opt/xuantong/webshell-listener
  gRPC 监听：0.0.0.0:7970（master 拨号用）
  对外地址：<自动推导的 IP>:7970
  数据目录：/opt/xuantong/webshell-listener/node-data
  systemd：xuantong-webshell-listener.service（systemctl status ...）
  接入密钥：见 /opt/xuantong/webshell-listener/key.txt（16 位；不在此输出，在 master「节点管理 → 添加」里填写）
  部署日志：/opt/xuantong/webshell-listener/logs/install.log

{"schema":"xt-deploy/1","status":"success",...}
```

> 末行必须是那份 JSON（master 自动部署时从输出兜底解析）。`access_key` 只写进
> 0600 的 `deploy-result.json` 与 `key.txt`，不打印到标准输出。

### 3.1 安装脚本做了什么

1. 预检：Linux / 架构 / 磁盘 / systemd / root / gRPC 端口占用；
2. 停旧服务（升级路径），复制二进制、单元模板、单元安装器、说明与配置模板；
3. 首次安装时落盘 `config.json`（0600）；已有配置、`key.txt`、`node-data/` 一律保留；
4. 执行 `<二进制> --init -c config.json` 幂等引导：补齐配置、生成 `key.txt`
   （16 位接入密钥，升级不换）；
5. 推导并写回 `public_addr`（本节点 gRPC 的可达地址，进 `meta_json`）；
6. 渲染并安装 systemd 单元（`Environment=GZL_DATA=<安装目录>/node-data`），
   `enable` + 启动；
7. 就绪判定：**单元恰为 active 且 gRPC 端口在监听**才成功；
8. 回读接入密钥，写 `deploy-result.json` 并在标准输出末行回显同一份 JSON。

失败时写 `status=failed` 的结果并给出可读原因；不会留下反复重启的服务。

### 3.2 安装前预览（可选）

不需要 root、不改系统，只渲染出配置与单元供核对：

```bash
sh ./install.sh --render-only /tmp/webshell-render
# /tmp/webshell-render/{config.json,webshell-listener.service}
```

---

## 4. 安装参数（环境变量）

全部可选；`install.sh` 从环境变量读取。

| 变量 | 缺省 | 说明 |
|---|---|---|
| `XT_INSTALL_DIR` | `/opt/xuantong/webshell-listener` | 安装目录（二进制、配置、密钥、日志、数据都在它下面） |
| `XT_NAME` | 清单里的 `webshell-listener` | 节点名（master 台账按 `(kind,name)` 幂等更新；同时决定 systemd 单元名 `xuantong-<name>`） |
| `XT_RPC_LISTEN` | 包内 `config.json` 的 `127.0.0.1:7970` | gRPC 监听地址。**master 在别的机器上时必须填可达地址** |
| `XT_RPC_ADDR` | 空 | 节点自述的对外 gRPC 地址（跨机部署建议填 `<IP>:7970`） |
| `XT_PUBLIC_ADDR` | 自动推导 | `meta_json.public_addr`；不给则按默认路由地址 + gRPC 端口推导 |
| `XT_NO_AUTO_PUBLIC_ADDR` | `0` | 设为 `1` 关闭对外地址自动推导 |
| `XT_DATA_DIR` | `<安装目录>/node-data` | 主机台账/任务日志数据目录（0600，含主机凭据） |
| `XT_PACKAGE_ROOT` | `install.sh` 所在目录 | 安装包根目录 |

> `config.json` / `key.txt` / `node-data/` 在**升级时不会被覆盖**：节点身份、接入密钥
> 与既有主机台账都保持不变。改端口时编辑 `config.json` 的 `rpc_listen` 后重启服务。

---

## 5. 配置文件

安装目录下 `config.json`（0600，由节点生成并在首次启动时补齐）：

| 字段 | 说明 |
|---|---|
| `name` | 节点名（master 台账按 `(kind,name)` 幂等更新） |
| `rpc_listen` | gRPC 监听地址，master 按 `host:port` 拨号 |
| `rpc_addr` | 节点对外 gRPC 地址；跨机部署时填目标机可达地址 |
| `public_addr` | 本节点 gRPC 的可达地址（进 `meta_json`，GetStatus 必填） |
| `keys.access_key` | 接入密钥的种子；**`key.txt` 是唯一事实来源**，升级不换 |

`node-data/` 下的文件（均含凭据，权限 0600，不要外传）：

| 文件 | 内容 |
|---|---|
| `hosts.json` | 主机台账（地址、口令/密钥、备注） |
| `tasks.json` | 任务日志（0xA5/0xA6 凭据段落已脱敏） |
| `filenodes.json` | 文件节点数据面路由台账 |

---

## 6. 装好之后（master 侧）

1. 打开 master 控制台 →「节点管理 → 添加节点」：
   - IP：目标机可达 IP；端口：`rpc_listen` 的端口（缺省 `7970`）；
   - 密钥：`<安装目录>/key.txt` 里的 16 位接入密钥；
2. 点「探活」，台账里应看到：
   - `kind=listener`、`spec=webshell/v1`、`version=v{{VERSION}}`；
   - `features=["console_v1","host_command_v1","builder_v1"]`；
   - `meta_json.extra.engines = ["godzilla","behinder","xuantong_webshell"]`；
3. 到「节点控制台」添加目标 webshell（按引擎三选一）：

```text
gsl-host-add <addr> <pass> <key> [codec] [remark]   # 哥斯拉：口令 + 密钥 + 加密器
bx-host-add  <addr> <pass> [lang] [remark]          # 冰蝎：只要口令（密钥自动派生）
xt-host-add  <addr> <key16> [lang] [remark]         # 玄同：16 位线协议密钥
```

`lang` 可省略（按地址后缀 `.php/.jsp/.jspx/.aspx/.ashx/.asp` 推断）。添加后节点会立即
探测一次主机信息；之后的 master 任务与其他监听器一致。

---

## 7. 节点能力

| 能力 | 说明 |
|---|---|
| 主机台账 | 主机名 / 本地 IP / 出口 IP / 运行账户 / 系统 / 架构 / PID / 当前目录 / 网站根 |
| 命令 0xA1 / 执行程序 0xB2 | 经 webshell 的 `exec` 通道执行 |
| 进程快照 0xA2 / 杀进程 0xAA | `ps` / `wmic` / `tasklist` / `kill` 组合 |
| 目录 0xA4 | 原生 `ls` op，返回类型/权限/大小/时间 |
| 文件 0xA5/0xA6 | 本节点从文件节点拉取后分片写入 webshell；回传反向分片读后推回文件节点 |
| 删除 0xA7 / 压缩 0xA9 / 重命名 0xB0 / 建目录 0xB1 | 原生接口或目标命令 |
| Builder | 哥斯拉 14 加密器 + 冰蝎 6 种 + 玄同 4 种（含 jspx/ashx 变体），生成后推文件节点 trojan 桶 |

**玄同引擎生成即混淆**：`xt_php/jsp/aspx/asp` 每次生成都会随机化标识符、编码字符串
字面量、注入垃圾代码并删除注释；同一密钥两次产物不同，产物不含哥斯拉 XOR/loader 特征。
v2 换了自有线协议（`x2`），旧版 v1 马不兼容，需重新生成投放。

`node-data/tasks.json` 会记录任务；0xA5/0xA6 的凭据段落落盘即脱敏为 `***`。
接入密钥只出现在 `key.txt` / `hosts.json` / `deploy-result.json`，任何 RPC 应答都不回显。

---

## 8. 升级 / 回滚 / 卸载

### 升级（幂等）

```bash
tar -xzf <新版本安装包>.tar.gz
cd webshell-listener
sudo sh ./install.sh        # 保留 config.json / key.txt / node-data/ / 日志
```

升级只替换二进制与系统单元；节点身份（16 位接入密钥）与主机台账不变，master 无需重录。

### 回滚

```bash
systemctl stop xuantong-webshell-listener
cp -a /opt/xuantong/webshell-listener/backup/webshell-listener-<旧版本> \
      /opt/xuantong/webshell-listener/webshell-listener
systemctl start xuantong-webshell-listener
```

建议每次升级前手工备份：

```bash
install -d -m 0700 /opt/xuantong/webshell-listener/backup
cp -a /opt/xuantong/webshell-listener/{webshell-listener,config.json,key.txt} \
      /opt/xuantong/webshell-listener/backup/
cp -a /opt/xuantong/webshell-listener/node-data /opt/xuantong/webshell-listener/backup/
```

### 卸载

```bash
systemctl disable --now xuantong-webshell-listener.service
rm -f /etc/systemd/system/xuantong-webshell-listener.service
systemctl daemon-reload
rm -rf /opt/xuantong/webshell-listener
```

> 卸载后记得在 master「节点管理」里删除对应节点记录。

---

## 9. 自检与排障

### 基本自检

```bash
systemctl status xuantong-webshell-listener.service   # 应为 active (running)
ss -lnt | grep ':7970\b'                              # gRPC 端口在监听
tail -n 50 /opt/xuantong/webshell-listener/logs/worker.log
cat /opt/xuantong/webshell-listener/key.txt           # 16 位接入密钥（勿外泄）
```

若手头有 SDK 的 `workercheck`（合规检查工具）：

```bash
./workercheck -addr <节点IP>:7970 -key "$(cat key.txt)" -kind listener
# 期望：至少 L2；ConsoleExec/HostExec/Builder 应 PASS，横向 4 方法按设计 UNIMPLEMENTED
```

### 常见问题

| 现象 | 原因与处理 |
|---|---|
| 安装报「端口已被占用」 | 同机已有 tcp-listener 等服务占用 7970；用 `XT_RPC_LISTEN=127.0.0.1:7980` 换端口 |
| 安装报「目标机没有 systemd」/「需要 root」 | 本节点只支持 systemd 托管；换有 systemd 的机器并用 root 安装 |
| 安装报「服务启动后未就绪」 | 看 `logs/worker.log` 与 `logs/install.log`；常见为配置端口非法、public_addr 缺失 |
| master 添加节点后探活失败 | 检查 `rpc_listen` 是否绑到 master 可达地址、防火墙、接入密钥是否填对 |
| `xt-host-add` 报连接失败 | 目标 webshell 地址/密钥/脚本类型不对，或节点到目标 HTTP 不可达；先用 `xtcli` 独立验证 |
| 主机在线但命令无输出 | webshell 账户权限不足（IIS 应用池 / www-data）；换可执行账户或检查目录权限 |
| 文件投递/回传失败 | 先在控制台 `filenode-add` 登记文件节点数据面路由（0xA5/0xA6 依赖） |
| 生成的 xt 马连不上 | 确认是 v2 马（本包生成的）；v1 旧马不兼容，需重新生成投放 |
| 旧主机升级后离线 | xt 引擎协议升级到 `x2`，旧马需替换；其他引擎主机不受影响 |

---

## 10. 校验与来源

```bash
# 安装包完整性（与 release 页的 SHA256SUMS.txt 对照）
cd <安装包所在目录>
sha256sum -c SHA256SUMS.txt

# 包内清单与二进制一致性（可选）
tar -xzf {{ASSET_NAME}}
cat {{PKG_NAME}}/package.json
sha256sum {{PKG_NAME}}/webshell-listener   # 应等于 package.json 的 binary_sha256
```

- 节点版本：`v{{VERSION}}`；构建提交：`{{GIT_COMMIT}}`；构建日期：`{{BUILD_DATE}}`
- 对应源码与构建脚本：`pkcn445/xuantong_worker` 的 `listener/webshell-listener/`
  （version 见 `VERSION`）
- 版本变更：见同目录 `CHANGELOG.md`
- 玄同引擎线协议与实测记录：源码目录 `docs/xuantong-webshell.md`

---

## 11. 安全说明

- 本节点是**授权红队工具**，仅用于取得明确书面授权的资产与隔离实验环境；
- `key.txt`（接入密钥）、`hosts.json`（目标 webshell 口令/密钥）是敏感凭据：
  安装目录权限 0700、配置与数据文件 0600；不要通过聊天工具/工单明文传递，不要提交进 Git；
- 明文 gRPC 管理端口缺省只绑回环；跨机部署请走内网 / VPN / SSH 隧道，不要暴露到公网；
- webshell 的 HTTP 通道是否走 TLS 取决于目标站点；节点侧不额外封装加密层；
- 日志与部署结果文件含节点运行信息（不含接入密钥明文），按需控制访问权限。
