# Changelog

## 1.1.0 — 2026-12-12

静态免杀 + 反动态调试/反在线动态查杀加固；载荷生成与客户端同步升级。

### 引擎（xuantong_webshell）

- PHP：`shell_exec` 改为运行时拼装字符串后的可变函数调用；`php_uname`、目录/文件操作
  改为 `$GLOBALS` 运行时函数表（表项拆分字符串拼装），混淆器保留 `$GLOBALS` 原名；
- JSP/JSPX：文件写入 `FileOutputStream` 改为 `RandomAccessFile`（避 D盾 1 级规则）；
- ASP：目录列举改为 `WScript.Shell.Exec("cmd /c dir ...")` 解析，模板不再出现 FSO
  `GetFolder/Files/SubFolders`（避 D盾“目录列举_写操作”）；
- ASPX/ASHX：命令执行 `Process/ProcessStartInfo` 改为 COM `WScript.Shell`
  （避 D盾 5 级“已知后门”；`.aspx` 残留的结构性 1 级标签无法用内容消除，`.ashx` 可 0）。

### 反动态调试 / 反在线动态查杀

- 请求 JSON 增加 `user` 字段：`xt-<32 位十六进制令牌>`，由 16 位线协议密钥派生，
  四种载荷解密前校验；`ClientToken` 与载荷实现逐字节一致；
- 载荷精确校验伪装 UA（`OpenAI/Python 1.30.1`）；
- 反调试/插桩检测：PHP（phpdbg/XDEBUG/PHP_IDE_CONFIG）、JSP（JDWP/-Xdebug/javaagent）、
  ASPX（Debugger.IsAttached）；任一命中只回英文诱饵，不执行。

### 文档 / 构建

- 新增 `docs/evasion-and-detection.md`：河马/D盾 命中点、规避手法、测试方法论与坑清单；
- `docs/xuantong-webshell.md` 增加 §6.1 动态查杀防护；
- 发布打包通过 `-ldflags -X main.version=<VERSION>` 注入节点版本，release 版本与
  运行期上报版本一致；`make build/build-linux` 同样注入。

### 兼容性

- **本次为协议附加校验升级**：新版马要求请求 JSON 含 `user` 令牌，旧客户端直接访问新版马
  会得到英文诱饵；升级节点后必须用新客户端/新节点重新生成并投放马。旧马对新客户端兼容
  （旧马忽略 `user` 字段）。

### 测试

- `go test ./...` 全过（新增 ClientToken 与静态特征回归用例）；
- 六语言 exec/info/ls/put/get 功能回归通过；河马/D盾 静态扫描回归通过（详见 docs）。

## 1.0.0 — 2026-12-12

首个 `xt-package/1` 标准安装包。

### 引擎

- 哥斯拉：14 个加密器、4 种语言（PHP/JSP/ASPX/ASP），全部实测通过；
- 冰蝎：php / jsp / jspx / aspx / ashx / asp 六种马，口令派生密钥；
- 玄同 `xuantong_webshell`：php / jsp / jspx / aspx / ashx / asp 六种马，整条 HTTP 通道
  伪装成 OpenAI 风格流式对话。

### xuantong_webshell v2（生成即混淆）

- 线协议升级为 `x2`：base64 字符表上的 6 位符号流密码（XT keystream），不再使用
  哥斯拉同款 XOR；
- 独立载荷目录 `engines/xt/payload/`：四种语言模板、解码器与混淆器；
- 每次生成随机化标识符（PHP 含全部普通变量）、编码字符串字面量、注入垃圾函数/语句、
  随机缩进并删除注释；同一密钥两次产物不同；
- 产物不含 `xt_crypt` / `XTK` / `x2|` / 明文密钥或哥斯拉 XOR/loader 特征；
- 注意：v1 旧马不兼容，升级后需重新生成投放。

### 节点能力

- 主机台账、命令（0xA1）、进程快照（0xA2）、目录（0xA4）、文件投递/回传（0xA5/0xA6，
  字节由监听器中继，不经 master）、删除/压缩/杀进程/重命名/建目录/执行程序；
- Builder 生成 14 + 6 + 4 种载荷并推送文件节点；
- 节点控制台 17 条命令（含 `gsl-host-add` / `bx-host-add` / `xt-host-add`）；
- 命令行工具：`gzl`（哥斯拉）、`bh`（冰蝎）、`xtcli` / `xtgen`（玄同）。

### 已知边界

- webshell 无服务端会话状态：不支持 0x001 退出、0xA3 克隆、0xA8 插件、0xB3 终端等
  依赖常驻植入体的任务，如实返回「不支持该功能」；
- 经典 ASP 以 IIS 应用池账户运行，写文件需目标目录授权；命令通道为 `WScript.Shell.Exec`；
- 横向链路 4 个方法按设计 `UNIMPLEMENTED`（webshell 无稳定回连地址）。
