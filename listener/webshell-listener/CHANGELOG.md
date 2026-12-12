# Changelog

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
