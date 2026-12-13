#!/usr/bin/env bash
# 打包 TCP 监听器节点的 xt-package/1 标准安装包（规范见 SDK docs/worker-package.md）。
#
# 用法：
#   ./package.sh [输出目录]        # 缺省输出到 dist/
#   GO=/path/to/go ./package.sh    # 指定 Go 工具链（缺省 PATH 上的 go）
#
# 前置：
#   - Worker SDK 不随本仓库提交，构建前放到仓库根：<repo>/sdk（module xuantong/sdk）；
#     取得方式（任选其一）：
#       * 平台交付包里的 SDK.zip 解压到 <repo>/sdk；
#       * 从主仓复制：git clone https://github.com/pkcn445/xuantong && cp -a xuantong/sdk <repo>/sdk
#     仓库根 .gitignore 已忽略 /sdk/，不会误提交。
#   - 配套后门源码与线协议模块随实现目录收录：beacons/beacon-tcp、beacons/tcpproto。
#     它们会被**原样打进安装包**（第三方装完即可用节点现场编译载荷，无需另放 SDK 示例）。
#
# 产物（包名 tcp-listener，清单 version 取 VERSION 文件）：
#   dist/tcp-listener/                                  包根（即安装根）
#   dist/listener_tcp-v<版本>-linux-amd64.tar.gz        标准安装包（解包得到一个唯一目录外壳）
#   dist/SHA256SUMS.txt                                 发布资产校验和
#
# 包根内容：
#   package.json          清单（xt-package/1，kind=listener）
#   install.sh            xt-package/1 安装脚本
#   uninstall.sh          卸载脚本（停服务/删单元；--purge 连数据目录一起删）
#   install-systemd.sh    systemd 单元安装器（SDK 标准件随包副本）
#   config.json           节点初始配置模板（无密钥）
#   tcp.example.json      数据面配置示例（文档用，不含真实密钥）
#   xt-listener           Linux/amd64 节点二进制
#   xt-listener.service   systemd 单元模板
#   beacons/              配套后门源码树 + 线协议模块（节点现场编译载荷用）
#   README.md             安装/配置/运维说明（由 packaging/README-package.md 渲染）
set -eu
LC_ALL=C
export LC_ALL
umask 022

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
WORKER_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
REPO_DIR="$(CDPATH= cd -- "$WORKER_DIR/../.." && pwd)"
SDK_DIR="$REPO_DIR/sdk"
OUT_DIR="${1:-${OUT_DIR:-$WORKER_DIR/dist}}"

GO="${GO:-go}"
BIN_FILE="xt-listener"
PKG_NAME="tcp-listener"
ASSET_NAME="listener_tcp"
VERSION="$(tr -d ' \t\r\n' < "$WORKER_DIR/VERSION")"
ARCH="amd64"
PKG_DIR="$OUT_DIR/$PKG_NAME"
TARBALL="$OUT_DIR/$ASSET_NAME-v$VERSION-linux-$ARCH.tar.gz"
BUILD_DATE="$(date +%Y-%m-%d)"
if [ -n "${XT_GIT_COMMIT:-}" ]; then
    GIT_COMMIT="$XT_GIT_COMMIT"
elif command -v git >/dev/null 2>&1; then
    GIT_COMMIT="$(git -C "$WORKER_DIR" rev-parse --short HEAD 2>/dev/null || echo dev)"
else
    GIT_COMMIT="dev"
fi

die() { echo "package: $*" >&2; exit 1; }

# ---------- 前置检查 ----------

command -v "$GO" >/dev/null 2>&1 || die "找不到 Go 工具链：$GO（用 GO=... 指定）"
[ -f "$SDK_DIR/go.mod" ] || die "缺少 Worker SDK：$SDK_DIR（把 SDK 放到仓库根 sdk/，见脚本头部说明）"
[ -f "$WORKER_DIR/beacons/beacon-tcp/go.mod" ] || die "缺少配套后门源码树：$WORKER_DIR/beacons/beacon-tcp"
[ -f "$WORKER_DIR/beacons/tcpproto/go.mod" ] || die "缺少线协议模块：$WORKER_DIR/beacons/tcpproto"
[ -f "$WORKER_DIR/go.mod" ] || die "缺少 $WORKER_DIR/go.mod"
[ -f "$SCRIPT_DIR/install.sh" ] || die "缺少 packaging/install.sh"
[ -f "$SCRIPT_DIR/uninstall.sh" ] || die "缺少 packaging/uninstall.sh"
[ -f "$SCRIPT_DIR/install-systemd.sh" ] || die "缺少 packaging/install-systemd.sh"
[ -f "$SCRIPT_DIR/xt-listener.service" ] || die "缺少 packaging/xt-listener.service"
[ -f "$WORKER_DIR/config.example.json" ] || die "缺少 $WORKER_DIR/config.example.json"
[ -f "$SCRIPT_DIR/README-package.md" ] || die "缺少 packaging/README-package.md"
[ -f "$WORKER_DIR/tcp.example.json" ] || die "缺少 $WORKER_DIR/tcp.example.json"

# ---------- 编译 ----------

rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR"

echo "==> 编译 $PKG_NAME v$VERSION（linux/$ARCH）"
(
    cd "$WORKER_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" "$GO" build -trimpath -ldflags "-s -w" -o "$PKG_DIR/$BIN_FILE" .
)

# 拦住非 Linux 产物：目标机是 Linux，PE 二进制装上去只会 "Exec format error"。
if [ "$(od -An -N4 -tx1 "$PKG_DIR/$BIN_FILE" | tr -d ' \n')" != "7f454c46" ]; then
    die "$BIN_FILE 不是 ELF（当前平台/交叉编译参数不对）"
fi

# 统一脚本行尾：Linux 目标机的 /bin/sh（dash）不认 CRLF，Windows 上编辑/检出
# 的脚本若带 CR 会在 `set -eu` 行报 "Illegal option"。包内文本文件一律去 CR。
lf_normalize() {
    _f="$1"
    [ -f "$_f" ] || return 0
    tr -d '\r' < "$_f" > "$_f.tmp" && mv "$_f.tmp" "$_f"
}

# ---------- 清单与素材 ----------

echo "==> 写入清单与素材"
# 节点配置模板统一用仓库里的 config.example.json（无密钥），包内命名为 config.json。
cp "$WORKER_DIR/config.example.json" "$PKG_DIR/config.json"
cp "$WORKER_DIR/tcp.example.json" "$PKG_DIR/tcp.example.json"
cp "$SCRIPT_DIR/xt-listener.service" "$PKG_DIR/$BIN_FILE.service"
cp "$SCRIPT_DIR/install.sh" "$PKG_DIR/install.sh"
cp "$SCRIPT_DIR/uninstall.sh" "$PKG_DIR/uninstall.sh"
cp "$SCRIPT_DIR/install-systemd.sh" "$PKG_DIR/install-systemd.sh"
lf_normalize "$PKG_DIR/config.json"
lf_normalize "$PKG_DIR/tcp.example.json"
lf_normalize "$PKG_DIR/$BIN_FILE.service"
lf_normalize "$PKG_DIR/install.sh"
lf_normalize "$PKG_DIR/uninstall.sh"
lf_normalize "$PKG_DIR/install-systemd.sh"
chmod 0755 "$PKG_DIR/$BIN_FILE" "$PKG_DIR/install.sh" "$PKG_DIR/uninstall.sh" "$PKG_DIR/install-systemd.sh"
chmod 0644 "$PKG_DIR/config.json" "$PKG_DIR/tcp.example.json" "$PKG_DIR/$BIN_FILE.service"

# 包内初始配置必须是无密钥模板（节点首启在目标机生成接入密钥）。
if grep -Eq '"(session_key|secure_key|access_key|payload_secret|local_key)"[[:space:]]*:[[:space:]]*"[^"]+"' "$PKG_DIR/config.json"; then
    die "包内 config.json 含非空密钥字段（包内配置必须是无密钥模板）"
fi

# 配套后门源码树 + 线协议模块：随包分发，第三方装完即可让节点现场编译载荷。
# 只收源码（不含构建产物/编译缓存/数据库/密钥文件）；go.sum/go.mod 原样保留。
echo "==> 收录配套后门源码与线协议模块"
mkdir -p "$PKG_DIR/beacons"
( cd "$WORKER_DIR/beacons" && tar -cf - \
    --exclude='build' --exclude='dist' --exclude='.cache' \
    --exclude='*.exe' --exclude='*.test' --exclude='*.db' \
    --exclude='*.db-wal' --exclude='*.db-shm' \
    --exclude='key.txt' --exclude='*.pfx' --exclude='*.pem' --exclude='*.key' . ) \
    | tar -xf - -C "$PKG_DIR/beacons"
if [ -d "$PKG_DIR/beacons/build" ]; then
    die "beacons/ 里混进了编译工作目录 build/"
fi
if ! find "$PKG_DIR/beacons" -type f -name '*.go' | grep -q .; then
    die "beacons/ 里没有 Go 源码（源码树不完整？）"
fi
if [ ! -f "$PKG_DIR/beacons/beacon-tcp/go.mod" ] || [ ! -f "$PKG_DIR/beacons/tcpproto/go.mod" ]; then
    die "beacons/ 缺少 go.mod（beacon-tcp 或 tcpproto）"
fi
# 敏感材料硬校验：源码树里不得夹带密钥/数据库/二进制，也不得含非空密钥字段。
if find "$PKG_DIR/beacons" -type f \( \
        -name 'key.txt' -o -name '*.db' -o -name '*.db-wal' -o -name '*.db-shm' \
        -o -name '*.exe' -o -name '*.pfx' -o -name '*.pem' -o -name '*.key' \) | grep -q .; then
    die "beacons/ 里夹带了密钥/数据库/二进制文件（源码树必须干净）"
fi
if grep -REq '"(session_key|secure_key|access_key|payload_secret|local_key)"[[:space:]]*:[[:space:]]*"[^"]{8,}"' "$PKG_DIR/beacons"; then
    die "beacons/ 里出现了非空密钥字段（源码树不得包含真实凭据）"
fi

BIN_SHA="$(sha256sum "$PKG_DIR/$BIN_FILE" | awk '{print $1}')"
cat > "$PKG_DIR/package.json" <<EOF
{
  "schema": "xt-package/1",
  "kind": "listener",
  "name": "$PKG_NAME",
  "version": "v$VERSION",
  "os": ["linux"],
  "arch": ["$ARCH"],
  "binary": "$BIN_FILE",
  "binary_sha256": "$BIN_SHA",
  "description": "TCP 协议监听器节点（XTLP/1，spec=tcp/v1；主机台账 / 任务队列 / payload 下载 / 横向链路 / 载荷生成 / 注入克隆 / 端口转发；内置配套后门源码与线协议模块）"
}
EOF

# 安装说明：模板里是占位符，发布时渲染成实际版本与构建信息。
render_readme() {
    awk -v ver="$VERSION" -v date="$BUILD_DATE" -v commit="$GIT_COMMIT" \
        -v name="$PKG_NAME" -v asset="$(basename "$TARBALL")" '
        {
            gsub(/\{\{VERSION\}\}/, ver)
            gsub(/\{\{BUILD_DATE\}\}/, date)
            gsub(/\{\{GIT_COMMIT\}\}/, commit)
            gsub(/\{\{PKG_NAME\}\}/, name)
            gsub(/\{\{ASSET_NAME\}\}/, asset)
            print
        }' "$SCRIPT_DIR/README-package.md"
}
render_readme > "$PKG_DIR/README.md"

# ---------- 打包 ----------

echo "==> 打包"
mkdir -p "$OUT_DIR"
# Git for Windows 的 chmod 无法给 ELF 置执行位（MSYS 按文件类型判定权限），
# 直接 tar 会出现「包解出来 xt-listener 不可执行」。分两步打 tar：普通文件正常
# 收录，二进制单独以 --mode=0755 追加，保证任何平台打出的包权限一致。
STAGE_TAR="$OUT_DIR/.tcp-listener-stage.tar"
rm -f "$STAGE_TAR" "$TARBALL"
tar -cf "$STAGE_TAR" -C "$OUT_DIR" \
    --exclude="$PKG_NAME/$BIN_FILE" --owner=0 --group=0 --numeric-owner \
    "$PKG_NAME"
tar -rf "$STAGE_TAR" -C "$OUT_DIR" \
    --mode=0755 --owner=0 --group=0 --numeric-owner \
    "$PKG_NAME/$BIN_FILE"
gzip -cn "$STAGE_TAR" > "$TARBALL"
rm -f "$STAGE_TAR"
rm -rf "$PKG_DIR"

(
    cd "$OUT_DIR"
    rm -f SHA256SUMS.txt
    sha256sum "$(basename "$TARBALL")" > SHA256SUMS.txt
)

echo "==> 完成"
echo "  安装包：$TARBALL"
echo "  校验和：$OUT_DIR/SHA256SUMS.txt"
echo "  校验：  cd $OUT_DIR && sha256sum -c SHA256SUMS.txt"
echo "  安装：  tar -xzf $(basename "$TARBALL") && sudo sh $PKG_NAME/install.sh"
echo "  卸载：  sudo sh $PKG_NAME/uninstall.sh [--purge]"
