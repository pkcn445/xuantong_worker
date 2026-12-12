#!/usr/bin/env bash
# 打包 WebShell 监听器节点的 xt-package/1 标准安装包（规范见 SDK docs/worker-package.md）。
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
#
# 产物（包名 webshell-listener，清单 version 取 VERSION 文件）：
#   dist/webshell-listener/                                  包根（即安装根）
#   dist/listener_webshell-v<版本>-linux-amd64.tar.gz        标准安装包（解包得到一个唯一目录外壳）
#   dist/SHA256SUMS.txt                                      发布资产校验和
#
# 包根内容：
#   package.json              清单（xt-package/1，kind=listener）
#   install.sh                xt-package/1 安装脚本
#   install-systemd.sh        systemd 单元安装器（SDK 标准件随包副本）
#   config.json               节点初始配置模板（无密钥）
#   webshell-listener         Linux/amd64 节点二进制
#   webshell-listener.service systemd 单元模板
#   README.md                 安装/配置/运维说明（由 packaging/README-package.md 渲染）
#   CHANGELOG.md              版本变更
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
BIN_FILE="webshell-listener"
PKG_NAME="webshell-listener"
ASSET_NAME="listener_webshell"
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
[ -f "$WORKER_DIR/go.mod" ] || die "缺少 $WORKER_DIR/go.mod"
[ -f "$SCRIPT_DIR/install.sh" ] || die "缺少 packaging/install.sh"
[ -f "$SCRIPT_DIR/install-systemd.sh" ] || die "缺少 packaging/install-systemd.sh"
[ -f "$SCRIPT_DIR/webshell-listener.service" ] || die "缺少 packaging/webshell-listener.service"
[ -f "$WORKER_DIR/config.example.json" ] || die "缺少 $WORKER_DIR/config.example.json"
[ -f "$SCRIPT_DIR/README-package.md" ] || die "缺少 packaging/README-package.md"
[ -f "$WORKER_DIR/CHANGELOG.md" ] || die "缺少 $WORKER_DIR/CHANGELOG.md"

# ---------- 编译 ----------

rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR"

echo "==> 编译 $PKG_NAME v$VERSION（linux/$ARCH）"
(
    cd "$WORKER_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" "$GO" build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
        -o "$PKG_DIR/$BIN_FILE" ./cmd/webshell-listener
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
cp "$WORKER_DIR/config.example.json" "$PKG_DIR/config.json"
cp "$SCRIPT_DIR/webshell-listener.service" "$PKG_DIR/$BIN_FILE.service"
cp "$SCRIPT_DIR/install.sh" "$PKG_DIR/install.sh"
cp "$SCRIPT_DIR/install-systemd.sh" "$PKG_DIR/install-systemd.sh"
cp "$WORKER_DIR/CHANGELOG.md" "$PKG_DIR/CHANGELOG.md"
lf_normalize "$PKG_DIR/config.json"
lf_normalize "$PKG_DIR/$BIN_FILE.service"
lf_normalize "$PKG_DIR/install.sh"
lf_normalize "$PKG_DIR/install-systemd.sh"
lf_normalize "$PKG_DIR/CHANGELOG.md"
chmod 0755 "$PKG_DIR/$BIN_FILE" "$PKG_DIR/install.sh" "$PKG_DIR/install-systemd.sh"
chmod 0644 "$PKG_DIR/config.json" "$PKG_DIR/$BIN_FILE.service" "$PKG_DIR/CHANGELOG.md"

# 包内初始配置必须是无密钥模板（节点首启在目标机生成接入密钥）。
if grep -Eq '"(session_key|secure_key|access_key|payload_secret|local_key)"[[:space:]]*:[[:space:]]*"[^"]+"' "$PKG_DIR/config.json"; then
    die "包内 config.json 含非空密钥字段（包内配置必须是无密钥模板）"
fi
# 包内也不得夹带运行时数据/密钥/数据库。
if find "$PKG_DIR" -maxdepth 1 -type f \( -name 'key.txt' -o -name '*.db' -o -name '*.log' \) | grep -q .; then
    die "包根夹带了运行时/密钥文件（安装包必须干净）"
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
  "description": "WebShell 监听器节点（spec=webshell/v1：哥斯拉 14 加密器 / 冰蝎六种马 / 玄同 xuantong_webshell 六种马；主机台账、命令/进程/目录/文件任务、文件中继、Builder 生成 14+6+4 种载荷）"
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
# 直接 tar 会出现「包解出来 webshell-listener 不可执行」。分两步打 tar：普通
# 文件正常收录，二进制单独以 --mode=0755 追加，保证任何平台打出的包权限一致。
STAGE_TAR="$OUT_DIR/.webshell-listener-stage.tar"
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
