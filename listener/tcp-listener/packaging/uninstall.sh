#!/bin/sh
# xt-package/1 卸载脚本 —— 玄同 TCP 监听器节点（kind=listener，spec=tcp/v1）。
#
# 用法（安装包根目录）：
#   sudo sh ./uninstall.sh              # 停服务、删除 systemd 单元；保留安装目录（配置/密钥/台账）
#   sudo sh ./uninstall.sh --purge      # 同上，并删除整个安装目录（不可恢复）
#   sh ./uninstall.sh --help
#
# 可覆盖的环境变量（与 install.sh 保持一致，用于自定义安装的节点）：
#   XT_NAME           节点名（缺省取包内 package.json 的 name）
#   XT_INSTALL_DIR    安装目录（缺省 /opt/xuantong/<XT_NAME>）
#   XT_UNIT_NAME      systemd 单元名（缺省 xuantong-<XT_NAME>）
#   XT_PACKAGE_ROOT   安装包根目录（缺省 uninstall.sh 所在目录）
#
# 说明：卸载只处理本包的 systemd 单元与安装目录；master 控制台里的节点记录
# 需要操作员在「节点管理」里删除（脚本会把节点名打印出来提醒）。
set -eu

SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PACKAGE_ROOT="${XT_PACKAGE_ROOT:-$SELF_DIR}"

PURGE=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        -h|--help)
            sed -n '2,/^set -eu/p' "$0" | sed -e 's/^# \{0,1\}//' -e '/^set -eu$/d'
            exit 0
            ;;
        *)
            echo "错误：未知参数 $arg（用 --help 查看用法）" >&2
            exit 2
            ;;
    esac
done

# 读取包清单里的节点名（缺省 tcp-listener）。
mf_str() {
    [ -f "$1" ] || return 0
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" "$1" 2>/dev/null | head -1
}
NAME="tcp-listener"
if [ -f "$PACKAGE_ROOT/package.json" ]; then
    NAME="$(mf_str "$PACKAGE_ROOT/package.json" name)"
    [ -n "$NAME" ] || NAME="tcp-listener"
fi
NAME="${XT_NAME:-$NAME}"
INSTALL_DIR="${XT_INSTALL_DIR:-/opt/xuantong/$NAME}"
UNIT_NAME="${XT_UNIT_NAME:-xuantong-$NAME}"

# ---------- 预检 ----------
[ "$(uname -s 2>/dev/null)" = "Linux" ] || {
    echo "错误：本脚本只用于 Linux（当前 $(uname -s 2>/dev/null || echo 未知)）" >&2
    exit 1
}
[ "$(id -u)" = "0" ] || {
    echo "错误：卸载 systemd 单元需要 root，请用 root 重新执行" >&2
    exit 1
}
if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
    echo "错误：目标机没有运行中的 systemd，无法卸载 systemd 托管的服务" >&2
    exit 1
fi

echo "==> 节点：$NAME"
echo "==> 安装目录：$INSTALL_DIR"
echo "==> systemd 单元：$UNIT_NAME.service"

# ---------- 停服务 / 删单元 ----------
UNIT_PATH="/etc/systemd/system/$UNIT_NAME.service"
if [ -f "$UNIT_PATH" ] || systemctl list-unit-files "$UNIT_NAME.service" 2>/dev/null | grep -q "$UNIT_NAME.service"; then
    systemctl stop "$UNIT_NAME.service" >/dev/null 2>&1 || true
    systemctl disable "$UNIT_NAME.service" >/dev/null 2>&1 || true
    rm -f "$UNIT_PATH"
    systemctl daemon-reload >/dev/null 2>&1 || true
    echo "==> 已停止并移除 systemd 单元：$UNIT_NAME.service"
else
    echo "==> 未发现已安装的 systemd 单元（跳过）"
fi

# 旧版本安装器可能留下的看守进程：退出一份，避免残留。
pkill -f "$INSTALL_DIR/" >/dev/null 2>&1 || true

# ---------- 数据目录 ----------
if [ "$PURGE" = "1" ]; then
    if [ -d "$INSTALL_DIR" ]; then
        rm -rf "$INSTALL_DIR"
        echo "==> 已删除安装目录（--purge）：$INSTALL_DIR"
    else
        echo "==> 安装目录不存在（跳过）：$INSTALL_DIR"
    fi
else
    if [ -d "$INSTALL_DIR" ]; then
        echo "==> 已保留安装目录（含 config.json / key.txt / tcp.json / logs / 台账）："
        echo "    $INSTALL_DIR"
        echo "    彻底删除请重新执行：sudo sh $(basename -- "$0") --purge"
    fi
fi

echo ""
echo "卸载完成。"
echo "提示：到 master 控制台「节点管理」删除名为 $NAME 的节点记录。"
