#!/bin/sh
# xt-package/1 标准安装脚本 —— 玄同 WebShell 监听器节点（kind=listener，spec=webshell/v1）。
#
# 由运维在目标 Linux 机器上手工执行（安装包根目录）：
#
#   sudo sh ./install.sh
#
# 也可以先看渲染结果（不写系统、不需要 root，用于核对配置与单元模板）：
#
#   sh ./install.sh --render-only /tmp/webshell-render
#
# 契约见 SDK 的 docs/worker-package.md（xt-package/1）：
#   入参全部是环境变量，全部可选：
#     XT_INSTALL_DIR          安装目录，缺省 /opt/xuantong/<清单 name>
#     XT_NAME                 节点名，缺省用清单里的 name（master 台账按它幂等更新）
#     XT_RPC_LISTEN           gRPC 监听地址，缺省用包内 config.json 的 rpc_listen
#     XT_RPC_ADDR             master 拨号本节点的地址，缺省留空；跨机部署建议填写
#     XT_PUBLIC_ADDR          meta_json.public_addr（本节点 gRPC 的可达地址），缺省自动推导
#     XT_NO_AUTO_PUBLIC_ADDR  设为 1 关闭对外地址自动推导
#     XT_DATA_DIR             node-data 目录，缺省 <安装目录>/node-data
#     XT_PACKAGE_ROOT         安装包根目录，缺省为 install.sh 所在目录
#   产出：
#     $XT_INSTALL_DIR/deploy-result.json  部署结果（xt-deploy/1，0600）
#     标准输出末行                        同一份 JSON（master 读不到文件时从输出兜底解析）
#
# 行为：
#   - 幂等：重复执行是升级。停旧服务 → 换二进制/素材 → 保留既有 config.json、
#     key.txt 与 node-data → 重装 systemd 单元并启动；
#   - 首次安装时生成：config.json（0600，含 16 位接入密钥）、key.txt、node-data/；
#   - 就绪判定同时要求「单元状态恰为 active」与「gRPC 端口在监听」，
#     失败会停掉单元并以可读原因退出，不留反复重启的僵尸服务；
#   - systemd 是唯一托管方式：目标机没有 systemd 或安装身份不是 root 时明确失败。
#
# 安全：接入密钥只落在 key.txt 与部署结果（0600）里，本脚本不把密钥打印到标准输出。
set -eu
LC_ALL=C
export LC_ALL
umask 077

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PACKAGE_ROOT="${XT_PACKAGE_ROOT:-$SCRIPT_DIR}"

# ---------- 入参（set -u 下先给缺省值） ----------
XT_INSTALL_DIR="${XT_INSTALL_DIR:-}"
XT_NAME="${XT_NAME:-}"
XT_RPC_LISTEN="${XT_RPC_LISTEN:-}"
XT_RPC_ADDR="${XT_RPC_ADDR:-}"
XT_PUBLIC_ADDR="${XT_PUBLIC_ADDR:-}"
XT_NO_AUTO_PUBLIC_ADDR="${XT_NO_AUTO_PUBLIC_ADDR:-0}"
XT_DATA_DIR="${XT_DATA_DIR:-}"

RENDER_ONLY=""
while [ $# -gt 0 ]; do
    case "$1" in
        --render-only)
            [ $# -ge 2 ] || { echo "错误：--render-only 需要一个输出目录" >&2; exit 2; }
            RENDER_ONLY="$2"; shift 2 ;;
        -h|--help)
            usage() { sed -n '2,/^set -eu/p' "$0" | sed -e 's/^# \{0,1\}//' -e '/^set -eu$/d'; }
            usage; exit 0 ;;
        *)
            echo "未知参数：$1（用 --help 查看用法）" >&2; exit 2 ;;
    esac
done

# 运行期变量（结果文件要用；早期失败时可能还没赋值，故先置空串）
KIND=""
NODE_NAME=""
BINARY=""
BIN_FILE=""
BIN_SUBDIR=""
BIN_PATH=""
INSTALL_DIR=""
RESULT_FILE=""
CONFIG_PATH=""
RPC_LISTEN=""
UNIT_NAME=""
SERVICE_MODE=""
ACCESS_KEY=""
STARTED_AT="$(date +%s)"
WARNINGS=""

# ---------- 结果输出（xt-deploy/1） ----------

json_escape() {
    printf '%s' "$1" | tr -d '\n\r' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# write_result 写部署结果文件并在标准输出末行回显同一份 JSON。
# status: success / failed；step: preflight / material / init / service / result
write_result() {
    _status="$1"; _step="$2"; _message="$3"
    _service="${SERVICE_MODE:-}"
    _config="${CONFIG_PATH:-}"
    _binary="${BINARY:-}"
    _rpc_listen="${RPC_LISTEN:-}"
    _access="${ACCESS_KEY:-}"
    _name="${NODE_NAME:-}"
    _kind="${KIND:-}"
    _install_dir="${INSTALL_DIR:-}"
    _result_file="${RESULT_FILE:-}"

    _json=$(printf '{"schema":"xt-deploy/1","status":"%s","step":"%s","message":"%s","kind":"%s","name":"%s","binary":"%s","install_dir":"%s","config_path":"%s","access_key":"%s","rpc_listen":"%s","service":"%s","started_at":%s,"finished_at":%s}' \
        "$_status" "$_step" "$(json_escape "$_message")" "$_kind" "$(json_escape "$_name")" \
        "$(json_escape "$_binary")" "$(json_escape "$_install_dir")" "$(json_escape "$_config")" \
        "$_access" "$_rpc_listen" "$(json_escape "$_service")" "$STARTED_AT" "$(date +%s)")
    if [ -n "$_install_dir" ]; then
        mkdir -p "$_install_dir" 2>/dev/null || true
    fi
    if [ -n "$_result_file" ]; then
        printf '%s\n' "$_json" > "$_result_file" 2>/dev/null || true
        chmod 600 "$_result_file" 2>/dev/null || true
    fi
    # 末行回显同一份 JSON：master 读不到结果文件时从输出兜底解析。
    printf '%s\n' "$_json"
}

fail() {
    write_result failed "$1" "$2"
    exit 1
}

succeed() {
    _msg="部署完成"
    if [ -n "$WARNINGS" ]; then
        _msg="部署完成（注意：$WARNINGS）"
    fi
    write_result success service "$_msg"
    exit 0
}

_note() { printf '%s\n' "$1"; }
_warn() {
    WARNINGS="${WARNINGS}${WARNINGS:+；}$1"
    printf '警告：%s\n' "$1" >&2
}

# ---------- 通用助手 ----------

_same_file() {
    _s="$1"; _d="$2"
    [ -e "$_s" ] && [ -e "$_d" ] || return 1
    _si="$(ls -di "$_s" 2>/dev/null | awk '{print $1}')"
    _di="$(ls -di "$_d" 2>/dev/null | awk '{print $1}')"
    [ -n "$_si" ] && [ "$_si" = "$_di" ]
}

# _copy_file 复制单个文件并设权限；源=目标时跳过（就地安装场景）。
_copy_file() {
    _src="$1"; _dst="$2"; _mode="${3:-0644}"; _what="${4:-$_src}"
    [ -f "$_src" ] || return 0
    if _same_file "$_src" "$_dst"; then
        chmod "$_mode" "$_dst" 2>/dev/null || true
        return 0
    fi
    mkdir -p "$(dirname -- "$_dst")" 2>/dev/null || fail material "创建目录 $(dirname -- "$_dst") 失败"
    cp -a "$_src" "$_dst" 2>/dev/null || fail material "复制 $_what 失败"
    chmod "$_mode" "$_dst" 2>/dev/null || true
}

# config_str 读取配置里某个字符串字段的当前值（配置由 Go 落盘，一行一个字段）。
config_str() {
    [ -f "$1" ] || return 0
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$1" 2>/dev/null | head -1
}

port_of() { printf '%s' "${1##*:}"; }

_port_busy() {
    _p="$1"
    [ -n "$_p" ] || return 1
    [ "$_p" = "0" ] && return 1
    if command -v ss >/dev/null 2>&1; then
        ss -lnt 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${_p}$" && return 0
        return 1
    fi
    if command -v netstat >/dev/null 2>&1; then
        netstat -lnt 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${_p}$" && return 0
    fi
    return 1
}

# public_ip 返回本机对外可达地址（默认路由源地址）。
public_ip() {
    _ip=""
    if command -v ip >/dev/null 2>&1; then
        _ip="$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
    fi
    if [ -z "$_ip" ] && command -v hostname >/dev/null 2>&1; then
        _ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -v '^127\.' | grep -v '^$' | head -1)"
    fi
    printf '%s' "$_ip"
}

_check_addr() {
    case "$1" in
        *'"'*|*[[:space:]]*) return 1 ;;
        *\\*) return 1 ;;
    esac
    case "$1" in
        *:*) return 0 ;;
    esac
    return 1
}

# ---------- 读取清单 ----------

MANIFEST="$PACKAGE_ROOT/package.json"
MANIFEST_OK=1
if [ ! -f "$MANIFEST" ]; then
    # 渲染模式允许没有清单（便于在源码树 packaging/ 目录里预览渲染结果）；
    # 真实安装必须带 package.json（xt-package/1 的强制要求）。
    if [ -n "$RENDER_ONLY" ]; then
        MANIFEST_OK=0
    else
        fail preflight "安装包内找不到 package.json（当前包根：$PACKAGE_ROOT）"
    fi
fi

mf_str() {
    [ -f "$MANIFEST" ] || return 0
    sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$MANIFEST" | head -1
}
mf_list() {
    [ -f "$MANIFEST" ] || return 0
    sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p" "$MANIFEST" | head -1 | tr -d '"' | tr ',' ' '
}

if [ "$MANIFEST_OK" = "1" ]; then
    KIND="$(mf_str kind)"
    NODE_NAME="${XT_NAME:-$(mf_str name)}"
    BINARY="$(mf_str binary)"
    VERSION="$(mf_str version)"
    [ -n "$BINARY" ] || fail preflight "安装包清单缺少 binary 字段"
    [ -n "$KIND" ] || fail preflight "安装包清单缺少 kind 字段"
else
    KIND="listener"
    NODE_NAME="${XT_NAME:-webshell-listener}"
    BINARY="webshell-listener"
    VERSION="$(sed -n '1p' "$SCRIPT_DIR/../VERSION" 2>/dev/null | tr -d ' \t\r\n')"
    [ -n "$VERSION" ] || VERSION="dev"
fi
if [ "$KIND" != "listener" ]; then
    fail preflight "本安装包只用于 listener 节点（清单 kind=$KIND）"
fi

BIN_FILE="$(basename "$BINARY")"
BIN_SUBDIR="$(dirname "$BINARY")"
if [ "$BIN_SUBDIR" = "." ]; then BIN_SUBDIR=""; fi

if [ -z "$XT_INSTALL_DIR" ]; then
    XT_INSTALL_DIR="/opt/xuantong/${NODE_NAME:-webshell-listener}"
fi
INSTALL_DIR="$XT_INSTALL_DIR"
RESULT_FILE="$INSTALL_DIR/deploy-result.json"
LOG_DIR="$INSTALL_DIR/logs"
INSTALL_LOG="$LOG_DIR/install.log"
BIN_PATH="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/$BIN_FILE"
CONFIG_PATH="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/config.json"
WORK_DIR="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}"
DATA_DIR="${XT_DATA_DIR:-$WORK_DIR/node-data}"
UNIT_NAME="xuantong-${NODE_NAME:-webshell-listener}"

case "$UNIT_NAME" in
    *[!A-Za-z0-9._-]*) fail preflight "节点名只能包含字母、数字、点、下划线与连字符：$NODE_NAME" ;;
esac

CONFIG_TEMPLATE="$PACKAGE_ROOT/config.json"
[ -f "$CONFIG_TEMPLATE" ] || CONFIG_TEMPLATE="$PACKAGE_ROOT/config.template.json"
if [ ! -f "$CONFIG_TEMPLATE" ] && [ -n "$RENDER_ONLY" ] && [ -f "$SCRIPT_DIR/../config.example.json" ]; then
    CONFIG_TEMPLATE="$SCRIPT_DIR/../config.example.json"
fi
UNIT_TEMPLATE_SRC="$PACKAGE_ROOT/$BIN_FILE.service"
INSTALL_SYSTEMD_SRC="$PACKAGE_ROOT/install-systemd.sh"

# ---------- 渲染模式（维护者自检 / 安装前预览） ----------

if [ -n "$RENDER_ONLY" ]; then
    RENDER_DIR="$RENDER_ONLY"
    [ -f "$CONFIG_TEMPLATE" ] || { echo "错误：包内缺少 config.json 模板" >&2; exit 1; }
    [ -f "$UNIT_TEMPLATE_SRC" ] || { echo "错误：包内缺少 systemd 单元模板 $BIN_FILE.service" >&2; exit 1; }
    [ -f "$INSTALL_SYSTEMD_SRC" ] || { echo "错误：包内缺少 install-systemd.sh" >&2; exit 1; }
    mkdir -p "$RENDER_DIR" 2>/dev/null || { echo "错误：无法创建目录 $RENDER_DIR" >&2; exit 1; }

    cp "$CONFIG_TEMPLATE" "$RENDER_DIR/config.json"
    chmod 600 "$RENDER_DIR/config.json" 2>/dev/null || true
    sh "$INSTALL_SYSTEMD_SRC" --render-only "$RENDER_DIR/$BIN_FILE.service" \
        --unit "$UNIT_TEMPLATE_SRC" --name "$UNIT_NAME" --desc "Xuantong WebShell Listener ($VERSION)" \
        --dir "$INSTALL_DIR" --bin "$BIN_PATH" --config "$CONFIG_PATH" \
        --log "$LOG_DIR/worker.log" >/dev/null
    printf '已渲染到 %s\n' "$RENDER_DIR"
    printf '  config.json（节点配置模板）\n  %s（systemd 单元）\n' "$BIN_FILE.service"
    exit 0
fi

# ---------- 预检：系统、架构、目录、systemd、root ----------

[ "$(uname -s 2>/dev/null)" = "Linux" ] || fail preflight "目标机不是 Linux（当前 $(uname -s 2>/dev/null || echo 未知)）"

_m_arch="$(uname -m)"
case "$_m_arch" in
    x86_64|amd64) MACHINE_ARCH=amd64 ;;
    *) MACHINE_ARCH="$_m_arch" ;;
esac
SUPPORTED_ARCH="$(mf_list arch)"
if [ -n "$SUPPORTED_ARCH" ]; then
    _ok=0
    for _a in $SUPPORTED_ARCH; do
        if [ "$_a" = "$MACHINE_ARCH" ]; then _ok=1; fi
    done
    [ "$_ok" = "1" ] || fail preflight "目标机架构为 $_m_arch（$MACHINE_ARCH），安装包只支持：$SUPPORTED_ARCH"
fi

mkdir -p "$INSTALL_DIR" 2>/dev/null || fail preflight "无法创建安装目录 $INSTALL_DIR"
[ -w "$INSTALL_DIR" ] || fail preflight "安装目录不可写：$INSTALL_DIR"

_pkg_size=$(du -sk "$PACKAGE_ROOT" 2>/dev/null | awk '{print $1}')
[ -n "$_pkg_size" ] || _pkg_size=1024
_need_kb=$((_pkg_size * 2))
_avail=$(df -Pk "$INSTALL_DIR" 2>/dev/null | tail -1 | awk '{print $4}')
if [ -n "$_avail" ] && [ "$_avail" -lt "$_need_kb" ]; then
    fail preflight "安装目录可用空间不足（需要约 $_need_kb KB，可用 ${_avail:-0} KB）"
fi

if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null 2>&1; then
    fail preflight "目标机没有 systemd：玄同节点的服务托管只有 systemd 一条路径，请在有 systemd 的机器上安装"
fi
if [ "$(id -u)" != "0" ]; then
    fail preflight "需要 root 才能安装 systemd 单元（写 /etc/systemd/system 需要 root 权限），请用 root 重新执行"
fi

mkdir -p "$LOG_DIR" 2>/dev/null || fail material "无法创建日志目录 $LOG_DIR"

# 已有 systemd 单元指向别的目录时拒绝：避免误覆盖他人服务。
if [ -f "/etc/systemd/system/$UNIT_NAME.service" ]; then
    _old_exec=$(sed -n 's/^ExecStart=//p' "/etc/systemd/system/$UNIT_NAME.service" | head -1)
    case "$_old_exec" in
        "$BIN_PATH"*|"$INSTALL_DIR"/*|"$INSTALL_DIR") : ;;
        *) fail preflight "已存在系统单元 $UNIT_NAME.service 指向其它目录（$_old_exec），为防误覆盖已中止" ;;
    esac
fi

# 停旧实例（升级路径）。必须在端口占用预检之前停：旧进程正占着同一个端口。
systemctl stop "$UNIT_NAME.service" >/dev/null 2>&1 || true
pkill -f "$INSTALL_DIR/" >/dev/null 2>&1 || true
sleep 1

# ---------- 解析监听地址 ----------

if [ -n "$XT_RPC_LISTEN" ]; then
    RPC_LISTEN="$XT_RPC_LISTEN"
elif [ -f "$CONFIG_PATH" ]; then
    RPC_LISTEN="$(config_str "$CONFIG_PATH" rpc_listen)"
fi
if [ -z "$RPC_LISTEN" ] && [ -f "$CONFIG_TEMPLATE" ]; then
    RPC_LISTEN="$(config_str "$CONFIG_TEMPLATE" rpc_listen)"
fi
[ -n "$RPC_LISTEN" ] || RPC_LISTEN="127.0.0.1:7970"
_check_addr "$RPC_LISTEN" || fail preflight "gRPC 监听地址非法：$RPC_LISTEN（应形如 127.0.0.1:7970）"
RPC_PORT="$(port_of "$RPC_LISTEN")"

if _port_busy "$RPC_PORT"; then
    fail preflight "目标机端口 $RPC_PORT（gRPC）已被占用：换一个端口（XT_RPC_LISTEN）或先停掉占用它的服务"
fi

# ---------- 落盘素材 ----------

_copy_file "$PACKAGE_ROOT/$BINARY" "$BIN_PATH" 0755 "节点二进制"
[ -f "$BIN_PATH" ] || fail material "安装包内找不到二进制 $BINARY"
chmod 0755 "$BIN_PATH" 2>/dev/null || true
[ -x "$BIN_PATH" ] || fail material "二进制没有执行权限（无法在目标机执行）：$BIN_PATH"

_copy_file "$UNIT_TEMPLATE_SRC" "$WORK_DIR/$BIN_FILE.service" 0644 "systemd 单元模板"
_copy_file "$INSTALL_SYSTEMD_SRC" "$INSTALL_DIR/install-systemd.sh" 0755 "单元安装器"
_copy_file "$PACKAGE_ROOT/install.sh" "$INSTALL_DIR/install.sh" 0755 "安装脚本"
_copy_file "$PACKAGE_ROOT/README.md" "$INSTALL_DIR/README.md" 0644 "说明文件"

mkdir -p "$DATA_DIR" 2>/dev/null || fail material "无法创建数据目录 $DATA_DIR"
chmod 700 "$DATA_DIR" 2>/dev/null || true

# ---------- 配置文件 ----------

# 存量手工部署的配置名是 listener.json / listener_sdk.json：先认领成 config.json，
# 绝不能让 --init 生成一份空配置——那会丢掉接入密钥与节点身份。
for _legacy in "listener.json" "listener_sdk.json"; do
    _legacy_path="$WORK_DIR/$_legacy"
    if [ "$_legacy" != "config.json" ] && [ ! -f "$CONFIG_PATH" ] && [ -f "$_legacy_path" ]; then
        cp "$_legacy_path" "$CONFIG_PATH" 2>/dev/null || fail init "认领旧配置失败（检查 $_legacy_path 是否可读）"
        chmod 0600 "$CONFIG_PATH" 2>/dev/null || true
        _note "已认领旧配置：$_legacy_path → $CONFIG_PATH"
    fi
done

if [ -f "$CONFIG_TEMPLATE" ]; then
    _copy_file "$CONFIG_TEMPLATE" "$INSTALL_DIR/config.json.template" 0600 "配置模板副本"
    if [ ! -f "$CONFIG_PATH" ]; then
        _copy_file "$CONFIG_TEMPLATE" "$CONFIG_PATH" 0600 "初始配置"
        _note "已按包内 config.json 落盘初始配置：$CONFIG_PATH"
    fi
fi

cd "$WORK_DIR" || fail init "无法进入应用目录 $WORK_DIR"

# ---------- 引导配置与接入密钥 ----------

cd "$WORK_DIR" || fail init "无法进入应用目录 $WORK_DIR"

# public_addr 是 GetStatus 的必填项。二进制在首次创建配置时会用自身推导值
# （缺省 GZL_RPC_PORT=7970）填进去，所以必须在第一次 --init 时就显式覆盖，
# 否则换了 gRPC 端口时 public_addr 会停在 7970。
PUBLIC_ADDR=""
_cur_pub="$(config_str "$CONFIG_PATH" public_addr)"
if [ -n "$XT_PUBLIC_ADDR" ]; then
    PUBLIC_ADDR="$XT_PUBLIC_ADDR"
elif [ -n "$_cur_pub" ]; then
    PUBLIC_ADDR="$_cur_pub"          # 升级时保留既有（可能是手工）值
elif [ "$XT_NO_AUTO_PUBLIC_ADDR" != "1" ]; then
    _pub_ip="$(public_ip)"
    if [ -n "$_pub_ip" ]; then
        PUBLIC_ADDR="$_pub_ip:$RPC_PORT"
    fi
fi

run_init() {
    "./$BIN_FILE" --init -c "$CONFIG_PATH" "$@" >>"$INSTALL_LOG" 2>&1 \
        || fail init "初始化配置与接入密钥失败（详见 $INSTALL_LOG）"
}

set --
if [ -n "$XT_NAME" ]; then set -- "$@" --set "name=$XT_NAME"; fi
if [ -n "$XT_RPC_LISTEN" ]; then set -- "$@" --set "rpc_listen=$XT_RPC_LISTEN"; fi
if [ -n "$XT_RPC_ADDR" ]; then set -- "$@" --set "rpc_addr=$XT_RPC_ADDR"; fi
if [ -n "$PUBLIC_ADDR" ]; then set -- "$@" --set "public_addr=$PUBLIC_ADDR"; fi
run_init "$@"
if [ -n "$PUBLIC_ADDR" ]; then
    _note "对外地址：public_addr=$PUBLIC_ADDR"
else
    _warn "无法确定本机对外地址：public_addr 留空，请在 config.json 里手填后重启"
fi

# 回读最终监听地址（--init 可能补齐/改写过）。
_final_rpc="$(config_str "$CONFIG_PATH" rpc_listen)"
[ -n "$_final_rpc" ] || _final_rpc="$RPC_LISTEN"
RPC_LISTEN="$_final_rpc"
RPC_PORT="$(port_of "$RPC_LISTEN")"

# ---------- 服务化 ----------

rm -f "$INSTALL_DIR/monitor.sh" 2>/dev/null || true

UNIT_TEMPLATE="$WORK_DIR/$BIN_FILE.service"
[ -f "$UNIT_TEMPLATE" ] || fail service "安装目录里缺少 systemd 单元模板 $BIN_FILE.service"
[ -f "$INSTALL_DIR/install-systemd.sh" ] || fail service "安装目录里缺少单元安装器 install-systemd.sh"

SERVICE_MODE="systemd:$UNIT_NAME.service"
if ! sh "$INSTALL_DIR/install-systemd.sh" \
    --unit "$UNIT_TEMPLATE" --name "$UNIT_NAME" --desc "Xuantong WebShell Listener ($VERSION)" \
    --dir "$WORK_DIR" --bin "$BIN_PATH" --config "$CONFIG_PATH" \
    --log "$LOG_DIR/worker.log" >>"$INSTALL_LOG" 2>&1; then
    fail service "安装 systemd 单元 $UNIT_NAME.service 失败（详见 $INSTALL_LOG）"
fi
_note "已安装 systemd 单元：$UNIT_NAME.service（工作目录 $WORK_DIR）"

# ---------- 就绪等待 ----------

_wait_ready() {
    _n=0
    while [ "$_n" -lt 30 ]; do
        _st="$(systemctl is-active "$UNIT_NAME.service" 2>/dev/null || true)"
        if [ "$_st" = "active" ] && _port_busy "$RPC_PORT"; then
            sleep 2
            _st2="$(systemctl is-active "$UNIT_NAME.service" 2>/dev/null || true)"
            if [ "$_st2" = "active" ] && _port_busy "$RPC_PORT"; then
                return 0
            fi
        fi
        sleep 1
        _n=$((_n + 1))
    done
    return 1
}

if ! _wait_ready; then
    systemctl stop "$UNIT_NAME.service" >/dev/null 2>&1 || true
    systemctl disable "$UNIT_NAME.service" >/dev/null 2>&1 || true
    _tail=""
    if [ -f "$LOG_DIR/worker.log" ]; then
        _tail="$(tail -5 "$LOG_DIR/worker.log" 2>/dev/null | tr '\n' ' ' || true)"
    fi
    fail service "服务启动后未就绪（gRPC=$RPC_LISTEN；当前 $(systemctl is-active "$UNIT_NAME.service" 2>/dev/null || echo 未知)；日志尾部：${_tail:-无}）"
fi

# ---------- 回读接入密钥 ----------

KEY_PATH="$WORK_DIR/key.txt"
if [ -f "$KEY_PATH" ]; then
    ACCESS_KEY=$(tr -d ' \t\r\n' < "$KEY_PATH")
fi

# ---------- 完成 ----------

_note ""
_note "安装完成：$INSTALL_DIR"
_note "  gRPC 监听：$RPC_LISTEN（master 拨号用）"
_note "  对外地址：$(config_str "$CONFIG_PATH" public_addr)"
_note "  数据目录：$DATA_DIR"
_note "  systemd：$UNIT_NAME.service（systemctl status $UNIT_NAME.service）"
_note "  接入密钥：见 $KEY_PATH（16 位；不在此输出，在 master「节点管理 → 添加」里填写）"
_note "  部署日志：$INSTALL_LOG"
_note ""
succeed
