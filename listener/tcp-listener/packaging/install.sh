#!/bin/sh
# xt-package/1 标准安装脚本 —— 玄同 TCP 监听器节点（kind=listener，spec=tcp/v1）。
#
# 由运维在目标 Linux 机器上手工执行（安装包根目录）：
#
#   sudo sh ./install.sh
#
# 也可以先看渲染结果（不写系统、不需要 root，用于核对配置与单元模板）：
#
#   sh ./install.sh --render-only /tmp/tcp-render
#
# 契约见 SDK 的 docs/worker-package.md（xt-package/1）：
#   入参全部是环境变量，全部可选：
#     XT_INSTALL_DIR          安装目录，缺省 /opt/xuantong/<清单 name>
#     XT_NAME                 节点名，缺省用清单里的 name（master 台账按它幂等更新）
#     XT_RPC_LISTEN           gRPC 监听地址，缺省用包内 config.json 的 rpc_listen
#     XT_RPC_ADDR             master 拨号本节点的地址，缺省留空；跨机部署建议填写
#     XT_LISTEN_DATA          数据面（后门回连）监听地址，缺省 0.0.0.0:27901
#     XT_PUBLIC_ADDR          后门回连的对外地址 IP[:端口]；不给则按默认路由地址推导
#     XT_NO_AUTO_PUBLIC_ADDR  设为 1 关闭对外地址自动推导
#     XT_ALLOW_FROM           数据面对端白名单（IP/CIDR，逗号分隔；缺省不限制，靠 PSK 认证）
#     XT_MAX_SESSIONS         数据面并发会话上限（缺省 256）
#     XT_LATERAL_ENABLED      设为 1 启用横向链路（缺省关闭；启用后另开中继端口）
#     XT_LATERAL_LISTEN       横向中继监听地址，缺省 0.0.0.0:27902
#     XT_LATERAL_PUBLIC_HOST  横向中继对外地址，缺省取 public_addr 的主机部分
#     XT_BUILDER_GO_BIN       载荷编译用 Go（缺省：包内 tools/go，否则自动探测系统 go）
#     XT_BUILDER_BEACON_SRC   后门源码树目录（缺省：包内 beacons/beacon-tcp）
#     XT_BUILDER_WORK_DIR     编译工作目录（缺省：<安装目录>/build）
#     XT_BUILDER_TARGET_GO_BIN Windows 7 兼容编译用 go 1.20（缺省：包内 tools/go1.20）
#     XT_SKIP_TOOLCHAIN       设为 1 不展开包内 tools/ 编译工具链
#     XT_SKIP_MINGW           兼容旧安装脚本，保留（本节点不依赖 mingw）
#     XT_PACKAGE_ROOT         安装包根目录，缺省为 install.sh 所在目录
#   产出：
#     $XT_INSTALL_DIR/deploy-result.json  部署结果（xt-deploy/1，0600）
#     标准输出末行                        同一份 JSON（master 读不到文件时从输出兜底解析）
#
# 行为：
#   - 幂等：重复执行是升级。停旧服务 → 换二进制/素材 → 保留既有 config.json、
#     key.txt、tcp.json 与数据目录 → 重装 systemd 单元并启动；
#   - 首次安装时生成：config.json（0600，含 16 位接入密钥）、key.txt、
#     tcp.json（0600，含随机 32 字节 PSK；数据面配置）；
#   - 就绪判定同时要求「单元状态恰为 active」与「gRPC 端口 + 数据面端口都在监听」，
#     失败会停掉单元并以可读原因退出，不留反复重启的僵尸服务；
#   - systemd 是唯一托管方式：目标机没有 systemd 或安装身份不是 root 时明确失败。
#
# 安全：接入密钥只落在 key.txt 与部署结果（0600）里，本脚本不把密钥打印到标准输出；
#       tcp.json 的 PSK 不打印、不写日志，只在安装目录内以 0600 落盘。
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
XT_LISTEN_DATA="${XT_LISTEN_DATA:-}"
XT_PUBLIC_ADDR="${XT_PUBLIC_ADDR:-}"
XT_NO_AUTO_PUBLIC_ADDR="${XT_NO_AUTO_PUBLIC_ADDR:-0}"
XT_ALLOW_FROM="${XT_ALLOW_FROM:-}"
XT_MAX_SESSIONS="${XT_MAX_SESSIONS:-}"
XT_LATERAL_ENABLED="${XT_LATERAL_ENABLED:-0}"
XT_LATERAL_LISTEN="${XT_LATERAL_LISTEN:-}"
XT_LATERAL_PUBLIC_HOST="${XT_LATERAL_PUBLIC_HOST:-}"
XT_BUILDER_GO_BIN="${XT_BUILDER_GO_BIN:-}"
XT_BUILDER_BEACON_SRC="${XT_BUILDER_BEACON_SRC:-}"
XT_BUILDER_WORK_DIR="${XT_BUILDER_WORK_DIR:-}"
XT_BUILDER_TARGET_GO_BIN="${XT_BUILDER_TARGET_GO_BIN:-}"
XT_SKIP_TOOLCHAIN="${XT_SKIP_TOOLCHAIN:-0}"
XT_SKIP_MINGW="${XT_SKIP_MINGW:-0}"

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
BIN_WORKDIR=""
INSTALL_DIR=""
RESULT_FILE=""
CONFIG_PATH=""
TCP_CONFIG_PATH=""
RPC_LISTEN=""
DATA_LISTEN=""
UNIT_NAME=""
SERVICE_MODE=""
ACCESS_KEY=""
STARTED_AT="$(date +%s)"
WARNINGS=""

# ---------- 结果输出（xt-deploy/1） ----------

# json_escape 把任意字符串转义成可安全放进 JSON 字符串字面量的形态。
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

# succeed 把累积的警告并进结果 message（控制台部署结果里直接可见）。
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

# _abs 返回路径的绝对形态（文件不必存在，父目录须存在）。
_abs() {
    ( CDPATH= cd -- "$(dirname -- "$1")" 2>/dev/null && printf '%s/%s\n' "$(pwd -P)" "$(basename -- "$1")" )
}

# _same_file 判断两个路径是否指向同一位置（就地安装时源=目标，必须跳过复制）。
_same_file() {
    _s="$(_abs "$1" 2>/dev/null || true)"
    _d="$(_abs "$2" 2>/dev/null || true)"
    [ -n "$_s" ] && [ "$_s" = "$_d" ]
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

# _copy_dir 合并式复制目录内容（cp -a src/. dst/）；源=目标时跳过。
_copy_dir() {
    _src="$1"; _dst="$2"; _what="${3:-$_src}"
    [ -d "$_src" ] || return 0
    if _same_file "$_src/." "$_dst/."; then
        return 0
    fi
    mkdir -p "$_dst" 2>/dev/null || fail material "创建目录 $_dst 失败"
    cp -a "$_src/." "$_dst/" 2>/dev/null || fail material "复制 $_what 失败"
}

# config_str 读取配置里某个字符串字段的当前值（配置由 Go 落盘，一行一个字段）。
config_str() {
    [ -f "$1" ] || return 0
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$1" 2>/dev/null | head -1
}

# json_top_str 读取**顶层**字符串字段（只匹配行首无缩进的键）。
#
# tcp.json 由节点生成时是缩进 JSON，且 lateral.listen 会排在顶层 listen 之前；
# config_str 这种“任意行匹配”会先命中嵌套的 lateral.listen，导致就绪判定/对外
# 地址推导用错端口。读 tcp.json 的 listen 必须用本函数。
json_top_str() {
    [ -f "$1" ] || return 0
    sed -n "s/^\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$1" 2>/dev/null | head -1
}

port_of() { printf '%s' "${1##*:}"; }

# _port_busy 判断端口是否已被占用（有监听即视为占用）。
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

# _port_listening 判断端口是否已在监听（就绪判定用）。
_port_listening() { _port_busy "$1"; }

# public_ip 返回本机对外可达地址：优先默认路由源地址（多网卡/容器网桥下，
# hostname -I 的第一个地址经常不是外部客户端会访问的那个）。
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

# gen_psk 生成 32 字节随机数的小写 hex（64 字符）。优先 /dev/urandom + od。
gen_psk() {
    if [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
        od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
        return 0
    fi
    if [ -r /dev/urandom ] && command -v hexdump >/dev/null 2>&1; then
        hexdump -n 32 -v -e '1/1 "%02x"' /dev/urandom | tr -d ' \n'
        return 0
    fi
    return 1
}

# _valid_hex64 校验字符串是 64 位 hex。
_valid_hex64() {
    case "$1" in
        *[!0-9a-fA-F]*) return 1 ;;
    esac
    [ "${#1}" -eq 64 ]
}

# _check_addr 校验 value 里不含会破坏 JSON / sed 的字符，并且形如 host:port。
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

# render_tcp_config 生成数据面配置文件 tcp.json（0600，含 PSK）。
#
# 参数：<路径> <数据面监听> <PSK> <allow_from> <max_sessions>
#       <横向是否启用 true|false> <中继监听> <中继对外地址>
#       <go_bin> <beacon_src> <work_dir> <target_go_bin>
#
# 生成的 JSON 只是**初始值**：节点首启会按 tcp.json 补齐 lateral.route /
# lateral.node_secret 等本地材料并回写该文件（只改 lateral 段，其余键原样保留）。
render_tcp_config() {
    _path="$1"; _listen="$2"; _psk="$3"; _allow="$4"; _sessions="$5"
    _lat_enabled="$6"; _lat_listen="$7"; _lat_public="$8"
    _go_bin="$9"; _beacon_src="${10}"; _work_dir="${11}"; _target_go_bin="${12}"

    _valid_hex64 "$_psk" || { printf '错误：数据面 PSK 必须是 64 位 hex\n' >&2; return 1; }

    # allow_from：逗号/空白分隔 -> JSON 数组。
    _allow_json=""
    for _a in $(printf '%s' "$_allow" | tr ',' ' '); do
        _a_esc="$(json_escape "$_a")"
        _allow_json="${_allow_json}${_allow_json:+, }\"$_a_esc\""
    done

    _tmp="$_path.tmp.$$"
    {
        printf '{\n'
        printf '  "listen": "%s",\n' "$(json_escape "$_listen")"
        printf '  "psk": "%s",\n' "$(json_escape "$_psk")"
        printf '  "allow_from": [%s],\n' "$_allow_json"
        case "$_sessions" in
            ''|*[!0-9]*) : ;;
            *) if [ "$_sessions" -gt 0 ]; then printf '  "max_sessions": %s,\n' "$_sessions"; fi ;;
        esac
        printf '  "lateral": {\n'
        printf '    "enabled": %s,\n' "$_lat_enabled"
        printf '    "listen": "%s",\n' "$(json_escape "$_lat_listen")"
        printf '    "public_host": "%s",\n' "$(json_escape "$_lat_public")"
        printf '    "builder": {\n'
        printf '      "go_bin": "%s",\n' "$(json_escape "$_go_bin")"
        printf '      "beacon_src": "%s",\n' "$(json_escape "$_beacon_src")"
        printf '      "work_dir": "%s",\n' "$(json_escape "$_work_dir")"
        printf '      "target_go_bin": "%s"\n' "$(json_escape "$_target_go_bin")"
        printf '    }\n'
        printf '  }\n'
        printf '}\n'
    } > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; printf '错误：写入 %s 失败\n' "$_path" >&2; return 1; }
    chmod 600 "$_tmp" 2>/dev/null || true
    mv "$_tmp" "$_path" 2>/dev/null || { rm -f "$_tmp"; printf '错误：落盘 %s 失败\n' "$_path" >&2; return 1; }
    return 0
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

# 目标机不保证有 jq/python：用 sed 取清单字段。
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
    # 源码树预览的缺省值（与包内清单一致）。
    KIND="listener"
    NODE_NAME="${XT_NAME:-tcp-listener}"
    BINARY="xt-listener"
    VERSION="$(sed -n '1p' "$SCRIPT_DIR/../VERSION" 2>/dev/null | tr -d ' \t\r\n')"
    [ -n "$VERSION" ] || VERSION="dev"
fi
if [ "$KIND" != "listener" ]; then
    fail preflight "本安装包只用于 listener 节点（清单 kind=$KIND）"
fi
# 二进制文件名与所在子目录（清单里是包内相对路径，落盘后保持同样结构）。
BIN_FILE="$(basename "$BINARY")"
BIN_SUBDIR="$(dirname "$BINARY")"
if [ "$BIN_SUBDIR" = "." ]; then BIN_SUBDIR=""; fi

# 安装目录缺省按节点名隔离：同机装多个节点时天然不会互相覆盖。
if [ -z "$XT_INSTALL_DIR" ]; then
    XT_INSTALL_DIR="/opt/xuantong/${NODE_NAME:-tcp-listener}"
fi
INSTALL_DIR="$XT_INSTALL_DIR"
RESULT_FILE="$INSTALL_DIR/deploy-result.json"
LOG_DIR="$INSTALL_DIR/logs"
INSTALL_LOG="$LOG_DIR/install.log"
CONFIG_PATH="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/config.json"
TCP_CONFIG_PATH="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/tcp.json"
BIN_PATH="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/$BIN_FILE"
BIN_WORKDIR="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}"
UNIT_NAME="xuantong-${NODE_NAME:-tcp-listener}"

# 单元名会变成 /etc/systemd/system 下的文件名，字符集收紧。
case "$UNIT_NAME" in
    *[!A-Za-z0-9._-]*) fail preflight "节点名只能包含字母、数字、点、下划线与连字符：$NODE_NAME" ;;
esac

# 包内初始配置模板：打包产物里叫 config.json；仓库源码里叫 config.template.json。
CONFIG_TEMPLATE="$PACKAGE_ROOT/config.json"
[ -f "$CONFIG_TEMPLATE" ] || CONFIG_TEMPLATE="$PACKAGE_ROOT/config.template.json"
if [ ! -f "$CONFIG_TEMPLATE" ] && [ -n "$RENDER_ONLY" ] && [ -f "$SCRIPT_DIR/../config.example.json" ]; then
    # 在源码树（listener/tcp-listener/packaging）里预览时用仓库的示例配置。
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

    R_DATA_LISTEN="${XT_LISTEN_DATA:-$(config_str "$CONFIG_TEMPLATE" listen)}"
    [ -n "$R_DATA_LISTEN" ] || R_DATA_LISTEN="0.0.0.0:27901"
    R_PSK="$(gen_psk)" || { echo "错误：目标机没有可用的随机源（/dev/urandom）" >&2; exit 1; }
    R_LATERAL_LISTEN="${XT_LATERAL_LISTEN:-0.0.0.0:27902}"
    case "$XT_LATERAL_ENABLED" in
        1|true|yes) R_LATERAL_ENABLED=true ;;
        *) R_LATERAL_ENABLED=false ;;
    esac
    R_GO_BIN="$XT_BUILDER_GO_BIN"
    if [ -z "$R_GO_BIN" ]; then
        _rgo="$(command -v go 2>/dev/null || true)"
        if [ -n "$_rgo" ]; then
            _rgo="$(readlink -f "$_rgo" 2>/dev/null || printf '%s' "$_rgo")"
            if "$_rgo" version >/dev/null 2>&1; then R_GO_BIN="$_rgo"; fi
        fi
    fi
    R_BEACON_SRC="$XT_BUILDER_BEACON_SRC"
    if [ -z "$R_BEACON_SRC" ] && [ -f "$PACKAGE_ROOT/beacons/beacon-tcp/go.mod" ]; then
        R_BEACON_SRC="$PACKAGE_ROOT/beacons/beacon-tcp"
    fi
    R_WORK_DIR="$XT_BUILDER_WORK_DIR"
    if [ -z "$R_WORK_DIR" ] && [ -n "$R_BEACON_SRC" ]; then R_WORK_DIR="$RENDER_DIR/build"; fi
    R_TARGET_GO_BIN="$XT_BUILDER_TARGET_GO_BIN"

    cp "$CONFIG_TEMPLATE" "$RENDER_DIR/config.json"
    chmod 600 "$RENDER_DIR/config.json" 2>/dev/null || true
    render_tcp_config "$RENDER_DIR/tcp.json" "$R_DATA_LISTEN" "$R_PSK" \
        "$XT_ALLOW_FROM" "$XT_MAX_SESSIONS" "$R_LATERAL_ENABLED" \
        "$R_LATERAL_LISTEN" "$XT_LATERAL_PUBLIC_HOST" \
        "$R_GO_BIN" "$R_BEACON_SRC" "$R_WORK_DIR" "$R_TARGET_GO_BIN"
    sh "$INSTALL_SYSTEMD_SRC" --render-only "$RENDER_DIR/$BIN_FILE.service" \
        --unit "$UNIT_TEMPLATE_SRC" --name "$UNIT_NAME" --desc "Xuantong TCP Listener ($VERSION)" \
        --dir "$INSTALL_DIR" --bin "$BIN_PATH" --config "$CONFIG_PATH" \
        --log "$LOG_DIR/worker.log" >/dev/null
    printf '已渲染到 %s\n' "$RENDER_DIR"
    printf '  config.json（节点配置模板）\n  tcp.json（含随机 PSK，仅供预览）\n  %s（systemd 单元）\n' "$BIN_FILE.service"
    exit 0
fi

# ---------- 预检：系统、架构、目录、systemd、root ----------

[ "$(uname -s 2>/dev/null)" = "Linux" ] || fail preflight "目标机不是 Linux（当前 $(uname -s 2>/dev/null || echo 未知)）"

_m_arch="$(uname -m)"
case "$_m_arch" in
    x86_64|amd64) MACHINE_ARCH=amd64 ;;
    aarch64|arm64) MACHINE_ARCH=arm64 ;;
    armv7l|armv7) MACHINE_ARCH=arm ;;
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

# systemd 单元启用 PrivateTmp：/tmp 与 /var/tmp 在服务内不可见，装在这里必然
# 203/EXEC。必须在建目录之前拦截（否则失败会留下空目录），并给出可操作建议。
case "$INSTALL_DIR" in
    /tmp/*|/var/tmp/*)
        fail preflight "安装目录不能放在 /tmp 或 /var/tmp（systemd 单元启用 PrivateTmp，服务看不到该路径）：请改用 /opt 下的目录，例如 XT_INSTALL_DIR=/opt/xuantong/$NODE_NAME"
        ;;
esac

mkdir -p "$INSTALL_DIR" 2>/dev/null || fail preflight "无法创建安装目录 $INSTALL_DIR"
[ -w "$INSTALL_DIR" ] || fail preflight "安装目录不可写：$INSTALL_DIR"

# 磁盘空间预检：包体两倍余量；带 Go 工具链的包还要摊开约 300 MB。
_pkg_size=$(du -sk "$PACKAGE_ROOT" 2>/dev/null | awk '{print $1}')
[ -n "$_pkg_size" ] || _pkg_size=1024
_need_kb=$((_pkg_size * 2))
if [ -f "$PACKAGE_ROOT/tools/go.tar.gz" ]; then
    _need_kb=$((_need_kb + 1024 * 1024))
fi
_avail=$(df -Pk "$INSTALL_DIR" 2>/dev/null | tail -1 | awk '{print $4}')
if [ -n "$_avail" ] && [ "$_avail" -lt "$_need_kb" ]; then
    fail preflight "安装目录可用空间不足（需要约 $_need_kb KB，可用 ${_avail:-0} KB）"
fi

# systemd 是节点唯一的服务托管方式：没有 systemd 或不是 root 时明确失败，
# 不回退到自管进程或看护循环（自管循环按进程名匹配会误判、多实例会互相打架）。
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

# 停旧实例（升级路径）。必须在端口占用预检之前停：旧进程正占着同一批端口。
systemctl stop "$UNIT_NAME.service" >/dev/null 2>&1 || true
pkill -f "$INSTALL_DIR/" >/dev/null 2>&1 || true
sleep 1

# ---------- 解析监听地址 ----------

# gRPC：显式入参 > 既有配置 > 包内模板 > 内置缺省。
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

# 数据面：显式入参 > 既有 tcp.json > 既有 config.json > 包内模板 > 内置缺省。
if [ -n "$XT_LISTEN_DATA" ]; then
    DATA_LISTEN="$XT_LISTEN_DATA"
elif [ -f "$TCP_CONFIG_PATH" ]; then
    DATA_LISTEN="$(json_top_str "$TCP_CONFIG_PATH" listen)"
elif [ -f "$CONFIG_PATH" ]; then
    DATA_LISTEN="$(config_str "$CONFIG_PATH" listen)"
fi
if [ -z "$DATA_LISTEN" ] && [ -f "$CONFIG_TEMPLATE" ]; then
    DATA_LISTEN="$(config_str "$CONFIG_TEMPLATE" listen)"
fi
[ -n "$DATA_LISTEN" ] || DATA_LISTEN="0.0.0.0:27901"
_check_addr "$DATA_LISTEN" || fail preflight "数据面监听地址非法：$DATA_LISTEN（应形如 0.0.0.0:27901）"

DATA_PORT="$(port_of "$DATA_LISTEN")"
RPC_PORT="$(port_of "$RPC_LISTEN")"

# 端口占用预检：被占用时直接失败并给出可读原因，不留反复重启的僵尸服务。
_check_port_free() {
    _p="$1"; _what="$2"
    if _port_busy "$_p"; then
        fail preflight "目标机端口 $_p（$_what）已被占用：请换一个端口或先停掉占用它的服务"
    fi
}
_check_port_free "$RPC_PORT" "gRPC"
_check_port_free "$DATA_PORT" "数据面"

# 首次安装才校验横向中继端口（升级时沿用 tcp.json，端口已被旧服务占用属正常）。
TCP_FRESH=0
if [ ! -f "$TCP_CONFIG_PATH" ]; then
    TCP_FRESH=1
    case "$XT_LATERAL_ENABLED" in
        1|true|yes)
            _lat_listen="${XT_LATERAL_LISTEN:-0.0.0.0:27902}"
            _check_port_free "$(port_of "$_lat_listen")" "横向中继"
            ;;
    esac
fi

# ---------- 落盘素材 ----------

# 二进制（保留清单里的子目录结构）。
_copy_file "$PACKAGE_ROOT/$BINARY" "$BIN_PATH" 0755 "节点二进制"
[ -f "$BIN_PATH" ] || fail material "安装包内找不到二进制 $BINARY"
chmod 0755 "$BIN_PATH" 2>/dev/null || true
[ -x "$BIN_PATH" ] || fail material "二进制没有执行权限（无法在目标机执行）：$BIN_PATH"

# systemd 单元模板 + 单元安装器（单元内容由安装器在目标机渲染，不在脚本里拼装）。
_copy_file "$UNIT_TEMPLATE_SRC" "$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/$BIN_FILE.service" 0644 "systemd 单元模板"
_copy_file "$INSTALL_SYSTEMD_SRC" "$INSTALL_DIR/install-systemd.sh" 0755 "单元安装器"
# 安装脚本自留一份便于目标机运维复查。
_copy_file "$PACKAGE_ROOT/install.sh" "$INSTALL_DIR/install.sh" 0755 "安装脚本"
# 说明文件与数据面配置示例（便于现场查阅）。
_copy_file "$PACKAGE_ROOT/README.md" "$INSTALL_DIR/README.md" 0644 "说明文件"
_copy_file "$PACKAGE_ROOT/tcp.example.json" "$INSTALL_DIR/tcp.example.json" 0644 "数据面配置示例"

# 监听器节点可选素材：后门源码树与编译工具链（包内没有就跳过）。
if [ -d "$PACKAGE_ROOT/beacons" ]; then
    _copy_dir "$PACKAGE_ROOT/beacons" "$INSTALL_DIR/beacons" "后门源码树"
fi
if [ -d "$PACKAGE_ROOT/tools" ]; then
    _copy_dir "$PACKAGE_ROOT/tools" "$INSTALL_DIR/tools" "编译工具链"
fi

# 编译工具链：解包 go.tar.gz、补执行位、建缓存目录（systemd 单元没有 HOME，
# GOCACHE/GOPATH 必须显式落到安装目录并在单元里声明）。
TOOLCHAIN=""
if [ "$XT_SKIP_TOOLCHAIN" != "1" ] && [ -d "$INSTALL_DIR/tools" ]; then
    chmod 0755 "$INSTALL_DIR/tools/garble" "$INSTALL_DIR/tools/upx" "$INSTALL_DIR/tools/Mangle" 2>/dev/null || true
    if [ -f "$INSTALL_DIR/tools/go.tar.gz" ]; then
        _note "展开 Go 工具链：$INSTALL_DIR/tools/go"
        rm -rf "$INSTALL_DIR/tools/go"
        if tar -xzf "$INSTALL_DIR/tools/go.tar.gz" -C "$INSTALL_DIR/tools" >>"$INSTALL_LOG" 2>&1; then
            rm -f "$INSTALL_DIR/tools/go.tar.gz"
            chmod -R 0755 "$INSTALL_DIR/tools/go/bin" 2>/dev/null || true
        else
            _warn "解压 Go 工具链失败（$INSTALL_DIR/tools/go.tar.gz）：后门编译能力不可用"
        fi
    fi
    if [ -x "$INSTALL_DIR/tools/go/bin/go" ]; then
        mkdir -p "$INSTALL_DIR/tools/bin" "$INSTALL_DIR/tools/gocache" "$INSTALL_DIR/tools/gopath" 2>/dev/null || true
        ln -sf ../go/bin/go "$INSTALL_DIR/tools/bin/go" 2>/dev/null || true
        chmod 0700 "$INSTALL_DIR/tools/gocache" "$INSTALL_DIR/tools/gopath" 2>/dev/null || true
        if "$INSTALL_DIR/tools/go/bin/go" version >>"$INSTALL_LOG" 2>&1; then
            TOOLCHAIN="$INSTALL_DIR/tools"
            _note "Go 工具链就绪：$("$INSTALL_DIR/tools/go/bin/go" version 2>/dev/null | head -1)"
        else
            _warn "包内 Go 工具链在目标机无法执行（架构或运行库不兼容）：改用系统 Go 或镜像部署"
        fi
    fi
fi

# ---------- 配置文件 ----------

# 存量手工部署的配置名是 listener_sdk.json（SDK 的缺省文件名）：
# 先认领成 config.json，绝不能让 --init 生成一份空配置——那会丢掉接入密钥、
# 节点身份变更（master 里要重新录入密钥）。
LEGACY_SDK_CONFIG="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/listener_sdk.json"
if [ ! -f "$CONFIG_PATH" ] && [ -f "$LEGACY_SDK_CONFIG" ]; then
    cp "$LEGACY_SDK_CONFIG" "$CONFIG_PATH" 2>/dev/null || fail init "认领旧配置失败（检查 $LEGACY_SDK_CONFIG 是否可读）"
    chmod 0600 "$CONFIG_PATH" 2>/dev/null || true
    _note "已认领旧配置：$LEGACY_SDK_CONFIG → $CONFIG_PATH"
fi

# 包内 config.json 是**初始配置**：只在目标机完全没有既有配置时落盘，
# 升级时保留目标机上的配置（节点身份与接入密钥都不变）。
if [ -f "$CONFIG_TEMPLATE" ]; then
    _copy_file "$CONFIG_TEMPLATE" "$INSTALL_DIR/config.json.template" 0600 "配置模板副本"
    if [ ! -f "$CONFIG_PATH" ]; then
        _copy_file "$CONFIG_TEMPLATE" "$CONFIG_PATH" 0600 "初始配置"
        _note "已按包内 config.json 落盘初始配置：$CONFIG_PATH"
    fi
fi

# 数据面配置 tcp.json：首次安装时生成（随机 PSK）；升级时保留既有文件。
# PSK 是后门与本节点之间唯一的长期秘密，绝不打印。
if [ "$TCP_FRESH" = "1" ]; then
    _psk="$(gen_psk)" || fail init "目标机没有可用的随机源（/dev/urandom），无法生成数据面 PSK"
    _valid_hex64 "$_psk" || fail init "生成的 PSK 形状非法（应为 64 位 hex）"
    case "$XT_LATERAL_ENABLED" in
        1|true|yes) _lateral_enabled=true ;;
        *) _lateral_enabled=false ;;
    esac
    _lateral_listen="${XT_LATERAL_LISTEN:-0.0.0.0:27902}"
    _go_bin="$XT_BUILDER_GO_BIN"
    if [ -z "$_go_bin" ] && [ -n "$TOOLCHAIN" ]; then _go_bin="$TOOLCHAIN/go/bin/go"; fi
    if [ -z "$_go_bin" ]; then
        # 包内不带工具链时自动探测系统 Go：systemd 单元不继承登录 PATH，
        # 这里写进 tcp.json 的必须是解析软链后的绝对路径，否则编译能力装完即坏。
        _sys_go="$(command -v go 2>/dev/null || true)"
        if [ -n "$_sys_go" ]; then
            _cand_go="$(readlink -f "$_sys_go" 2>/dev/null || printf '%s' "$_sys_go")"
            if "$_cand_go" version >/dev/null 2>&1; then
                _go_bin="$_cand_go"
            else
                _warn "探测到的 go 不可执行（$_cand_go）：不写入 builder.go_bin，需要时用 XT_BUILDER_GO_BIN 指定"
            fi
        fi
    fi
    _beacon_src="$XT_BUILDER_BEACON_SRC"
    if [ -z "$_beacon_src" ] && [ -f "$INSTALL_DIR/beacons/beacon-tcp/go.mod" ]; then
        _beacon_src="$INSTALL_DIR/beacons/beacon-tcp"
    fi
    if [ -z "$_beacon_src" ] && [ -f "$INSTALL_DIR/beacons/go.mod" ]; then
        _beacon_src="$INSTALL_DIR/beacons"
    fi
    _work_dir="$XT_BUILDER_WORK_DIR"
    if [ -z "$_work_dir" ] && { [ -n "$_go_bin" ] || [ -n "$_beacon_src" ]; }; then
        _work_dir="$INSTALL_DIR/build"
    fi
    if [ -n "$_beacon_src" ] && [ -z "$_go_bin" ]; then
        _warn "未探测到 Go 工具链：载荷生成 / 注入 / 克隆暂不可用；安装后编辑 $TCP_CONFIG_PATH 的 lateral.builder.go_bin 并重启服务"
    fi
    _target_go_bin="$XT_BUILDER_TARGET_GO_BIN"
    if [ -z "$_target_go_bin" ] && [ -x "$INSTALL_DIR/tools/go1.20/bin/go" ]; then
        _target_go_bin="$INSTALL_DIR/tools/go1.20/bin/go"
    fi
    render_tcp_config "$TCP_CONFIG_PATH" "$DATA_LISTEN" "$_psk" \
        "$XT_ALLOW_FROM" "$XT_MAX_SESSIONS" "$_lateral_enabled" \
        "$_lateral_listen" "$XT_LATERAL_PUBLIC_HOST" \
        "$_go_bin" "$_beacon_src" "$_work_dir" "$_target_go_bin" \
        || fail init "写入数据面配置 $TCP_CONFIG_PATH 失败"
    _note "已生成数据面配置：$TCP_CONFIG_PATH（PSK 已随机生成，权限 0600）"
else
    _note "数据面配置已存在，保留不动：$TCP_CONFIG_PATH"
    if [ -n "$XT_LISTEN_DATA" ]; then
        _cur="$(json_top_str "$TCP_CONFIG_PATH" listen)"
        if [ "$_cur" != "$XT_LISTEN_DATA" ]; then
            _warn "tcp.json 已存在（listen=$_cur），未应用 XT_LISTEN_DATA=$XT_LISTEN_DATA；如需改端口请编辑该文件后重启服务"
        fi
    fi
    if [ -d "$INSTALL_DIR/tools" ] || [ -d "$INSTALL_DIR/beacons" ]; then
        _warn "包内编译素材已落盘，但 tcp.json 已存在未自动改 builder 配置；需要时按 README 填 lateral.builder.* 后重启"
    fi
fi

cd "$BIN_WORKDIR" || fail init "无法进入应用目录 $BIN_WORKDIR"

# ---------- 引导配置与接入密钥 ----------

# --init 是幂等引导：生成/补齐配置与 key.txt 后退出，不监听、不建库。
# 已有配置只补缺，key.txt 保持不变——升级不换身份。
run_init() {
    "./$BIN_FILE" --init --config "$CONFIG_PATH" "$@" >>"$INSTALL_LOG" 2>&1 \
        || fail init "初始化配置与接入密钥失败（详见 $INSTALL_LOG）"
}

set --
if [ -n "$XT_NAME" ]; then set -- "$@" --set "name=$XT_NAME"; fi
if [ -n "$XT_RPC_LISTEN" ]; then set -- "$@" --set "rpc_listen=$XT_RPC_LISTEN"; fi
if [ -n "$XT_RPC_ADDR" ]; then set -- "$@" --set "rpc_addr=$XT_RPC_ADDR"; fi
if [ "$TCP_FRESH" = "1" ] && [ -n "$XT_LISTEN_DATA" ]; then
    # 首次安装：把数据面监听同步进 SDK 配置（tcp.json 优先，此值仅作回落）。
    set -- "$@" --set "listen=$XT_LISTEN_DATA"
fi
run_init "$@"

# ---------- 对外地址 ----------

# public_addr 是「安装时才知道」的字段：包内模板留空，这里按目标机默认路由地址
# + 数据面端口推导。显式给值时不推导；已有非空值也不覆盖（升级不破坏手工配置）。
if [ "$XT_NO_AUTO_PUBLIC_ADDR" != "1" ] || [ -n "$XT_PUBLIC_ADDR" ]; then
    _cur_pub="$(config_str "$CONFIG_PATH" public_addr)"
    if [ -z "$_cur_pub" ]; then
        set --
        if [ -n "$XT_PUBLIC_ADDR" ]; then
            set -- "--set" "public_addr=$XT_PUBLIC_ADDR"
            _note "对外地址：public_addr=$XT_PUBLIC_ADDR"
        else
            _pub_ip="$(public_ip)"
            if [ -n "$_pub_ip" ]; then
                _data_port="$(port_of "$(json_top_str "$TCP_CONFIG_PATH" listen)")"
                [ -n "$_data_port" ] || _data_port="$DATA_PORT"
                set -- "--set" "public_addr=$_pub_ip:$_data_port"
                _note "对外地址：public_addr=$_pub_ip:$_data_port（自动推导）"
            else
                _warn "无法确定本机对外地址：public_addr 留空，请在 config.json 里手填后重启"
            fi
        fi
        if [ $# -gt 0 ]; then run_init "$@"; fi
    fi
fi

# 回读最终监听地址（--init 可能补齐/改写过）。
_final_rpc="$(config_str "$CONFIG_PATH" rpc_listen)"
[ -n "$_final_rpc" ] || _final_rpc="$RPC_LISTEN"
RPC_LISTEN="$_final_rpc"
RPC_PORT="$(port_of "$RPC_LISTEN")"
_final_data="$(json_top_str "$TCP_CONFIG_PATH" listen)"
[ -n "$_final_data" ] || _final_data="$DATA_LISTEN"
DATA_LISTEN="$_final_data"
DATA_PORT="$(port_of "$DATA_LISTEN")"

# ---------- 服务化 ----------

# 旧版本安装器在无 systemd 环境留下的看护脚本：留着会在单元之外再拉起一份进程。
rm -f "$INSTALL_DIR/monitor.sh" 2>/dev/null || true

UNIT_TEMPLATE="$INSTALL_DIR${BIN_SUBDIR:+/$BIN_SUBDIR}/$BIN_FILE.service"
[ -f "$UNIT_TEMPLATE" ] || fail service "安装目录里缺少 systemd 单元模板 $BIN_FILE.service"
[ -f "$INSTALL_DIR/install-systemd.sh" ] || fail service "安装目录里缺少单元安装器 install-systemd.sh"

SERVICE_MODE="systemd:$UNIT_NAME.service"
set -- --unit "$UNIT_TEMPLATE" --name "$UNIT_NAME" --desc "Xuantong TCP Listener ($VERSION)" \
    --dir "$BIN_WORKDIR" --bin "$BIN_PATH" --config "$CONFIG_PATH" \
    --log "$LOG_DIR/worker.log"
if [ -n "$TOOLCHAIN" ]; then
    set -- "$@" --toolchain "$TOOLCHAIN"
fi
if ! sh "$INSTALL_DIR/install-systemd.sh" "$@" >>"$INSTALL_LOG" 2>&1; then
    fail service "安装 systemd 单元 $UNIT_NAME.service 失败（详见 $INSTALL_LOG）"
fi
_note "已安装 systemd 单元：$UNIT_NAME.service（工作目录 $BIN_WORKDIR）"

# ---------- 就绪等待 ----------

# 就绪判定要「恰好 active」：systemd 在重启循环里的状态是 activating，
# 而 is-active 对 activating 也返回 0——只看退出码会把反复起不来的服务误判成就绪。
_wait_ready() {
    _n=0
    while [ "$_n" -lt 30 ]; do
        _st="$(systemctl is-active "$UNIT_NAME.service" 2>/dev/null || true)"
        if [ "$_st" = "active" ] && _port_listening "$RPC_PORT" && _port_listening "$DATA_PORT"; then
            sleep 2
            _st2="$(systemctl is-active "$UNIT_NAME.service" 2>/dev/null || true)"
            if [ "$_st2" = "active" ] && _port_listening "$RPC_PORT" && _port_listening "$DATA_PORT"; then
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
    fail service "服务启动后未就绪（gRPC=$RPC_LISTEN 数据面=$DATA_LISTEN；当前 $(systemctl is-active "$UNIT_NAME.service" 2>/dev/null || echo 未知)；日志尾部：${_tail:-无}）"
fi

# ---------- 回读接入密钥 ----------

# key.txt 与配置文件同目录（worker 的密钥规则）。
KEY_PATH="$BIN_WORKDIR/key.txt"
if [ -f "$KEY_PATH" ]; then
    ACCESS_KEY=$(tr -d ' \t\r\n' < "$KEY_PATH")
fi

# ---------- 完成 ----------

_note ""
_note "安装完成：$INSTALL_DIR"
_note "  gRPC 监听：$RPC_LISTEN（master 拨号用）"
_note "  数据面监听：$DATA_LISTEN（后门回连用）"
_note "  对外地址：$(config_str "$CONFIG_PATH" public_addr)"
_note "  systemd：$UNIT_NAME.service（systemctl status $UNIT_NAME.service）"
_note "  接入密钥：见 $KEY_PATH（16 位；不在此输出，在 master「节点管理 → 添加」里填写）"
_note "  部署日志：$INSTALL_LOG"

# 载荷生成能力（可选）：builder.go_bin / target_go_bin 指向的 Go 是否可用。
_b_go="$(config_str "$TCP_CONFIG_PATH" go_bin)"
_b_tgt="$(config_str "$TCP_CONFIG_PATH" target_go_bin)"
_b_state="不可用（未检测到 Go 工具链）：安装 Go 1.27+ 后编辑 $TCP_CONFIG_PATH 的 lateral.builder.go_bin 并重启，或用 XT_BUILDER_GO_BIN 重装"
if [ -n "$_b_go" ] && [ -x "$_b_go" ]; then
    _b_state="可用（go_bin=$_b_go）"
    if [ -n "$_b_tgt" ] && [ -x "$_b_tgt" ]; then
        _b_state="$_b_state；Win7 兼容工具链=$_b_tgt"
    else
        _b_state="$_b_state；Win7 兼容工具链未配置（Windows 7 载荷需 go 1.20，可用 XT_BUILDER_TARGET_GO_BIN 指定）"
    fi
fi

_note ""
_note "下一步："
_note "  1) master 控制台「节点管理 → 添加节点」：IP 填本机可达地址，gRPC 端口 $RPC_PORT，接入密钥见 $KEY_PATH"
_note "  2) 防火墙/安全组按需放行：gRPC $RPC_PORT（master 访问）、数据面 $DATA_PORT（被控端访问）"
_note "  3) 载荷生成能力：$_b_state"
_note "  4) 升级：重新执行 sudo sh ./install.sh（幂等，保留配置/密钥/台账）"
_note "  5) 卸载：sudo sh ./uninstall.sh（保留数据）；彻底删除：sudo sh ./uninstall.sh --purge"
_note ""
succeed
