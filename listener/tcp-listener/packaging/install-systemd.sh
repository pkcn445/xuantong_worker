#!/bin/sh
# 玄同节点服务化：把交付包内的 systemd 单元模板渲染并安装成系统服务。
#
# 用法：
#   sudo ./install-systemd.sh [选项]
#
# 选项：
#   --unit <模板路径>    单元模板（缺省：脚本同目录里唯一的 xuantong-*.service）
#   --name <单元名>      安装后的单元名，不含 .service（缺省取模板文件名）
#   --desc <描述>        Description= 的后半段（缺省取单元名）
#   --dir <安装目录>     节点运行目录，也是 WorkingDirectory=（缺省：脚本所在目录）
#   --bin <二进制路径>   缺省 <安装目录>/<单元名去掉 .service>
#   --config <配置路径>  缺省 <安装目录>/config.json
#   --log <日志文件>     缺省 <安装目录>/logs/<单元名>.log
#   --toolchain <目录>   编译工具链目录；给出时补 GOROOT/GOPATH/GOCACHE/PATH
#   --user <用户>        运行身份（缺省 root，即单元里不写 User=）
#   --no-start           只安装不启动
#   --render-only <路径> 只渲染单元到该路径并退出，不碰 systemd（预览用）
#   --help
#
# systemd 是玄同节点唯一的服务托管方式：目标机没有 systemd、或安装身份不是
# root 时一律报错退出，不再回退到自管进程或看护循环。
#
# 本脚本随每个节点交付包分发（包内 install-systemd.sh），目标机上由它渲染出
# /etc/systemd/system/<单元名>.service 并启用服务。幂等：重复执行只覆盖单元
# 并重启服务，不重建配置、接入密钥或数据。
set -eu
LC_ALL=C
export LC_ALL

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

UNIT_TEMPLATE=""
UNIT_NAME=""
UNIT_DESC=""
INSTALL_DIR=""
BIN_PATH=""
CONFIG_PATH=""
LOG_FILE=""
TOOLCHAIN=""
RUN_USER=""
START_IT=1
RENDER_ONLY=""

fail() {
    echo "install-systemd: $*" >&2
    exit 1
}

usage() {
    # 打印文件头部的用法注释（到第一行非注释为止）。
    sed -n '2,/^[^#]/p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --unit)      UNIT_TEMPLATE="${2:-}"; shift 2 ;;
        --name)      UNIT_NAME="${2:-}"; shift 2 ;;
        --desc)      UNIT_DESC="${2:-}"; shift 2 ;;
        --dir)       INSTALL_DIR="${2:-}"; shift 2 ;;
        --bin)       BIN_PATH="${2:-}"; shift 2 ;;
        --config)    CONFIG_PATH="${2:-}"; shift 2 ;;
        --log)       LOG_FILE="${2:-}"; shift 2 ;;
        --toolchain) TOOLCHAIN="${2:-}"; shift 2 ;;
        --user)      RUN_USER="${2:-}"; shift 2 ;;
        --no-start)  START_IT=0; shift ;;
        --render-only) RENDER_ONLY="${2:-}"; shift 2 ;;
        -h|--help)   usage; exit 0 ;;
        *)           fail "未知参数：$1（用 --help 查看用法）" ;;
    esac
done

# ---------- 定位模板与路径 ----------

if [ -z "$UNIT_TEMPLATE" ]; then
    _found=""
    for _f in "$SCRIPT_DIR"/xuantong-*.service; do
        if [ -f "$_f" ]; then
            if [ -n "$_found" ]; then
                fail "$SCRIPT_DIR 下有多个单元模板，请用 --unit 指定：$(basename "$_f")"
            fi
            _found="$_f"
        fi
    done
    [ -n "$_found" ] || fail "$SCRIPT_DIR 下找不到单元模板（xuantong-*.service）"
    UNIT_TEMPLATE="$_found"
fi
[ -f "$UNIT_TEMPLATE" ] || fail "单元模板不存在：$UNIT_TEMPLATE"

BASE="$(basename "$UNIT_TEMPLATE" .service)"
[ -n "$UNIT_NAME" ] || UNIT_NAME="$BASE"
# 单元名会变成 /etc/systemd/system 下的文件名，字符集收紧一下。
case "$UNIT_NAME" in
    *[!A-Za-z0-9._-]*) fail "单元名只允许字母、数字、点、下划线与连字符：$UNIT_NAME" ;;
esac
# 描述默认取单元名去掉产品前缀（"xuantong-master" → "master"），免得 Description
# 变成 "Xuantong xuantong-master"。
[ -n "$UNIT_DESC" ] || UNIT_DESC="${UNIT_NAME#xuantong-}"
[ -n "$INSTALL_DIR" ] || INSTALL_DIR="$SCRIPT_DIR"
[ -n "$BIN_PATH" ] || BIN_PATH="$INSTALL_DIR/$BASE"
[ -n "$CONFIG_PATH" ] || CONFIG_PATH="$INSTALL_DIR/config.json"
[ -n "$LOG_FILE" ] || LOG_FILE="$INSTALL_DIR/logs/$UNIT_NAME.log"

if [ -z "$RENDER_ONLY" ]; then
    [ -x "$BIN_PATH" ] || fail "找不到可执行的节点二进制：$BIN_PATH"
fi

# ---------- 渲染取值 ----------

# 离线引导只对带 @EXECPRE@ 占位符的模板生效：master 不自建配置，需要先跑一次
# 幂等的 --init；worker 首启自建配置，且引导会把 16 位接入密钥打进 stdout——
# 经单元落进日志文件即等于泄露，所以 worker 的单元一律没有这一行。
EXEC_PRE=""
if grep -q '@EXECPRE@' "$UNIT_TEMPLATE"; then
    EXEC_PRE="ExecStartPre=$BIN_PATH --init -c $CONFIG_PATH"
fi

USER_LINE=""
GROUP_LINE=""
if [ -n "$RUN_USER" ]; then
    USER_LINE="User=$RUN_USER"
    GROUP_LINE="Group=$RUN_USER"
fi

ENV_LINE=""
if [ -n "$TOOLCHAIN" ]; then
    # systemd 单元没有 HOME，go build 会以「GOCACHE is not defined」直接失败；
    # garble 又从 PATH 里找 go。四项必须显式给。
    ENV_LINE="Environment=\"GOROOT=$TOOLCHAIN/go\" \"GOPATH=$TOOLCHAIN/gopath\" \"GOCACHE=$TOOLCHAIN/gocache\" \"PATH=$TOOLCHAIN/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\""
fi

# render_unit 把模板逐行渲染成目标单元。
#
# 逐行替换用 POSIX 的 ${var%%pat} / ${var#*pat} 切分，不用 sed（替换串里的 & 与
# \ 有转义规则）也不用 awk（多行 gsub 在 gawk/mawk/busybox 上行为不一致）。
#
# 三条约定：
#   - 注释行（# 或 ; 开头）原样保留——模板顶部的注释是在讲占位符本身，
#     不能被替换成具体路径；
#   - 整行占位符（@EXECPRE@/@USER@/@GROUP@/@ENV@）的值为空时整行删掉；
#   - 行内的值占位符（@DESC@/@WORKDIR@/@EXECSTART@/@LOG@）就地替换，空行保留。
render_unit() {
    _tpl="$1"
    _out="$2"
    {
        while IFS= read -r _line || [ -n "$_line" ]; do
            case "$_line" in
                '#'*|';'*)
                    printf '%s\n' "$_line"
                    continue
                    ;;
                '@EXECPRE@')
                    if [ -n "$EXEC_PRE" ]; then printf '%s\n' "$EXEC_PRE"; fi
                    continue
                    ;;
                '@USER@')
                    if [ -n "$USER_LINE" ]; then printf '%s\n' "$USER_LINE"; fi
                    continue
                    ;;
                '@GROUP@')
                    if [ -n "$GROUP_LINE" ]; then printf '%s\n' "$GROUP_LINE"; fi
                    continue
                    ;;
                '@ENV@')
                    if [ -n "$ENV_LINE" ]; then printf '%s\n' "$ENV_LINE"; fi
                    continue
                    ;;
                *'@DESC@'*)
                    _line="${_line%%@DESC@*}$UNIT_DESC${_line#*@DESC@}" ;;
                *'@WORKDIR@'*)
                    _line="${_line%%@WORKDIR@*}$INSTALL_DIR${_line#*@WORKDIR@}" ;;
                *'@EXECSTART@'*)
                    _line="${_line%%@EXECSTART@*}$BIN_PATH -c $CONFIG_PATH${_line#*@EXECSTART@}" ;;
                *'@LOG@'*)
                    _line="${_line%%@LOG@*}append:$LOG_FILE${_line#*@LOG@}" ;;
            esac
            printf '%s\n' "$_line"
        done < "$_tpl"
    } > "$_out"
}

# ---------- 渲染预览 ----------

if [ -n "$RENDER_ONLY" ]; then
    render_unit "$UNIT_TEMPLATE" "$RENDER_ONLY"
    cat "$RENDER_ONLY"
    exit 0
fi

# ---------- 前置校验 ----------

if [ "$(id -u)" != "0" ]; then
    fail "需要 root：安装 systemd 单元要写 /etc/systemd/system。请以 root 重新运行。"
fi
if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
    fail "目标机没有 systemd：玄同节点的服务托管只有 systemd 一条路径，不提供自管进程回退。"
fi

# ---------- 安装 ----------

UNIT_PATH="/etc/systemd/system/$UNIT_NAME.service"
mkdir -p "$(dirname "$LOG_FILE")"

TMP_UNIT="$UNIT_PATH.xt-tmp"
render_unit "$UNIT_TEMPLATE" "$TMP_UNIT"
mv "$TMP_UNIT" "$UNIT_PATH"
chmod 0644 "$UNIT_PATH"

systemctl daemon-reload >/dev/null 2>&1 || fail "systemd daemon-reload 失败"
systemctl enable "$UNIT_NAME.service" >/dev/null 2>&1 || true

if [ "$START_IT" = "1" ]; then
    systemctl restart "$UNIT_NAME.service" >/dev/null 2>&1 || fail "启动系统单元 $UNIT_NAME.service 失败"

    # 就绪判定不能只看 systemctl 的退出码：服务在重启循环里的状态是 activating，
    # 而 is-active 对 activating 也返回 0——只看退出码会把反复起不来的服务误判
    # 成已就绪。这里比对输出文本。
    _n=0
    while [ "$_n" -lt 30 ]; do
        _st="$(systemctl is-active "$UNIT_NAME.service" 2>/dev/null || true)"
        if [ "$_st" = "active" ]; then
            break
        fi
        _n=$((_n + 1))
        sleep 1
    done
    if [ "$_st" != "active" ]; then
        fail "单元 $UNIT_NAME.service 未进入 active 状态（当前：${_st:-未知}），见 journalctl -u $UNIT_NAME.service"
    fi
fi

cat <<EOF

  单元：$UNIT_PATH
  运行目录：$INSTALL_DIR
  配置文件：$CONFIG_PATH
  日志：$LOG_FILE
  状态：systemctl status $UNIT_NAME.service

EOF
