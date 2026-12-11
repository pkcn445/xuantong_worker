package tcpproto

import (
	"fmt"
	"strconv"
	"strings"
)

// 任务类型码。
//
// 事实来源是 xuantong/sdk/beaconsdk 的 TaskType 常量（内容格式见
// sdk/spec/beacon-development.md §3）。本模块只携带这几个常量与解析器，供
// beacon 侧执行任务、监听器侧生成脱敏摘要——**协议层不维护「支持类型」白名单**：
// 未知类型原样送达，由后门回报「不支持该功能」。
const (
	TaskExit          = "0x001"
	TaskSetSleep      = "0x002"
	TaskCommand       = "0xA1"
	TaskProcessList   = "0xA2"
	TaskProcessClone  = "0xA3"
	TaskDirList       = "0xA4"
	TaskFileUpload    = "0xA5"
	TaskFileDownload  = "0xA6"
	TaskFileDelete    = "0xA7"
	TaskPluginLoad    = "0xA8"
	TaskCompress      = "0xA9"
	TaskProcessKill   = "0xAA"
	TaskPluginControl = "0xAB"
	TaskRename        = "0xB0"
	TaskMkdir         = "0xB1"
	TaskExecFile      = "0xB2"
	TaskTerminal      = "0xB3"
	TaskProcessInject = "0xB4"
	TaskPortForward   = "0xB5"
	TaskRelayLink     = "0xB6"
	TaskRelayUnlink   = "0xB7"
	TaskLateralExec   = "0xB8"
	TaskTokenOps      = "0xB9"
)

// UnsupportedNotice 是未实现 / 未声明任务类型的统一回报文案（与内置后门逐字一致）。
const UnsupportedNotice = "不支持该功能"

// LostResultNotice 是结果待发队列溢出时、为被丢弃结果补发的丢失回执正文
// （与 beaconsdk.LostResultNotice 逐字一致）。
const LostResultNotice = "结果丢失：本地结果队列已满，该任务的结果未能上报"

// NormalizeType 把任务类型码归一成规范形式（前缀固定「0x」、十六进制段大写），
// 便于比较——后门可能收到 "0xa1" 或 "0XA1" 这类写法。
func NormalizeType(t string) string {
	s := strings.TrimSpace(t)
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return "0x" + strings.ToUpper(s[2:])
	}
	return strings.ToUpper(s)
}

// Deliver 是 0xA5 投递文件的内容：地址|凭据|落地名|目标目录。
type Deliver struct {
	Server     string
	Credential string
	Filename   string
	TargetDir  string
}

// ParseDeliver 解析 0xA5 内容（四段，第 4 段保留剩余全部）。
func ParseDeliver(content string) (Deliver, error) {
	parts := strings.SplitN(content, "|", 4)
	if len(parts) < 4 {
		return Deliver{}, segError(TaskFileUpload, 4, len(parts))
	}
	return Deliver{Server: parts[0], Credential: parts[1], Filename: parts[2], TargetDir: parts[3]}, nil
}

// Exfil 是 0xA6 回传文件的内容：地址|凭据|目标文件路径。
type Exfil struct {
	Server     string
	Credential string
	TargetPath string
}

// ParseExfil 解析 0xA6 内容（三段）。
func ParseExfil(content string) (Exfil, error) {
	parts := strings.SplitN(content, "|", 3)
	if len(parts) < 3 {
		return Exfil{}, segError(TaskFileDownload, 3, len(parts))
	}
	return Exfil{Server: parts[0], Credential: parts[1], TargetPath: parts[2]}, nil
}

// PluginLoad 是 0xA8 加载插件的内容：地址|凭据|文件类型|执行方式|参数。
type PluginLoad struct {
	Server     string
	Credential string
	FileType   string
	ExecMode   string
	Params     string
}

// ParsePluginLoad 解析 0xA8 内容（五段，参数段保留管道符）。
func ParsePluginLoad(content string) (PluginLoad, error) {
	parts := strings.SplitN(content, "|", 5)
	if len(parts) < 5 {
		return PluginLoad{}, segError(TaskPluginLoad, 5, len(parts))
	}
	return PluginLoad{Server: parts[0], Credential: parts[1], FileType: parts[2], ExecMode: parts[3], Params: parts[4]}, nil
}

// PayloadFetch 是 0xA3 / 0xB4 的同构内容：地址|路由|凭据|PID|sha256。
type PayloadFetch struct {
	Server     string
	Route      string
	Credential string
	PID        string
	SHA256     string
}

// ParsePayloadFetch 解析 0xA3 / 0xB4 内容（五段）。
func ParsePayloadFetch(content string) (PayloadFetch, error) {
	parts := strings.SplitN(content, "|", 5)
	if len(parts) < 5 {
		return PayloadFetch{}, fmt.Errorf("%s/%s 任务内容段数不足：期望 5 段，实际 %d 段", TaskProcessClone, TaskProcessInject, len(parts))
	}
	return PayloadFetch{Server: parts[0], Route: parts[1], Credential: parts[2], PID: parts[3], SHA256: parts[4]}, nil
}

// PIDInt 返回 PID 字段的数值形式。
func (p PayloadFetch) PIDInt() (int, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(p.PID))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("PID 非法：%q", p.PID)
	}
	return pid, nil
}

// ExecFile 是 0xB2 执行程序的内容：路径|参数。
type ExecFile struct {
	Path string
	Args string
}

// ParseExecFile 解析 0xB2 内容（两段）。
func ParseExecFile(content string) (ExecFile, error) {
	parts := strings.SplitN(content, "|", 2)
	if len(parts) < 2 {
		return ExecFile{}, segError(TaskExecFile, 2, len(parts))
	}
	return ExecFile{Path: parts[0], Args: parts[1]}, nil
}

// Compress 是 0xA9 压缩的内容：路径,新名（逗号分隔）。
type Compress struct {
	Path    string
	NewName string
}

// ParseCompress 解析 0xA9 内容。
func ParseCompress(content string) (Compress, error) {
	parts := strings.SplitN(content, ",", 2)
	if len(parts) < 2 {
		return Compress{}, segError(TaskCompress, 2, len(parts))
	}
	return Compress{Path: parts[0], NewName: parts[1]}, nil
}

// Rename 是 0xB0 重命名的内容：路径,新路径（逗号分隔）。
type Rename struct {
	Path    string
	NewPath string
}

// ParseRename 解析 0xB0 内容。
func ParseRename(content string) (Rename, error) {
	parts := strings.SplitN(content, ",", 2)
	if len(parts) < 2 {
		return Rename{}, segError(TaskRename, 2, len(parts))
	}
	return Rename{Path: parts[0], NewPath: parts[1]}, nil
}

// SleepSeconds 解析 0x002 内容（新的基础 sleep 秒数，最小 1 秒）。
func SleepSeconds(content string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(content))
	if err != nil || v < 1 {
		return 0, fmt.Errorf("0x002 心跳秒数非法：%q", content)
	}
	return v, nil
}

// PID 解析 0xAA 内容（十进制 PID）。
func PID(content string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(content))
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("PID 非法：%q", content)
	}
	return v, nil
}

// PluginControl 是 0xAB 插件治理的内容：list / kill|<编号>。
type PluginControl struct {
	Action string
	Plugin uint32
}

// PluginControl 的子动作。
const (
	PluginControlList = "list"
	PluginControlKill = "kill"
)

// ParsePluginControl 解析 0xAB 内容。
func ParsePluginControl(content string) (PluginControl, error) {
	parts := strings.Split(content, "|")
	if len(parts) == 0 || parts[0] == "" {
		return PluginControl{}, fmt.Errorf("0xAB 任务内容非法：缺少子动作")
	}
	c := PluginControl{Action: parts[0]}
	switch c.Action {
	case PluginControlList:
		if len(parts) != 1 {
			return PluginControl{}, fmt.Errorf("0xAB list 不接受子参数：%q", content)
		}
	case PluginControlKill:
		if len(parts) != 2 {
			return PluginControl{}, fmt.Errorf("0xAB kill 需要插件编号：%q", content)
		}
		id, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
		if err != nil || id == 0 {
			return PluginControl{}, fmt.Errorf("0xAB 插件编号非法：%q", parts[1])
		}
		c.Plugin = uint32(id)
	default:
		return PluginControl{}, fmt.Errorf("0xAB 未知子动作 %q", c.Action)
	}
	return c, nil
}

// TaskPath 返回「内容本身就是路径」的任务类型的路径参数（0xA4 / 0xA7 / 0xB1）。
//
// 这三个任务的内容就是单个路径，不做任何转义处理；空路径在 beacon 侧按错误回报。
func TaskPath(content string) (string, error) {
	path := strings.TrimSpace(content)
	if path == "" {
		return "", fmt.Errorf("任务内容是空路径")
	}
	return path, nil
}

// segError 构造「段数不足」的统一错误。
func segError(taskType string, want, got int) error {
	return fmt.Errorf("%s 任务内容段数不足：期望 %d 段，实际 %d 段", taskType, want, got)
}
