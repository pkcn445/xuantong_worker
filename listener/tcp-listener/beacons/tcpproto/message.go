package tcpproto

import (
	"encoding/json"
	"fmt"
	"sort"
)

// 结果状态码。
const (
	// StatusOK 表示任务执行完成（成功与否体现在正文里）。
	StatusOK uint8 = 0
	// StatusError 表示任务执行时发生框架级错误（正文是原因）。
	StatusError uint8 = 1
	// StatusUnsupported 表示后门不认识该任务类型（正文为 "不支持该功能"）。
	StatusUnsupported uint8 = 2
)

// 带外上报的扩展键。
const (
	// ExtraProcess 携带 0xA2 的进程快照 JSON（ProcListV2 原文）。
	ExtraProcess = "proc"
	// ExtraDir 携带 0xA4 的目录清单 JSON（DirListing）。
	ExtraDir = "dir"
)

// Task 是监听器派发的一条任务。
//
// 编码：id(16) | type(16) | token(8) | content(32)。content 是不透明字节串：
// 监听器不解析、不改写，后门按 type 自行解释。
type Task struct {
	// ID 是监听器生成的稳定任务标识（UUID 形态）。
	ID string
	// Type 是任务类型码（如 "0xA1"）。
	Type string
	// Token 是结果回写令牌：后门必须原样回带。
	Token int64
	// Content 是任务内容原文。
	Content []byte
}

// Encode 编码任务。
func (t Task) Encode() ([]byte, error) {
	var w writer
	if err := w.str16([]byte(t.ID)); err != nil {
		return nil, err
	}
	if err := w.str16([]byte(t.Type)); err != nil {
		return nil, err
	}
	w.u64(uint64(t.Token))
	if err := w.blob32(t.Content); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeTask 解析任务。
func DecodeTask(b []byte) (Task, error) {
	r := newReader(b)
	id, err := r.bytes16()
	if err != nil {
		return Task{}, err
	}
	typ, err := r.bytes16()
	if err != nil {
		return Task{}, err
	}
	token, err := r.u64()
	if err != nil {
		return Task{}, err
	}
	content, err := r.blob32()
	if err != nil {
		return Task{}, err
	}
	if r.remaining() != 0 {
		return Task{}, fmt.Errorf("任务报文存在多余字节：%d", r.remaining())
	}
	return Task{ID: string(id), Type: string(typ), Token: int64(token), Content: content}, nil
}

// Poll 是后门领取任务的请求。
//
// 编码：beacon_id(8) | sleep(2)。beacon_id 让监听器能在会话表里二次核对；
// sleep 让监听器按后门自报的心跳间隔推导在线窗口。
type Poll struct {
	BeaconID string
	Sleep    uint16
}

// Encode 编码 POLL。
func (p Poll) Encode() ([]byte, error) {
	var w writer
	if err := w.str8([]byte(p.BeaconID)); err != nil {
		return nil, err
	}
	w.u16(p.Sleep)
	return w.Bytes(), nil
}

// DecodePoll 解析 POLL。
func DecodePoll(b []byte) (Poll, error) {
	r := newReader(b)
	id, err := r.bytes8()
	if err != nil {
		return Poll{}, err
	}
	sleep, err := r.u16()
	if err != nil {
		return Poll{}, err
	}
	if r.remaining() != 0 {
		return Poll{}, fmt.Errorf("POLL 报文存在多余字节：%d", r.remaining())
	}
	return Poll{BeaconID: string(id), Sleep: sleep}, nil
}

// PollAck 是任务应答：flag(1) + 可选任务体。
const (
	pollFlagNone uint8 = 0
	pollFlagTask uint8 = 1
)

// PollAck 是 POLL 的应答。
type PollAck struct {
	// Task 为 nil 表示当前没有待派发任务。
	Task *Task
}

// Encode 编码应答。
func (a PollAck) Encode() ([]byte, error) {
	var w writer
	if a.Task == nil {
		w.u8(pollFlagNone)
		return w.Bytes(), nil
	}
	w.u8(pollFlagTask)
	body, err := a.Task.Encode()
	if err != nil {
		return nil, err
	}
	if err := w.blob32(body); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodePollAck 解析应答。
func DecodePollAck(b []byte) (PollAck, error) {
	r := newReader(b)
	flag, err := r.u8()
	if err != nil {
		return PollAck{}, err
	}
	switch flag {
	case pollFlagNone:
		if r.remaining() != 0 {
			return PollAck{}, fmt.Errorf("空应答存在多余字节：%d", r.remaining())
		}
		return PollAck{}, nil
	case pollFlagTask:
		body, err := r.blob32()
		if err != nil {
			return PollAck{}, err
		}
		t, err := DecodeTask(body)
		if err != nil {
			return PollAck{}, err
		}
		if r.remaining() != 0 {
			return PollAck{}, fmt.Errorf("任务应答存在多余字节：%d", r.remaining())
		}
		return PollAck{Task: &t}, nil
	}
	return PollAck{}, fmt.Errorf("未知任务标志：%d", flag)
}

// Result 是任务结果回报。
//
// 编码：task_id(16) | token(8) | status(1) | output(32) | sleep(2) | extras。
// extras 是可选带外数据（进程快照、目录清单），按 key 字典序编码，保证同一输入
// 编码结果唯一。
type Result struct {
	TaskID string
	Token  int64
	Status uint8
	// Output 是任务输出正文（命令 stdout/stderr、错误原因等）。
	Output []byte
	// Sleep 是后门当前的基础心跳秒数（0 表示未变化）。
	Sleep uint16
	// Extras 是带外数据（如 ExtraProcess / ExtraDir）。
	Extras map[string][]byte
}

// Encode 编码结果。
//
// 编码后必须**整体**不超过 MaxPayload：帧层（Seal）只保证单帧不超限，
// 超限时它会报错而不是截断——那会让结果整条丢失、任务永远停在「执行中」。
// 因此总量校验放在这里，让调用方能在编码阶段就拿到明确错误并自行裁剪
// （见 FitToBudget）。
func (r Result) Encode() ([]byte, error) {
	var w writer
	if err := w.str16([]byte(r.TaskID)); err != nil {
		return nil, err
	}
	w.u64(uint64(r.Token))
	w.u8(r.Status)
	if err := w.blob32(r.Output); err != nil {
		return nil, err
	}
	w.u16(r.Sleep)
	if len(r.Extras) > 255 {
		return nil, fmt.Errorf("扩展字段过多：%d", len(r.Extras))
	}
	w.u8(uint8(len(r.Extras)))
	keys := make([]string, 0, len(r.Extras))
	for k := range r.Extras {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := w.str8([]byte(k)); err != nil {
			return nil, err
		}
		if err := w.blob32(r.Extras[k]); err != nil {
			return nil, err
		}
	}
	body := w.Bytes()
	if len(body) > MaxPayload {
		return nil, fmt.Errorf("结果超出单帧上限：%d 字节（上限 %d）", len(body), MaxPayload)
	}
	return body, nil
}

// FitToBudget 裁剪结果，使 Encode 能成功：先按比例缩带外数据（进程/目录快照），
// 再缩正文，两者都加尾标说明被截断。
//
// 调用方在回报结果前调用它，保证「结果总能上报」——一条报不出去的结果
// 会让任务永远停在「执行中」并永久占用队列槽位。
//
// 裁剪顺序按「可再生性」排：带外快照（进程表、目录清单）随时可以重新采集，
// 正文是操作员真正要看的东西，所以正文最后才动。
func (r *Result) FitToBudget() {
	const budget = MaxPayload
	// 正文最多占一半：正文是操作员真正要看的东西，带外快照可以再取。
	r.Output = truncateBytes(r.Output, budget/2, "\n…（输出超长，已截断）")

	// 带外数据共享另一半，按原始长度比例缩放。
	total := 0
	for _, v := range r.Extras {
		total += len(v)
	}
	share := budget / 2
	if total > share {
		for k, v := range r.Extras {
			n := share * len(v) / total
			r.Extras[k] = truncateBytes(v, n, "…（已截断）")
		}
	}

	// 尾标、键名与多份带外数据的叠加仍可能顶过上限：每轮砍掉当前最大的
	// 贡献者的一半，直到能编码。
	for i := 0; i < 64; i++ {
		if _, err := r.Encode(); err == nil {
			return
		}
		if len(r.Output) >= biggestLen(r) {
			r.Output = truncateBytes(r.Output, len(r.Output)/2, "\n…（结果超长，已截断）")
			continue
		}
		k, n := biggestExtra(r)
		if n == 0 {
			return
		}
		r.Extras[k] = truncateBytes(r.Extras[k], n/2, "…（已截断）")
	}
}

// biggestLen 返回正文与带外数据中的最大长度。
func biggestLen(r *Result) int {
	best := len(r.Output)
	for _, v := range r.Extras {
		if len(v) > best {
			best = len(v)
		}
	}
	return best
}

// biggestExtra 返回最长的一份带外数据（键与长度）。
func biggestExtra(r *Result) (string, int) {
	key, best := "", 0
	for k, v := range r.Extras {
		if len(v) > best {
			key, best = k, len(v)
		}
	}
	return key, best
}

// truncateBytes 把 b 裁到至多 limit 字节（**含尾标**），不改动原底层数组。
func truncateBytes(b []byte, limit int, tail string) []byte {
	if limit <= 0 {
		return nil
	}
	if len(b) <= limit {
		return b
	}
	if limit <= len(tail) {
		return []byte(tail[:limit])
	}
	out := make([]byte, 0, limit)
	out = append(out, b[:limit-len(tail)]...)
	return append(out, tail...)
}

// DecodeResult 解析结果。
func DecodeResult(b []byte) (Result, error) {
	r := newReader(b)
	id, err := r.bytes16()
	if err != nil {
		return Result{}, err
	}
	token, err := r.u64()
	if err != nil {
		return Result{}, err
	}
	status, err := r.u8()
	if err != nil {
		return Result{}, err
	}
	if status > StatusUnsupported {
		return Result{}, fmt.Errorf("未知结果状态：%d", status)
	}
	out, err := r.blob32()
	if err != nil {
		return Result{}, err
	}
	sleep, err := r.u16()
	if err != nil {
		return Result{}, err
	}
	count, err := r.u8()
	if err != nil {
		return Result{}, err
	}
	var extras map[string][]byte
	for i := 0; i < int(count); i++ {
		k, err := r.bytes8()
		if err != nil {
			return Result{}, err
		}
		v, err := r.blob32()
		if err != nil {
			return Result{}, err
		}
		if extras == nil {
			extras = make(map[string][]byte, count)
		}
		extras[string(k)] = v
	}
	if r.remaining() != 0 {
		return Result{}, fmt.Errorf("结果报文存在多余字节：%d", r.remaining())
	}
	// 输出原样拷贝一份：底层切片来自帧缓冲，调用方可能长期持有。
	return Result{
		TaskID: string(id), Token: int64(token), Status: status,
		Output: append([]byte(nil), out...), Sleep: sleep, Extras: extras,
	}, nil
}

// ResultAck 是结果回执：task_id(16) | token(8) | code(1)。
//
// code 非 0 表示监听器拒绝该结果（如令牌不匹配），后门据此决定是否重试上报。
type ResultAck struct {
	TaskID string
	Token  int64
	Code   uint8
}

// Encode 编码结果回执。
func (a ResultAck) Encode() ([]byte, error) {
	var w writer
	if err := w.str16([]byte(a.TaskID)); err != nil {
		return nil, err
	}
	w.u64(uint64(a.Token))
	w.u8(a.Code)
	return w.Bytes(), nil
}

// DecodeResultAck 解析结果回执。
func DecodeResultAck(b []byte) (ResultAck, error) {
	r := newReader(b)
	id, err := r.bytes16()
	if err != nil {
		return ResultAck{}, err
	}
	token, err := r.u64()
	if err != nil {
		return ResultAck{}, err
	}
	code, err := r.u8()
	if err != nil {
		return ResultAck{}, err
	}
	if r.remaining() != 0 {
		return ResultAck{}, fmt.Errorf("结果回执存在多余字节：%d", r.remaining())
	}
	return ResultAck{TaskID: string(id), Token: int64(token), Code: code}, nil
}

// Heartbeat 是 PING / PONG 的载体：ts(8) | sleep(2)。
type Heartbeat struct {
	// TS 是发送方的 Unix 秒时间戳（可用于估算时延）。
	TS int64
	// Sleep 是后门当前心跳秒数（仅后门→监听器有意义）。
	Sleep uint16
}

// Encode 编码心跳。
func (h Heartbeat) Encode() ([]byte, error) {
	var w writer
	w.u64(uint64(h.TS))
	w.u16(h.Sleep)
	return w.Bytes(), nil
}

// DecodeHeartbeat 解析心跳。
func DecodeHeartbeat(b []byte) (Heartbeat, error) {
	r := newReader(b)
	ts, err := r.u64()
	if err != nil {
		return Heartbeat{}, err
	}
	sleep, err := r.u16()
	if err != nil {
		return Heartbeat{}, err
	}
	if r.remaining() != 0 {
		return Heartbeat{}, fmt.Errorf("心跳报文存在多余字节：%d", r.remaining())
	}
	return Heartbeat{TS: int64(ts), Sleep: sleep}, nil
}

// 明文错误帧的错误码。
const (
	// ErrCodeAuth 表示握手认证失败（PSK 不匹配 / 时间戳超窗）。
	ErrCodeAuth uint8 = 1
	// ErrCodeVersion 表示协议版本不受支持。
	ErrCodeVersion uint8 = 2
	// ErrCodeProtocol 表示帧格式或顺序非法。
	ErrCodeProtocol uint8 = 3
	// ErrCodeBusy 表示监听器拒绝接入（如会话数超限）。
	ErrCodeBusy uint8 = 4
)

// ProtoError 是明文 ERROR 帧的载体：code(1) | msg(16)。
type ProtoError struct {
	Code uint8
	Msg  string
}

// Encode 编码错误帧。
func (e ProtoError) Encode() ([]byte, error) {
	var w writer
	w.u8(e.Code)
	if err := w.str16([]byte(e.Msg)); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeProtoError 解析错误帧。
func DecodeProtoError(b []byte) (ProtoError, error) {
	r := newReader(b)
	code, err := r.u8()
	if err != nil {
		return ProtoError{}, err
	}
	msg, err := r.bytes16()
	if err != nil {
		return ProtoError{}, err
	}
	return ProtoError{Code: code, Msg: string(msg)}, nil
}

// DirListing 是 0xA4 目录清单的带外载体（ExtraDir 的 JSON 内容）。
//
// Entries 的每行是 [名称, 大小(字节), 类型, 修改时间]，与 HostDirRsp.content 的
// [][]string JSON 形状一致，监听器可原样缓存并回给 master。
type DirListing struct {
	// Path 是被列举的目录路径。
	Path string `json:"path"`
	// Entries 是目录项（名称、大小、类型、修改时间）。
	Entries [][]string `json:"entries"`
	// Truncated 标记清单因条目数或字节数超限而被截断。
	Truncated bool `json:"truncated,omitempty"`
}

// EncodeDir 序列化目录清单。
func EncodeDir(d DirListing) ([]byte, error) {
	if d.Entries == nil {
		d.Entries = [][]string{}
	}
	return json.Marshal(d)
}

// DecodeDir 反序列化目录清单。
func DecodeDir(b []byte) (DirListing, error) {
	var d DirListing
	if err := json.Unmarshal(b, &d); err != nil {
		return DirListing{}, fmt.Errorf("目录清单不是合法 JSON：%w", err)
	}
	return d, nil
}
