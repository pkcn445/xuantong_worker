package main

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"xuantong/tcpproto"
)

// taskBusy 是「正在执行的任务数」。
//
// 睡眠混淆会挂起进程内所有其它线程；任务执行期间若挂起它们，除了拖慢任务，
// 还会让任务里新起的 Go 线程（HTTP 下载、注入链路等）在映像被加密的窗口里
// 执行代码，风险高。睡眠混淆据此在任务执行期间自动降级为普通睡眠。
var taskBusy atomic.Int32

// taskInFlight 报告是否有任务正在执行。
func taskInFlight() bool { return taskBusy.Load() > 0 }

// 任务执行单元的护栏。
const (
	// resultQueueMax 是待发结果队列上限（spec/beacon-caps.md §3：64）。
	// 队列是「执行完但还没报上去」的结果，正常情况下主循环一个轮询周期
	// 就报走了；只有链路卡住才会堆积。
	resultQueueMax = 64
	// lostQueueMax 是丢失回执队列上限（同上：64）。
	lostQueueMax = 64
	// executorPollInterval 是 once 模式下等待结果的最短检查间隔。
	executorPollInterval = 50 * time.Millisecond
)

// pendingResult 是一条执行完成、等待回报的结果。
type pendingResult struct {
	res tcpproto.Result
	// taskType 是原任务类型（回报后决定是否退出）。
	taskType string
	// exit 标记这是下线任务（0x001）：回报完就该退出进程。
	exit bool
}

// executor 是任务执行单元：把任务交给独立 goroutine 执行，结果回到有界队列，
// 由主循环统一回报。
//
// # 为什么必须有它
//
// 任务执行期间（长跑命令、插件加载）主循环必须继续 POLL，否则：
//
//   - 监听器的会话读超时（在线窗口 + 宽限）先一步把链路拆掉；
//   - 结果回报写进已关闭的连接 → 结果丢失，任务永远停在「执行中」；
//   - 主机在 master 侧被判离线，后续任务排不上队。
//
// spec/beacon-development.md §3.3 也要求插件走独立执行单元：「插件挂死 MUST NOT
// 拖住心跳与其它任务」。
//
// # 线程模型
//
// 执行单元**只计算、不碰连接**：结果的编码与写出都在主循环里，主循环因此始终
// 是连接上唯一的读写者（读侧单线程是协议要求——一帧只会被一个读取者消费）。
type executor struct {
	b *beacon

	mu sync.Mutex
	// queue 是待回报的真实结果。
	queue []pendingResult
	// lost 是丢失回执（队列溢出时被丢弃的任务），优先于真实结果回报。
	lost []pendingResult
	// dispatched 记录已派发的任务数（once 模式判断是否已领过任务）。
	dispatched int
}

// newExecutor 构造执行单元。
func newExecutor(b *beacon) *executor { return &executor{b: b} }

// dispatch 把任务交给执行单元：立即返回，任务在独立 goroutine 里执行。
func (e *executor) dispatch(t *tcpproto.Task) {
	e.mu.Lock()
	e.dispatched++
	e.mu.Unlock()
	taskBusy.Add(1)
	go func() {
		defer taskBusy.Add(-1)
		res := e.b.execute(*t)
		e.push(pendingResult{
			res:      res,
			taskType: t.Type,
			exit:     tcpproto.NormalizeType(t.Type) == tcpproto.TaskExit,
		})
	}()
}

// push 把结果放进待发队列。
//
// 队列满时按规范丢**最老**的一条，并为那条补一条丢失回执（带原令牌）——
// 保证每个任务最终要么有结果、要么有失败标记，不会永远停在「执行中」。
func (e *executor) push(pr pendingResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.queue) >= resultQueueMax {
		old := e.queue[0]
		e.queue = e.queue[1:]
		e.lost = append(e.lost, lostNotice(old))
		if len(e.lost) > lostQueueMax {
			e.lost = e.lost[len(e.lost)-lostQueueMax:]
		}
		log.Printf("结果队列已满（%d 条），丢弃最老的一条：任务 %s", resultQueueMax, old.res.TaskID)
	}
	e.queue = append(e.queue, pr)
}

// take 取出一条待回报的结果：丢失回执优先（它代表的是已经失败的任务）。
func (e *executor) take() (pendingResult, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.lost) > 0 {
		pr := e.lost[0]
		e.lost = e.lost[1:]
		return pr, true
	}
	if len(e.queue) > 0 {
		pr := e.queue[0]
		e.queue = e.queue[1:]
		return pr, true
	}
	return pendingResult{}, false
}

// dispatchedAny 报告是否已经派发过任务（once 模式用）。
func (e *executor) dispatchedAny() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dispatched > 0
}

// lostNotice 为被丢弃的结果构造一条丢失回执：正文用规范的丢失文案，
// 令牌原样带回去，监听器据此把这条任务标成失败而不是永远「执行中」。
func lostNotice(old pendingResult) pendingResult {
	return pendingResult{
		res: tcpproto.Result{
			TaskID: old.res.TaskID,
			Token:  old.res.Token,
			Status: tcpproto.StatusError,
			Output: []byte(tcpproto.LostResultNotice),
			Sleep:  old.res.Sleep,
		},
		taskType: old.taskType,
	}
}
