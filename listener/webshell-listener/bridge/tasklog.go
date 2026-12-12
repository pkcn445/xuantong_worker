package bridge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Task 是一条任务日志记录（含结果）。
//
// Content 是**脱敏后**的内容（0xA5/0xA6 的凭据段替换为 ***），落盘与回给 master
// 的都用它；raw 只在内存里保留原始内容，供执行时使用，不序列化。
type Task struct {
	ID       string `json:"id"`
	HostID   string `json:"host_id"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	Result   string `json:"result"`
	Username string `json:"username"`
	Time     int64  `json:"time"` // Unix 秒

	raw string
}

// TaskLog 是任务日志（持久化到 dataDir/tasks.json）。
type TaskLog struct {
	path string

	mu    sync.RWMutex
	tasks []*Task
}

// OpenTaskLog 载入任务日志。
func OpenTaskLog(dataDir string) (*TaskLog, error) {
	l := &TaskLog{path: filepath.Join(dataDir, "tasks.json")}
	if b, err := os.ReadFile(l.path); err == nil {
		_ = json.Unmarshal(b, &l.tasks)
	}
	return l, nil
}

func (l *TaskLog) save() error {
	b, err := json.Marshal(l.tasks)
	if err != nil {
		return err
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

// Append 追加一条任务（先落日志，再入队/执行）。
func (l *TaskLog) Append(t *Task) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t.ID == "" {
		t.ID = NewID("task")
	}
	if t.Time == 0 {
		t.Time = time.Now().Unix()
	}
	l.tasks = append(l.tasks, t)
	_ = l.save()
}

// SetResult 回写任务结果。
func (l *TaskLog) SetResult(id, result string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range l.tasks {
		if t.ID == id {
			t.Result = result
			break
		}
	}
	_ = l.save()
}

// Query 按 hostID + 可选过滤条件查询，排序为 task_time 倒序、同秒按 id 倒序。
type Query struct {
	HostID   string
	TaskID   string
	Type     string
	TimeFrom int64
	TimeTo   int64
	Limit    int64
	Offset   int64
}

func (l *TaskLog) Query(q Query) ([]Task, int) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	var hit []Task
	for _, t := range l.tasks {
		if q.HostID != "" && t.HostID != q.HostID {
			continue
		}
		if q.TaskID != "" && t.ID != q.TaskID {
			continue
		}
		if q.Type != "" && t.Type != q.Type {
			continue
		}
		if q.TimeFrom > 0 && t.Time < q.TimeFrom {
			continue
		}
		if q.TimeTo > 0 && t.Time > q.TimeTo {
			continue
		}
		hit = append(hit, *t)
	}
	sort.Slice(hit, func(i, j int) bool {
		if hit[i].Time == hit[j].Time {
			return hit[i].ID > hit[j].ID
		}
		return hit[i].Time > hit[j].Time
	})

	total := len(hit)
	off := q.Offset
	if off < 0 {
		off = 0
	}
	if off >= int64(len(hit)) {
		return nil, total
	}
	hit = hit[off:]
	if q.Limit > 0 && int64(len(hit)) > q.Limit {
		hit = hit[:q.Limit]
	}
	return hit, total
}

// ClearHost 清空某主机的任务结果。
func (l *TaskLog) ClearHost(hostID string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.tasks[:0]
	removed := 0
	for _, t := range l.tasks {
		if t.HostID == hostID {
			removed++
			continue
		}
		kept = append(kept, t)
	}
	l.tasks = kept
	_ = l.save()
	return removed
}

// Count 返回任务条数。
func (l *TaskLog) Count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.tasks)
}
