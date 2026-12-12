// Package bridge 是「SDK 通讯模块」：实现 master 的 ListenerWorkerService，
// 把 master 的操作翻译成 engines 层的调用，并把结果翻译回 master 的语义。
//
// 这一层是引擎无关的——新增冰蝎/一句话引擎只实现 engines.Engine 即可。
package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"xuantong/webshelllistener/engines"
)

// Store 是本地主机台账（含凭据，文件权限 0600，绝不外传）。
type Store struct {
	path string

	mu       sync.RWMutex
	hosts    map[string]*engines.Host
	sessions map[string]engines.Session
	dirCache map[string]string // hostID|path -> [][]string 的 JSON
	busy     map[string]*sync.Mutex
}

type storeFile struct {
	Hosts []*engines.Host `json:"hosts"`
}

// OpenStore 载入（或创建）台账。
func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		path:     filepath.Join(dataDir, "hosts.json"),
		hosts:    map[string]*engines.Host{},
		sessions: map[string]engines.Session{},
		dirCache: map[string]string{},
		busy:     map[string]*sync.Mutex{},
	}
	if b, err := os.ReadFile(s.path); err == nil {
		var f storeFile
		if json.Unmarshal(b, &f) == nil {
			for _, h := range f.Hosts {
				if h != nil && h.ID != "" {
					h.Online = false // 重启后一律视为离线，等首次探测
					s.hosts[h.ID] = h
				}
			}
		}
	}
	return s, nil
}

func (s *Store) save() error {
	list := make([]*engines.Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		list = append(list, h)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, err := json.MarshalIndent(storeFile{Hosts: list}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Add 新增（或按 ID 覆盖）一台主机。
func (s *Store) Add(h *engines.Host) error {
	if h.ID == "" {
		h.ID = NewID("h")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[h.ID] = h
	return s.save()
}

// Get 取一台主机。
func (s *Store) Get(id string) (*engines.Host, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.hosts[id]
	if !ok {
		return nil, false
	}
	cp := *h
	return &cp, true
}

// Remove 删除主机并关闭会话。
func (s *Store) Remove(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.hosts[id]; !ok {
		return false
	}
	if ses, ok := s.sessions[id]; ok {
		_ = ses.Close()
		delete(s.sessions, id)
	}
	delete(s.hosts, id)
	delete(s.busy, id)
	_ = s.save()
	return true
}

// SetRemark 修改备注。
func (s *Store) SetRemark(id, remark string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return false
	}
	h.Remark = remark
	_ = s.save()
	return true
}

// List 按最近心跳倒序返回全部主机副本。
func (s *Store) List() []engines.Host {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]engines.Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].ID < out[j].ID
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

// Count 返回主机数。
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.hosts)
}

// Touch 更新在线状态与探测缓存。
func (s *Store) Touch(id string, online bool, info map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return
	}
	h.Online = online
	if online {
		h.LastSeen = time.Now()
	}
	if info != nil {
		if h.Info == nil {
			h.Info = map[string]string{}
		}
		for k, v := range info {
			h.Info[k] = v
		}
	}
	_ = s.save()
}

// SetInfo 只更新探测缓存（不改在线状态与最近心跳），并落盘。
//
// 0xA2 的进程快照、0x002 的睡眠请求值都走这里：它们不是「心跳」，用 Touch
// 更新会把 LastSeen 一起推进，主机列表的排序和新鲜度就失真了。
func (s *Store) SetInfo(id string, kv map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return
	}
	if h.Info == nil {
		h.Info = map[string]string{}
	}
	for k, v := range kv {
		h.Info[k] = v
	}
	_ = s.save()
}

// Session 返回该主机的会话，不存在则用引擎建立。
func (s *Store) Session(ctx context.Context, id string) (engines.Session, *engines.Host, error) {
	s.mu.RLock()
	h, ok := s.hosts[id]
	ses := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("主机不存在: %s", id)
	}
	if ses != nil {
		cp := *h
		return ses, &cp, nil
	}

	eng, found := engines.Get(h.Engine)
	if !found {
		return nil, nil, fmt.Errorf("未注册的引擎: %s（已注册: %v）", h.Engine, engines.Names())
	}
	cp := *h
	ses, err := eng.Open(ctx, &cp)
	if err != nil {
		s.Touch(id, false, nil)
		return nil, &cp, err
	}

	s.mu.Lock()
	s.sessions[id] = ses
	s.mu.Unlock()
	return ses, &cp, nil
}

// DropSession 丢弃会话（下次调用重建）。
func (s *Store) DropSession(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ses, ok := s.sessions[id]; ok {
		_ = ses.Close()
		delete(s.sessions, id)
	}
}

// HostLock 返回该主机的串行锁（同一主机上的任务串行执行）。
func (s *Store) HostLock(id string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.busy[id]
	if !ok {
		m = &sync.Mutex{}
		s.busy[id] = m
	}
	return m
}

// CacheDir 写目录缓存（0xA4 结果）。
func (s *Store) CacheDir(hostID, path, content string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirCache[hostID+"|"+path] = content
}

// GetCachedDir 读目录缓存。
func (s *Store) GetCachedDir(hostID, path string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.dirCache[hostID+"|"+path]
	return v, ok
}

// CloseAll 关闭所有会话。
func (s *Store) CloseAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ses := range s.sessions {
		_ = ses.Close()
		delete(s.sessions, id)
	}
}

// NewID 生成短随机标识。
func NewID(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return prefix + "-" + hex.EncodeToString(b)
}
