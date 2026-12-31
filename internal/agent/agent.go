// Package agent：WebSocket 服务端，节点拨入、心跳、指令 RPC
package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"fatcat-tunnel-panel/internal/scrypto"
	"fatcat-tunnel-panel/internal/store"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  65536,
	WriteBufferSize: 65536,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

type SysInfo struct {
	Uptime           uint64  `json:"uptime"`
	BytesReceived    uint64  `json:"bytes_received"`
	BytesTransmitted uint64  `json:"bytes_transmitted"`
	CPUUsage         float64 `json:"cpu_usage"`
	MemoryUsage      float64 `json:"memory_usage"`
}

type CmdResponse struct {
	Type      string          `json:"type"`
	Success   bool            `json:"success"`
	Message   string          `json:"message"`
	Data      json.RawMessage `json:"data,omitempty"`
	RequestId string          `json:"requestId,omitempty"`
}

// NodeConn 一个已拨入的节点连接
type NodeConn struct {
	ID      int64
	Secret  string
	Version string
	aes     *scrypto.AES
	conn    *websocket.Conn
	sendMu  sync.Mutex
	closed  bool
}

// Hub 节点注册表
type Hub struct {
	mu    sync.RWMutex
	conns map[int64]*NodeConn

	muPending sync.Mutex
	pending   map[string]chan *CmdResponse

	muDirty  sync.Mutex
	dirty    map[int64]bool
	ResyncFn func(nodeID int64) // 节点重连时的配置补发回调（由上层注入）

	db *store.DB
}

func NewHub(db *store.DB) *Hub {
	return &Hub{
		conns:   map[int64]*NodeConn{},
		pending: map[string]chan *CmdResponse{},
		dirty:   map[int64]bool{},
		db:      db,
	}
}

func (h *Hub) MarkDirty(nodeID int64) {
	h.muDirty.Lock()
	h.dirty[nodeID] = true
	h.muDirty.Unlock()
}

func (h *Hub) Online(nodeID int64) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	nc, ok := h.conns[nodeID]
	return ok && !nc.closed
}

func (h *Hub) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		typ := q.Get("type")
		secret := q.Get("secret")
		version := q.Get("version")

		if typ != "1" {
			http.Error(w, "forbidden", http.StatusForbidden) // v1：网页端走 REST 轮询
			return
		}
		node, err := h.db.GetNodeBySecret(secret)
		if err != nil {
			log.Printf("[agent] 节点认证失败 secret=%s ip=%s", maskSecret(secret), r.RemoteAddr)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}

		aesObj, _ := scrypto.New(secret)
		nc := &NodeConn{ID: node.ID, Secret: secret, Version: version, aes: aesObj, conn: ws}

		h.mu.Lock()
		if old, ok := h.conns[node.ID]; ok { // 旧连接被新连接覆盖：关旧
			old.closed = true
			old.conn.Close()
		}
		h.conns[node.ID] = nc
		h.mu.Unlock()

		h.db.Exec(`UPDATE node SET status=1, version=? WHERE id=?`, version, node.ID)
		log.Printf("[agent] 节点 %d(%s) 已连接 版本=%s", node.ID, node.Name, version)

		h.muDirty.Lock()
		pendingSync := h.dirty[node.ID]
		delete(h.dirty, node.ID)
		h.muDirty.Unlock()
		if pendingSync && h.ResyncFn != nil {
			go func() {
				defer func() { _ = recover() }()
				h.ResyncFn(node.ID)
			}()
		}

		h.readLoop(nc, ws)
	})
}

func (h *Hub) readLoop(nc *NodeConn, ws *websocket.Conn) {
	defer func() {
		h.mu.Lock()
		cur, still := h.conns[nc.ID]
		if still && cur == nc {
			delete(h.conns, nc.ID)
		}
		h.mu.Unlock()
		nc.closed = true
		ws.Close()
		// 仅当被断开的连接仍是该节点的当前连接时才写离线，
		// 避免重连竞态：新连接已就位时旧连接退出把状态误写为 0（导致在线状态闪烁）
		if still && cur == nc {
			h.db.Exec(`UPDATE node SET status=0 WHERE id=?`, nc.ID)
		}
		log.Printf("[agent] 节点 %d 连接断开", nc.ID)
	}()

	ws.SetReadLimit(64 << 20)
	for {
		ws.SetReadDeadline(time.Now().Add(30 * time.Second))
		mt, raw, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if mt != websocket.TextMessage {
			continue
		}
		payload := raw
		if nc.aes != nil {
			if plain, enc := nc.aes.Unwrap(raw); enc {
				if plain == nil {
					log.Printf("[agent] 节点 %d 消息解密失败，丢弃", nc.ID)
					continue
				}
				payload = plain
			}
		}
		h.handleNodeMessage(nc, payload)
	}
}

func (h *Hub) handleNodeMessage(nc *NodeConn, payload []byte) {
	s := string(payload)

	if strings.Contains(s, "memory_usage") { // 2s 系统心跳
		var si SysInfo
		if err := json.Unmarshal(payload, &si); err == nil {
			h.updateNodeStats(nc.ID, si)
		}
		nc.sendRaw([]byte(`{"type":"call"}`)) // 协议要求的活性确认
		return
	}

	if strings.Contains(s, "requestId") { // 指令响应
		var resp CmdResponse
		if err := json.Unmarshal(payload, &resp); err == nil && resp.RequestId != "" {
			h.muPending.Lock()
			ch, ok := h.pending[resp.RequestId]
			if ok {
				delete(h.pending, resp.RequestId)
			}
			h.muPending.Unlock()
			if ok {
				ch <- &resp
				close(ch)
			}
		}
		return
	}
	log.Printf("[agent] 节点 %d 其他消息: %.200s", nc.ID, s)
}

func (h *Hub) updateNodeStats(nodeID int64, si SysInfo) {
	var prevRx, prevTx, prevSeen int64
	h.db.QueryRow(`SELECT last_rx,last_tx,last_seen FROM node WHERE id=?`, nodeID).Scan(&prevRx, &prevTx, &prevSeen)
	rateIn, rateOut := int64(0), int64(0)
	if prevSeen > 0 {
		rateIn = (int64(si.BytesReceived) - prevRx) / 2
		rateOut = (int64(si.BytesTransmitted) - prevTx) / 2
		if rateIn < 0 {
			rateIn = 0
		}
		if rateOut < 0 {
			rateOut = 0
		}
	}
	h.db.Exec(`UPDATE node SET cpu=?,mem=?,net_in=?,net_out=?,last_rx=?,last_tx=?,last_seen=? WHERE id=?`,
		si.CPUUsage, si.MemoryUsage, rateIn, rateOut, int64(si.BytesReceived), int64(si.BytesTransmitted), store.Now(), nodeID)
}

func (nc *NodeConn) sendRaw(data []byte) {
	nc.sendMu.Lock()
	defer nc.sendMu.Unlock()
	if nc.closed {
		return
	}
	nc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := nc.conn.WriteMessage(websocket.TextMessage, data); err != nil {
		nc.closed = true
	}
}

func (h *Hub) send(nc *NodeConn, data []byte) {
	if nc.aes != nil {
		if wrapped, err := nc.aes.Wrap(data, time.Now().Unix()); err == nil {
			nc.sendRaw(wrapped)
			return
		}
	}
	nc.sendRaw(data)
}

// Call 向指定节点下发指令并等待响应（10s 超时）
func (h *Hub) Call(nodeID int64, typ string, data any) (*CmdResponse, error) {
	h.mu.RLock()
	nc, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || nc.closed {
		return nil, fmt.Errorf("节点不在线")
	}

	reqID := newRequestID()
	env := map[string]any{"type": typ, "data": data, "requestId": reqID}
	payload, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}

	ch := make(chan *CmdResponse, 1)
	h.muPending.Lock()
	h.pending[reqID] = ch
	h.muPending.Unlock()

	h.send(nc, payload)

	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(10 * time.Second):
		h.muPending.Lock()
		delete(h.pending, reqID)
		h.muPending.Unlock()
		return nil, fmt.Errorf("等待节点响应超时")
	}
}

// CallOK = Call 且要求 success=true
func (h *Hub) CallOK(nodeID int64, typ string, data any) error {
	resp, err := h.Call(nodeID, typ, data)
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("节点返回失败: %s", resp.Message)
	}
	return nil
}

func newRequestID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func maskSecret(s string) string {
	if len(s) <= 4 {
		return "***"
	}
	return s[:2] + "***" + s[len(s)-2:]
}
