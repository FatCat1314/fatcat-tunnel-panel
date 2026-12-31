// Package flowapi：节点流量上报与配置上报（HTTP）
package flowapi

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"fatcat-tunnel-panel/internal/manager"
	"fatcat-tunnel-panel/internal/scrypto"
	"fatcat-tunnel-panel/internal/store"
)

const GB = int64(1024 * 1024 * 1024)

type Handler struct {
	DB *store.DB
	M  *manager.Manager
}

type FlowItem struct {
	N string `json:"n"`
	U int64  `json:"u"`
	D int64  `json:"d"`
}

func decryptIfNeeded(db *store.DB, raw []byte, secret string) []byte {
	aesObj, err := scrypto.New(secret)
	if err != nil {
		return raw
	}
	plain, enc := aesObj.Unwrap(raw)
	if enc && plain != nil {
		return plain
	}
	return raw
}

// Upload POST /flow/upload?secret=<nodeSecret>
// body: {"n":"<forwardId>_<userId>_<userTunnelId>[_tcp|_udp|_tls]","u":..,"d":..}
// 处理成功回复字面量 ok（节点收到 ok 后清零该 service 的统计）
func (h *Handler) Upload(w http.ResponseWriter, r *http.Request) {
	secret := r.URL.Query().Get("secret")
	if !h.validNode(secret) {
		w.Write([]byte("ok"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.Write([]byte("ok"))
		return
	}
	data := decryptIfNeeded(h.DB, body, secret)

	var item FlowItem
	if err := json.Unmarshal(data, &item); err != nil {
		w.Write([]byte("ok"))
		return
	}
	if item.N == "" || item.N == "web_api" || (item.U == 0 && item.D == 0) {
		w.Write([]byte("ok"))
		return
	}

	h.process(item)
	w.Write([]byte("ok"))
}

func (h *Handler) validNode(secret string) bool {
	_, err := h.DB.GetNodeBySecret(secret)
	return err == nil
}

func (h *Handler) process(item FlowItem) {
	parts := strings.Split(item.N, "_")
	if len(parts) < 3 {
		return
	}
	forwardID, err1 := strconv.ParseInt(parts[0], 10, 64)
	userID, err2 := strconv.ParseInt(parts[1], 10, 64)
	userTunnelID, err3 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		log.Printf("[flow] 无法解析服务名: %s", item.N)
		return
	}

	f, err := h.DB.GetForward(forwardID)
	if err != nil {
		return
	}
	t, err := h.DB.GetTunnel(f.TunnelID)
	if err != nil {
		return
	}

	// 计费：单向=1 双向=2，乘倍率
	ratio := t.TrafficRatio
	if ratio <= 0 {
		ratio = 1
	}
	flowMode := int64(t.FlowMode)
	if flowMode != 1 && flowMode != 2 {
		flowMode = 2
	}
	d := int64(float64(item.D) * ratio) * flowMode
	u := int64(float64(item.U) * ratio) * flowMode

	// 三级归账（原子累加）
	h.DB.Exec(`UPDATE forward SET in_flow=in_flow+?, out_flow=out_flow+? WHERE id=?`, d, u, forwardID)
	h.DB.Exec(`UPDATE user SET in_flow=in_flow+?, out_flow=out_flow+? WHERE id=?`, d, u, userID)
	if userTunnelID > 0 {
		h.DB.Exec(`UPDATE user_tunnel SET in_flow=in_flow+?, out_flow=out_flow+? WHERE id=?`, d, u, userTunnelID)
	}

	// 小时聚合（展示曲线）
	h.DB.AddFlowHour(time.Now().Format("2006-01-02 15:00"), item.U+item.D)

	// 配额检查：仅普通用户（userTunnelId != 0，与原版一致）
	if userTunnelID != 0 {
		h.checkUserLimits(userID, forwardID)
		h.checkUserTunnelLimits(userTunnelID, userID, f.TunnelID)
	}
}

func (h *Handler) checkUserLimits(userID, forwardID int64) {
	u, err := h.DB.GetUser(userID)
	if err != nil {
		return
	}
	used := u.InFlow + u.OutFlow
	if (u.FlowGB > 0 && used >= u.FlowGB*GB) ||
		(u.ExpTime > 0 && u.ExpTime <= store.Now()) ||
		u.Status != 1 {
		h.M.PauseUserForwards(userID)
		log.Printf("[flow] 用户 %d 触发限制，已暂停全部转发", userID)
	}
}

func (h *Handler) checkUserTunnelLimits(userTunnelID, userID, tunnelID int64) {
	ut, err := h.DB.GetUserTunnel(userTunnelID)
	if err != nil {
		return
	}
	used := ut.InFlow + ut.OutFlow
	if (ut.FlowGB > 0 && used >= ut.FlowGB*GB) ||
		(ut.ExpTime > 0 && ut.ExpTime <= store.Now()) ||
		ut.Status != 1 {
		h.M.PauseUserTunnelForwards(userID, tunnelID)
		log.Printf("[flow] 用户 %d 隧道 %d 触发限制，已暂停相关转发", userID, tunnelID)
	}
}

// ConfigReport POST /flow/config?secret=... —— v1 仅记录大小，不做对账
func (h *Handler) ConfigReport(w http.ResponseWriter, r *http.Request) {
	secret := r.URL.Query().Get("secret")
	if !h.validNode(secret) {
		w.Write([]byte("ok"))
		return
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 64<<20))
	log.Printf("[flow] 节点配置上报 %.0fKB secret=%s", float64(n)/1024, secret[:min(4, len(secret))])
	w.Write([]byte("ok"))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
