// Package api：管理端 REST API + JWT 认证
package api

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"fatcat-tunnel-panel/internal/agent"
	"fatcat-tunnel-panel/internal/flowapi"
	"fatcat-tunnel-panel/internal/manager"
	"fatcat-tunnel-panel/internal/store"
)

type Server struct {
	DB      *store.DB
	Hub     *agent.Hub
	M       *manager.Manager
	Handler *flowapi.Handler
}

// ---- JWT（HS256 精简实现） ----

func jwtSecret(db *store.DB) string {
	s, err := db.GetSetting("jwt_secret")
	if err == nil && s != "" {
		return s
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	s = hex.EncodeToString(b)
	db.SetSetting("jwt_secret", s)
	return s
}

type claims struct {
	UID  int64 `json:"uid"`
	Role int   `json:"role"`
	Exp  int64 `json:"exp"`
}

func b64(data []byte) string {
	return rawBase64URLEncodeStr(data)
}

func rawBase64URLEncodeStr(data []byte) string {
	const tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out []byte
	var buf, bits int
	for _, b := range data {
		buf = buf<<8 | int(b)
		bits += 8
		for bits >= 6 {
			bits -= 6
			out = append(out, tab[(buf>>bits)&0x3f])
		}
	}
	if bits > 0 {
		out = append(out, tab[(buf<<(6-bits))&0x3f])
	}
	return string(out)
}

func signToken(db *store.DB, uid int64, role int) string {
	c := claims{UID: uid, Role: role, Exp: time.Now().Add(24 * 7 * time.Hour).Unix()}
	hj, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	pl, _ := json.Marshal(c)
	header := b64(hj)
	payload := b64(pl)
	mac := hmac.New(sha256.New, []byte(jwtSecret(db)))
	mac.Write([]byte(header + "." + payload))
	sig := b64(mac.Sum(nil))
	return header + "." + payload + "." + sig
}

func parseToken(db *store.DB, token string) (*claims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	mac := hmac.New(sha256.New, []byte(jwtSecret(db)))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	sig := b64(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(parts[2])) {
		return nil, false
	}
	pl, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, false
	}
	var c claims
	if err := json.Unmarshal(pl, &c); err != nil {
		return nil, false
	}
	if c.Exp < time.Now().Unix() {
		return nil, false
	}
	return &c, true
}

const b64tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func decodeBase64URL(s string) ([]byte, error) {
	var out []byte
	var buf, bits int
	for _, ch := range s {
		idx := strings.IndexRune(b64tab, ch)
		if idx < 0 {
			return nil, fmt.Errorf("非法 base64url 字符 %q", ch)
		}
		buf = buf<<6 | idx
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>bits))
		}
	}
	return out, nil
}

// ---- 响应与中间件 ----

func ok(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
}

func errResp(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]any{"code": 1, "msg": msg})
}

// auth 上下文：uid + role
type ctxAuth struct {
	UID  int64
	Role int
}

func (s *Server) auth(next func(w http.ResponseWriter, r *http.Request, a ctxAuth)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if ah := r.Header.Get("Authorization"); strings.HasPrefix(ah, "Bearer ") {
			tok = strings.TrimPrefix(ah, "Bearer ")
		} else if c, err := r.Cookie("token"); err == nil {
			tok = c.Value
		}
		c, valid := parseToken(s.DB, tok)
		if !valid {
			errResp(w, "未登录或登录已过期")
			return
		}
		next(w, r, ctxAuth{UID: c.UID, Role: c.Role})
	}
}

func (s *Server) adminOnly(next func(w http.ResponseWriter, r *http.Request, a ctxAuth)) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if a.Role != 0 {
			errResp(w, "需要管理员权限")
			return
		}
		next(w, r, a)
	})
}

func pathID(r *http.Request) int64 {
	segs := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for _, seg := range segs[2:] { // 跳过 api/<resource>，取第一个数字段
		if v, err := strconv.ParseInt(seg, 10, 64); err == nil {
			return v
		}
	}
	return 0
}

// normPwd：密码规范化。收到 32 位十六进制视为前端已哈希（兼容），
// 否则按明文做 MD5（老面板 pwd_hash 即 MD5）。统一返回 MD5 哈希。
func normPwd(s string) string {
	s = strings.TrimSpace(s)
	if len(s) == 32 {
		if _, err := hex.DecodeString(s); err == nil {
			return strings.ToLower(s)
		}
	}
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ---- 登录 ----

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"` // 明文或 MD5 哈希均可
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	u, err := s.DB.GetUserByName(in.Username)
	if err != nil || u.PwdHash != normPwd(in.Password) {
		errResp(w, "用户名或密码错误")
		return
	}
	if u.Status != 1 {
		errResp(w, "账号已被禁用")
		return
	}
	if u.ExpTime > 0 && u.ExpTime <= store.Now() {
		errResp(w, "账号已过期")
		return
	}
	ok(w, map[string]any{"token": signToken(s.DB, u.ID, u.Role), "user": map[string]any{
		"id": u.ID, "username": u.Username, "role": u.Role,
	}})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	u, err := s.DB.GetUser(a.UID)
	if err != nil {
		errResp(w, "用户不存在")
		return
	}
	ok(w, map[string]any{"id": u.ID, "username": u.Username, "role": u.Role})
}

// ---- 节点（管理员） ----

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	nodes, err := s.DB.ListNodes()
	if err != nil {
		errResp(w, err.Error())
		return
	}
	// 在线状态以内存连接表（Hub）为准，数据库 status 仅作重启后兜底，
	// 避免 WS 重连瞬间的竞态导致状态闪烁
	for i := range nodes {
		if s.Hub.Online(nodes[i].ID) {
			nodes[i].Status = 1
		} else {
			nodes[i].Status = 0
		}
	}
	if nodes == nil {
		nodes = []store.Node{}
	}
	ok(w, nodes)
}

func (s *Server) createNode(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	var in store.Node
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	secret := randSecret()
	res, err := s.DB.Exec(`INSERT INTO node(name,secret,server_ip,port_start,port_end,created_at) VALUES(?,?,?,?,?,?)`,
		in.Name, secret, strings.TrimSpace(in.ServerIP), in.PortStart, in.PortEnd, store.Now())
	if err != nil {
		errResp(w, err.Error())
		return
	}
	id, _ := res.LastInsertId()
	n, _ := s.DB.GetNode(id)
	ok(w, n)
}

func (s *Server) updateNode(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	var in store.Node
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	_, err := s.DB.Exec(`UPDATE node SET name=?, server_ip=?, port_start=?, port_end=? WHERE id=?`,
		in.Name, strings.TrimSpace(in.ServerIP), in.PortStart, in.PortEnd, id)
	if err != nil {
		errResp(w, err.Error())
		return
	}
	ok(w, nil)
}

func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	var cnt int
	s.DB.QueryRow(`SELECT COUNT(*) FROM tunnel WHERE in_node_id=? OR out_node_id=?`, id, id).Scan(&cnt)
	if cnt > 0 {
		errResp(w, "该节点仍有隧道引用，先删除相关隧道")
		return
	}
	s.DB.Exec(`DELETE FROM node WHERE id=?`, id)
	ok(w, nil)
}

func randSecret() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// nodeInstallCmd 生成节点安装命令（等价原版"安装"按钮）
func (s *Server) nodeInstallCmd(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	n, err := s.DB.GetNode(id)
	if err != nil {
		errResp(w, "节点不存在")
		return
	}
	panelAddr := s.publicAddr()
	dl := "https://github.com/BrunuhVille/flux-panel/releases/download/gost-latest/gost"
	if p := strings.TrimSpace(ghProxyPrefix(s.DB)); p != "" {
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		dl = p + dl
	}
	cmd := fmt.Sprintf("curl -sL %s -o /etc/gost/gost --create-dir && "+
		"printf '{\"addr\":\"%s\",\"secret\":\"%s\",\"http\":0,\"tls\":0,\"socks\":0}' > /etc/gost/config.json && "+
		"chmod +x /etc/gost/gost && "+
		"printf '[Unit]\\nDescription=gost\\nAfter=network.target\\n[Service]\\nWorkingDirectory=/etc/gost\\nExecStart=/etc/gost/gost\\nRestart=always\\nRestartSec=5\\n[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/gost.service && "+
		"systemctl daemon-reload && systemctl enable --now gost",
		dl, panelAddr, n.Secret)
	ok(w, cmd)
}

// ---- GitHub 代理加速设置（用户自定义代理前缀） ----

// ghProxyPrefix 返回已保存的代理前缀；兼容旧值："1" 视为默认 gh-proxy.com
func ghProxyPrefix(db *store.DB) string {
	v, _ := db.GetSetting("gh_proxy")
	switch strings.TrimSpace(v) {
	case "1":
		return "https://gh-proxy.com/"
	case "", "0":
		return ""
	default:
		return strings.TrimSpace(v)
	}
}

func (s *Server) ghProxyGet(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	ok(w, map[string]string{"prefix": ghProxyPrefix(s.DB)})
}

func (s *Server) ghProxySet(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	var in struct {
		Prefix string `json:"prefix"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	p := strings.TrimSpace(in.Prefix)
	if p != "" && !strings.HasPrefix(p, "http://") && !strings.HasPrefix(p, "https://") {
		errResp(w, "代理地址需以 http:// 或 https:// 开头")
		return
	}
	if err := s.DB.SetSetting("gh_proxy", p); err != nil {
		errResp(w, err.Error())
		return
	}
	ok(w, nil)
}

func (s *Server) publicAddr() string {
	if v, err := s.DB.GetSetting("panel_addr"); err == nil && v != "" {
		return v
	}
	return ""
}

func (s *Server) getPanelAddr(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	ok(w, map[string]string{"addr": s.publicAddr()})
}

func (s *Server) setPanelAddr(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	var in struct {
		Addr string `json:"addr"`
	}
	json.NewDecoder(r.Body).Decode(&in)
	if err := s.DB.SetSetting("panel_addr", strings.TrimSpace(in.Addr)); err != nil {
		errResp(w, err.Error())
		return
	}
	ok(w, nil)
}

// ---- 隧道（管理员） ----

func (s *Server) listTunnels(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	ts, err := s.DB.ListTunnels()
	if err != nil {
		errResp(w, err.Error())
		return
	}
	if ts == nil {
		ts = []store.Tunnel{}
	}
	ok(w, ts)
}

func (s *Server) createTunnel(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	var in store.Tunnel
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	if in.ListenAddr == "" {
		in.ListenAddr = "0.0.0.0"
	}
	res, err := s.DB.Exec(`INSERT INTO tunnel(name,type,in_node_id,out_node_id,in_port_start,in_port_end,out_port_start,out_port_end,protocol,listen_addr,flow_mode,traffic_ratio,status,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?)`,
		in.Name, in.Type, in.InNodeID, in.OutNodeID, in.InPortStart, in.InPortEnd, in.OutPortStart, in.OutPortEnd,
		nonEmpty(in.Protocol, "tls"), in.ListenAddr, nonEmptyInt(in.FlowMode, 1), nonEmptyRatio(in.TrafficRatio), store.Now())
	if err != nil {
		errResp(w, err.Error())
		return
	}
	id, _ := res.LastInsertId()
	t, _ := s.DB.GetTunnel(id)
	ok(w, t)
}

func (s *Server) updateTunnel(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	var in store.Tunnel
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	old, err := s.DB.GetTunnel(id)
	if err != nil {
		errResp(w, "隧道不存在")
		return
	}
	_, err = s.DB.Exec(`UPDATE tunnel SET name=?,in_node_id=?,out_node_id=?,in_port_start=?,in_port_end=?,out_port_start=?,out_port_end=?,protocol=?,listen_addr=?,flow_mode=?,traffic_ratio=?,status=? WHERE id=?`,
		in.Name, in.InNodeID, in.OutNodeID, in.InPortStart, in.InPortEnd, in.OutPortStart, in.OutPortEnd,
		nonEmpty(in.Protocol, "tls"), nonEmpty(in.ListenAddr, "0.0.0.0"), nonEmptyInt(in.FlowMode, 1), nonEmptyRatio(in.TrafficRatio), in.Status, id)
	if err != nil {
		errResp(w, err.Error())
		return
	}

	// 隧道启停：暂停/恢复全部转发；参数变化需重下发
	if old.Status == 1 && in.Status != 1 {
		s.M.PauseTunnelForwards(id)
	} else if old.Status != 1 && in.Status == 1 {
		s.M.ResumeTunnelForwards(id)
	} else if in.Status == 1 && tunnelChanged(old, &in) {
		s.resyncTunnel(id)
	}
	ok(w, nil)
}

func (s *Server) deleteTunnel(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	fs, _ := s.DB.ListForwards(0, id)
	if len(fs) > 0 {
		errResp(w, "该隧道下仍有转发，先删除转发")
		return
	}
	s.DB.Exec(`DELETE FROM user_tunnel WHERE tunnel_id=?`, id)
	s.DB.Exec(`DELETE FROM tunnel WHERE id=?`, id)
	ok(w, nil)
}

func tunnelChanged(a, b *store.Tunnel) bool {
	return a.InNodeID != b.InNodeID || a.OutNodeID != b.OutNodeID ||
		a.ListenAddr != b.ListenAddr || a.Protocol != b.Protocol ||
		a.TrafficRatio != b.TrafficRatio || a.FlowMode != b.FlowMode ||
		a.Type != b.Type
}

func (s *Server) resyncTunnel(tunnelID int64) {
	fs, _ := s.DB.ListForwards(0, tunnelID)
	for i := range fs {
		f := &fs[i]
		if f.Status != 1 {
			continue
		}
		if err := s.M.DeployForward(f); err != nil {
			s.Hub.MarkDirty(tunnelInNode(s.DB, f))
		}
	}
}

func tunnelInNode(db *store.DB, f *store.Forward) int64 {
	if t, err := db.GetTunnel(f.TunnelID); err == nil {
		return t.InNodeID
	}
	return 0
}

// ---- 转发 ----

func (s *Server) listForwards(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	uid := int64(0)
	if a.Role != 0 {
		uid = a.UID
	}
	tid, _ := strconv.ParseInt(r.URL.Query().Get("tunnel_id"), 10, 64)
	fs, err := s.DB.ListForwards(uid, tid)
	if err != nil {
		errResp(w, err.Error())
		return
	}
	if fs == nil {
		fs = []store.Forward{}
	}
	ok(w, fs)
}

func (s *Server) createForward(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	var in store.Forward
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}

	// 归属：管理员可代建；普通用户只能建自己的
	userID := a.UID
	userTunnelID := int64(0)
	if a.Role != 0 {
		ut, err := s.DB.GetUserTunnelByUserTunnel(a.UID, in.TunnelID)
		if err != nil || ut.Status != 1 {
			errResp(w, "没有该隧道的授权")
			return
		}
		if ut.ExpTime > 0 && ut.ExpTime <= store.Now() {
			errResp(w, "隧道授权已过期")
			return
		}
		// 数量配额
		var cnt int
		s.DB.QueryRow(`SELECT COUNT(*) FROM forward WHERE user_id=? AND tunnel_id=?`, a.UID, in.TunnelID).Scan(&cnt)
		if ut.Num > 0 && int64(cnt) >= ut.Num {
			errResp(w, "该隧道转发数量已达配额上限")
			return
		}
		userTunnelID = ut.ID
	} else if in.UserID > 0 {
		// 管理员代某用户建：要求存在 user_tunnel
		ut, err := s.DB.GetUserTunnelByUserTunnel(in.UserID, in.TunnelID)
		if err != nil {
			errResp(w, "该用户没有此隧道授权，无法代建")
			return
		}
		userID = in.UserID
		userTunnelID = ut.ID
	}

	t, err := s.DB.GetTunnel(in.TunnelID)
	if err != nil {
		errResp(w, "隧道不存在")
		return
	}
	if t.Status != 1 {
		errResp(w, "隧道已停用")
		return
	}

	// 端口校验：入端口在入口节点范围内且未被占用
	inNode, _ := s.DB.GetNode(t.InNodeID)
	if inNode != nil && (in.InPort < inNode.PortStart || in.InPort > inNode.PortEnd) {
		errResp(w, fmt.Sprintf("入口端口需在 %d-%d 范围内", inNode.PortStart, inNode.PortEnd))
		return
	}
	if used := s.usedPortsOnNode(t.InNodeID); containsInt(used, in.InPort) {
		errResp(w, "入口端口已被占用")
		return
	}

	// 隧道转发：出口端口
	outPort := in.OutPort
	if t.Type == 2 {
		outNode, _ := s.DB.GetNode(t.OutNodeID)
		if outNode != nil && (outPort < outNode.PortStart || outPort > outNode.PortEnd) {
			errResp(w, fmt.Sprintf("出口端口需在 %d-%d 范围内", outNode.PortStart, outNode.PortEnd))
			return
		}
		if used := s.usedPortsOnNode(t.OutNodeID); containsInt(used, outPort) {
			errResp(w, "出口端口已被占用")
			return
		}
	} else {
		outPort = 0
	}

	if strings.TrimSpace(in.RemoteAddr) == "" {
		errResp(w, "目标地址不能为空")
		return
	}
	if in.Strategy == "" {
		in.Strategy = "fifo"
	}

	res, err := s.DB.Exec(`INSERT INTO forward(tunnel_id,user_id,user_tunnel_id,name,in_port,out_port,remote_addr,strategy,status,created_at)
		VALUES(?,?,?,?,?,?,?,?,1,?)`,
		in.TunnelID, userID, userTunnelID, in.Name, in.InPort, outPort, strings.TrimSpace(in.RemoteAddr), in.Strategy, store.Now())
	if err != nil {
		errResp(w, err.Error())
		return
	}
	id, _ := res.LastInsertId()
	f, _ := s.DB.GetForward(id)
	if f == nil {
		errResp(w, "创建失败")
		return
	}
	// 部署
	if err := s.M.DeployForward(f); err != nil {
		s.Hub.MarkDirty(t.InNodeID)
		if t.Type == 2 {
			s.Hub.MarkDirty(t.OutNodeID)
		}
	}
	ok(w, f)
}

// usedPortsOnNode 节点上已被占用的端口（入口或出口）
func (s *Server) usedPortsOnNode(nodeID int64) map[int]bool {
	used := map[int]bool{}
	rows, err := s.DB.Query(`SELECT f.in_port, f.out_port, f.out_port IS NULL, t.in_node_id, t.out_node_id
		FROM forward f JOIN tunnel t ON f.tunnel_id=t.id WHERE t.in_node_id=? OR t.out_node_id=?`, nodeID, nodeID)
	if err != nil {
		return used
	}
	defer rows.Close()
	for rows.Next() {
		var inP, outP int
		var outNull bool
		var inN, outN int64
		if err := rows.Scan(&inP, &outP, &outNull, &inN, &outN); err != nil {
			continue
		}
		if inN == int64(nodeID) {
			used[inP] = true
		}
		if outN == int64(nodeID) && !outNull && outP > 0 {
			used[outP] = true
		}
	}
	return used
}

func containsInt(m map[int]bool, v int) bool { return m[v] }

func (s *Server) updateForward(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	var in store.Forward
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	old, err := s.DB.GetForward(id)
	if err != nil {
		errResp(w, "转发不存在")
		return
	}
	if a.Role != 0 && old.UserID != a.UID {
		errResp(w, "只能修改自己的转发")
		return
	}
	name := in.Name
	if name == "" {
		name = old.Name
	}
	remote := in.RemoteAddr
	if remote == "" {
		remote = old.RemoteAddr
	}
	strategy := in.Strategy
	if strategy == "" {
		strategy = old.Strategy
	}
	status := old.Status
	if in.Status == 1 || in.Status == 0 {
		status = in.Status
	}

	_, err = s.DB.Exec(`UPDATE forward SET name=?,remote_addr=?,strategy=?,status=? WHERE id=?`,
		name, remote, strategy, status, id)
	if err != nil {
		errResp(w, err.Error())
		return
	}
	f, _ := s.DB.GetForward(id)

	// 状态切换
	if old.Status == 1 && status != 1 {
		s.M.PauseForward(f)
	} else if old.Status != 1 && status == 1 {
		s.M.ResumeForward(f)
	} else if status == 1 {
		// 参数变化：重下发（Update 语义用 Delete+Add 简化，gost Update 在原版也这么兜底）
		s.M.UndeployForward(old)
		if err := s.M.DeployForward(f); err != nil {
			s.Hub.MarkDirty(tunnelInNode(s.DB, f))
		}
	}
	ok(w, f)
}

func (s *Server) deleteForward(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	old, err := s.DB.GetForward(id)
	if err != nil {
		errResp(w, "转发不存在")
		return
	}
	if a.Role != 0 && old.UserID != a.UID {
		errResp(w, "只能删除自己的转发")
		return
	}
	s.M.UndeployForward(old)
	s.DB.Exec(`DELETE FROM forward WHERE id=?`, id)
	ok(w, nil)
}

// ---- 用户（管理员） ----

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	us, err := s.DB.ListUsers()
	if err != nil {
		errResp(w, err.Error())
		return
	}
	if us == nil {
		us = []store.User{}
	}
	ok(w, us)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"` // MD5 后的哈希
		Role     int    `json:"role"`
		FlowGB   int64  `json:"flow_gb"`
		Num      int64  `json:"num"`
		ExpTime  int64  `json:"exp_time"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	if in.Username == "" || in.Password == "" {
		errResp(w, "用户名和密码不能为空")
		return
	}
	res, err := s.DB.Exec(`INSERT INTO user(username,pwd_hash,role,exp_time,flow_gb,num,status,created_at) VALUES(?,?,?,?,?,?,1,?)`,
		in.Username, normPwd(in.Password), in.Role, in.ExpTime, in.FlowGB, in.Num, store.Now())
	if err != nil {
		errResp(w, "创建失败（用户名可能重复）")
		return
	}
	id, _ := res.LastInsertId()
	u, _ := s.DB.GetUser(id)
	ok(w, u)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	var in struct {
		Password string `json:"password"`
		FlowGB   *int64 `json:"flow_gb"`
		Num      *int64 `json:"num"`
		ExpTime  *int64 `json:"exp_time"`
		Status   *int   `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	if in.Password != "" {
		s.DB.Exec(`UPDATE user SET pwd_hash=? WHERE id=?`, normPwd(in.Password), id)
	}
	if in.FlowGB != nil {
		s.DB.Exec(`UPDATE user SET flow_gb=? WHERE id=?`, *in.FlowGB, id)
	}
	if in.Num != nil {
		s.DB.Exec(`UPDATE user SET num=? WHERE id=?`, *in.Num, id)
	}
	if in.ExpTime != nil {
		s.DB.Exec(`UPDATE user SET exp_time=? WHERE id=?`, *in.ExpTime, id)
	}
	if in.Status != nil {
		s.DB.Exec(`UPDATE user SET status=? WHERE id=?`, *in.Status, id)
		if *in.Status != 1 {
			s.M.PauseUserForwards(id)
		}
	}
	u, _ := s.DB.GetUser(id)
	ok(w, u)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	if id == a.UID {
		errResp(w, "不能删除自己")
		return
	}
	var cnt int
	s.DB.QueryRow(`SELECT COUNT(*) FROM forward WHERE user_id=?`, id).Scan(&cnt)
	if cnt > 0 {
		errResp(w, "该用户名下仍有转发，先删除")
		return
	}
	s.DB.Exec(`DELETE FROM user_tunnel WHERE user_id=?`, id)
	s.DB.Exec(`DELETE FROM user WHERE id=?`, id)
	ok(w, nil)
}

// resetUserFlow 手动重置用户用量
func (s *Server) resetUserFlow(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	s.DB.Exec(`UPDATE user SET in_flow=0,out_flow=0 WHERE id=?`, id)
	s.DB.Exec(`UPDATE user_tunnel SET in_flow=0,out_flow=0 WHERE user_id=?`, id)
	ok(w, nil)
}

// ---- 用户-隧道授权（管理员） ----

func (s *Server) listUserTunnels(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	uid, _ := strconv.ParseInt(r.URL.Query().Get("user_id"), 10, 64)
	uts, err := s.DB.ListUserTunnels(uid)
	if err != nil {
		errResp(w, err.Error())
		return
	}
	if uts == nil {
		uts = []store.UserTunnel{}
	}
	ok(w, uts)
}

func (s *Server) createUserTunnel(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	var in store.UserTunnel
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	res, err := s.DB.Exec(`INSERT INTO user_tunnel(user_id,tunnel_id,num,flow_gb,exp_time,status) VALUES(?,?,?,?,?,1)
		ON CONFLICT(user_id,tunnel_id) DO UPDATE SET num=excluded.num,flow_gb=excluded.flow_gb,exp_time=excluded.exp_time,status=1`,
		in.UserID, in.TunnelID, in.Num, in.FlowGB, in.ExpTime)
	if err != nil {
		errResp(w, err.Error())
		return
	}
	id, _ := res.LastInsertId()
	ok(w, map[string]any{"id": id})
}

func (s *Server) updateUserTunnel(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	var in struct {
		Num     *int64 `json:"num"`
		FlowGB  *int64 `json:"flow_gb"`
		ExpTime *int64 `json:"exp_time"`
		Status  *int   `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		errResp(w, "参数错误")
		return
	}
	ut, _ := s.DB.GetUserTunnel(id)
	if ut == nil {
		errResp(w, "记录不存在")
		return
	}
	if in.Num != nil {
		s.DB.Exec(`UPDATE user_tunnel SET num=? WHERE id=?`, *in.Num, id)
	}
	if in.FlowGB != nil {
		s.DB.Exec(`UPDATE user_tunnel SET flow_gb=? WHERE id=?`, *in.FlowGB, id)
	}
	if in.ExpTime != nil {
		s.DB.Exec(`UPDATE user_tunnel SET exp_time=? WHERE id=?`, *in.ExpTime, id)
	}
	if in.Status != nil {
		s.DB.Exec(`UPDATE user_tunnel SET status=? WHERE id=?`, *in.Status, id)
		if *in.Status != 1 {
			s.M.PauseUserTunnelForwards(ut.UserID, ut.TunnelID)
		}
	}
	ok(w, nil)
}

func (s *Server) deleteUserTunnel(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	id := pathID(r)
	ut, _ := s.DB.GetUserTunnel(id)
	if ut == nil {
		errResp(w, "记录不存在")
		return
	}
	var cnt int
	s.DB.QueryRow(`SELECT COUNT(*) FROM forward WHERE user_tunnel_id=?`, id).Scan(&cnt)
	if cnt > 0 {
		errResp(w, "该授权下仍有转发，先删除")
		return
	}
	s.DB.Exec(`DELETE FROM user_tunnel WHERE id=?`, id)
	ok(w, nil)
}

// ---- 仪表板 ----

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, a ctxAuth) {
	nodes, _ := s.DB.ListNodes()
	nodeTotal := len(nodes)
	// 在线数以内存连接表为准，与节点列表口径一致
	nodeOnline := 0
	for _, n := range nodes {
		if s.Hub.Online(n.ID) {
			nodeOnline++
		}
	}

	var fwTotal, fwRunning int
	var userFlowIn, userFlowOut int64
	if a.Role == 0 {
		s.DB.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN status=1 THEN 1 ELSE 0 END),0) FROM forward`).Scan(&fwTotal, &fwRunning)
		s.DB.QueryRow(`SELECT COALESCE(SUM(in_flow),0), COALESCE(SUM(out_flow),0) FROM user`).Scan(&userFlowIn, &userFlowOut)
	} else {
		s.DB.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN status=1 THEN 1 ELSE 0 END),0) FROM forward WHERE user_id=?`, a.UID).Scan(&fwTotal, &fwRunning)
		s.DB.QueryRow(`SELECT in_flow, out_flow FROM user WHERE id=?`, a.UID).Scan(&userFlowIn, &userFlowOut)
	}

	curve, _ := s.DB.ListFlowHour(24)
	ok(w, map[string]any{
		"node_total": nodeTotal, "node_online": nodeOnline,
		"forward_total": fwTotal, "forward_running": fwRunning,
		"in_flow": userFlowIn, "out_flow": userFlowOut,
		"curve": curve,
	})
}

func nonEmpty(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func nonEmptyInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func nonEmptyRatio(v float64) float64 {
	if v <= 0 {
		return 1
	}
	return v
}

// ---- 路由注册 ----

func (s *Server) Register(mux *http.ServeMux) {
	// 节点通道（协议端点）
	mux.Handle("/system-info", s.Hub.Handler())
	mux.HandleFunc("/flow/upload", s.Handler.Upload)
	mux.HandleFunc("/flow/config", s.Handler.ConfigReport)

	// 管理端
	mux.HandleFunc("/api/login", s.login)
	mux.HandleFunc("/api/me", s.auth(s.me))
	mux.HandleFunc("/api/dashboard", s.auth(s.dashboard))

	mux.HandleFunc("/api/nodes", s.auth(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodPost {
			s.adminOnly(s.createNode)(w, r)
		} else {
			s.adminOnly(s.listNodes)(w, r)
		}
	}))
	mux.HandleFunc("/api/nodes/", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/nodes/")
		switch {
		case strings.HasSuffix(rest, "/install"):
			s.nodeInstallCmd(w, r, a)
		case rest != "":
			if r.Method == http.MethodDelete {
				s.deleteNode(w, r, a)
			} else {
				s.updateNode(w, r, a)
			}
		}
	}))
	mux.HandleFunc("/api/settings/panel-addr", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodPost {
			s.setPanelAddr(w, r, a)
		} else {
			s.getPanelAddr(w, r, a)
		}
	}))
	mux.HandleFunc("/api/settings/gh-proxy", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodPost {
			s.ghProxySet(w, r, a)
		} else {
			s.ghProxyGet(w, r, a)
		}
	}))

	mux.HandleFunc("/api/tunnels", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodPost {
			s.createTunnel(w, r, a)
		} else {
			s.listTunnels(w, r, a)
		}
	}))
	mux.HandleFunc("/api/tunnels/", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodDelete {
			s.deleteTunnel(w, r, a)
		} else {
			s.updateTunnel(w, r, a)
		}
	}))

	mux.HandleFunc("/api/forwards", s.auth(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodPost {
			s.createForward(w, r, a)
		} else {
			s.listForwards(w, r, a)
		}
	}))
	mux.HandleFunc("/api/forwards/", s.auth(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodDelete {
			s.deleteForward(w, r, a)
		} else {
			s.updateForward(w, r, a)
		}
	}))

	mux.HandleFunc("/api/users", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodPost {
			s.createUser(w, r, a)
		} else {
			s.listUsers(w, r, a)
		}
	}))
	mux.HandleFunc("/api/users/", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/users/")
		if strings.HasSuffix(rest, "/reset-flow") {
			s.resetUserFlow(w, r, a)
		} else if r.Method == http.MethodDelete {
			s.deleteUser(w, r, a)
		} else {
			s.updateUser(w, r, a)
		}
	}))

	mux.HandleFunc("/api/usertunnels", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodPost {
			s.createUserTunnel(w, r, a)
		} else {
			s.listUserTunnels(w, r, a)
		}
	}))
	mux.HandleFunc("/api/usertunnels/", s.adminOnly(func(w http.ResponseWriter, r *http.Request, a ctxAuth) {
		if r.Method == http.MethodDelete {
			s.deleteUserTunnel(w, r, a)
		} else {
			s.updateUserTunnel(w, r, a)
		}
	}))

	log.SetFlags(log.LstdFlags | log.Lshortfile)
}
