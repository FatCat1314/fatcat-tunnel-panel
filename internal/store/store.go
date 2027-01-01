// Package store：SQLite 存储层（纯 Go 驱动，无 CGO）
package store

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type DB struct {
	*sql.DB
}

func Open(path string) (*DB, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2) // 单写者：小池子避免 SQLITE_BUSY
	db.SetMaxIdleConns(2)
	s := &DB{db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (d *DB) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS node (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			secret TEXT NOT NULL UNIQUE,
			server_ip TEXT DEFAULT '',
			port_start INTEGER DEFAULT 0,
			port_end INTEGER DEFAULT 0,
			status INTEGER DEFAULT 0,
			version TEXT DEFAULT '',
			cpu REAL DEFAULT 0, mem REAL DEFAULT 0,
			net_in INTEGER DEFAULT 0, net_out INTEGER DEFAULT 0,
			last_rx INTEGER DEFAULT 0, last_tx INTEGER DEFAULT 0,
			last_seen INTEGER DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS tunnel (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			type INTEGER NOT NULL DEFAULT 1,
			in_node_id INTEGER NOT NULL,
			out_node_id INTEGER,
			in_port_start INTEGER DEFAULT 0, in_port_end INTEGER DEFAULT 0,
			out_port_start INTEGER DEFAULT 0, out_port_end INTEGER DEFAULT 0,
			protocol TEXT DEFAULT 'tls',
			listen_addr TEXT DEFAULT '0.0.0.0',
			flow_mode INTEGER DEFAULT 1,
			traffic_ratio REAL DEFAULT 1,
			status INTEGER DEFAULT 1,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			pwd_hash TEXT NOT NULL,
			role INTEGER NOT NULL DEFAULT 1,
			exp_time INTEGER NOT NULL DEFAULT 0,
			flow_gb INTEGER DEFAULT 0,
			in_flow INTEGER DEFAULT 0, out_flow INTEGER DEFAULT 0,
			flow_reset_time INTEGER DEFAULT 0,
			num INTEGER DEFAULT 0,
			status INTEGER DEFAULT 1,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_tunnel (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			tunnel_id INTEGER NOT NULL,
			num INTEGER DEFAULT 0,
			flow_gb INTEGER DEFAULT 0,
			in_flow INTEGER DEFAULT 0, out_flow INTEGER DEFAULT 0,
			exp_time INTEGER NOT NULL DEFAULT 0,
			status INTEGER DEFAULT 1,
			UNIQUE(user_id, tunnel_id)
		)`,
		`CREATE TABLE IF NOT EXISTS forward (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			tunnel_id INTEGER NOT NULL,
			user_id INTEGER NOT NULL DEFAULT 1,
			user_tunnel_id INTEGER DEFAULT 0,
			name TEXT NOT NULL,
			in_port INTEGER NOT NULL,
			out_port INTEGER,
			remote_addr TEXT NOT NULL,
			strategy TEXT DEFAULT 'fifo',
			status INTEGER DEFAULT 1,
			in_flow INTEGER DEFAULT 0, out_flow INTEGER DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_tunnel ON forward(tunnel_id)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_user ON forward(user_id)`,
		`CREATE TABLE IF NOT EXISTS flow_hour (
			hour TEXT PRIMARY KEY,
			bytes INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS setting ( key TEXT PRIMARY KEY, value TEXT )`,
	}
	for _, q := range stmts {
		if _, err := d.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

// ---- 实体 ----

type Node struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	Secret    string  `json:"secret"`
	ServerIP  string  `json:"server_ip"`
	PortStart int     `json:"port_start"`
	PortEnd   int     `json:"port_end"`
	Status    int     `json:"status"`
	Version   string  `json:"version"`
	CPU       float64 `json:"cpu"`
	Mem       float64 `json:"mem"`
	NetIn     int64   `json:"net_in"`
	NetOut    int64   `json:"net_out"`
	LastSeen  int64   `json:"last_seen"`
	CreatedAt int64   `json:"created_at"`
}

type Tunnel struct {
	ID           int64   `json:"id"`
	Name         string  `json:"name"`
	Type         int     `json:"type"` // 1 端口转发 2 隧道转发
	InNodeID     int64   `json:"in_node_id"`
	OutNodeID    int64   `json:"out_node_id"`
	InPortStart  int     `json:"in_port_start"`
	InPortEnd    int     `json:"in_port_end"`
	OutPortStart int     `json:"out_port_start"`
	OutPortEnd   int     `json:"out_port_end"`
	Protocol     string  `json:"protocol"`
	ListenAddr   string  `json:"listen_addr"`
	FlowMode     int     `json:"flow_mode"` // 1 单向 2 双向
	TrafficRatio float64 `json:"traffic_ratio"`
	Status       int     `json:"status"`
	CreatedAt    int64   `json:"created_at"`
}

type Forward struct {
	ID           int64  `json:"id"`
	TunnelID     int64  `json:"tunnel_id"`
	UserID       int64  `json:"user_id"`
	UserTunnelID int64  `json:"user_tunnel_id"`
	Name         string `json:"name"`
	InPort       int    `json:"in_port"`
	OutPort      int    `json:"out_port"`
	RemoteAddr   string `json:"remote_addr"`
	Strategy     string `json:"strategy"`
	Status       int    `json:"status"`
	InFlow       int64  `json:"in_flow"`
	OutFlow      int64  `json:"out_flow"`
	CreatedAt    int64  `json:"created_at"`
	// 关联展示字段（查询时填充）
	TunnelName  string `json:"tunnel_name,omitempty"`
	UserName    string `json:"user_name,omitempty"`
	TunnelType  int    `json:"tunnel_type,omitempty"`
}

type User struct {
	ID            int64  `json:"id"`
	Username      string `json:"username"`
	PwdHash       string `json:"-"`
	Role          int    `json:"role"`
	ExpTime       int64  `json:"exp_time"` // 0 = 永不过期
	FlowGB        int64  `json:"flow_gb"`  // 0 = 无限
	InFlow        int64  `json:"in_flow"`
	OutFlow       int64  `json:"out_flow"`
	FlowResetTime int    `json:"flow_reset_time"` // 0 = 每日重置
	Num           int64  `json:"num"`             // 0 = 无限
	Status        int    `json:"status"`
	CreatedAt     int64  `json:"created_at"`
}

type UserTunnel struct {
	ID        int64  `json:"id"`
	UserID    int64  `json:"user_id"`
	TunnelID  int64  `json:"tunnel_id"`
	Num       int64  `json:"num"`
	FlowGB    int64  `json:"flow_gb"`
	InFlow    int64  `json:"in_flow"`
	OutFlow   int64  `json:"out_flow"`
	ExpTime   int64  `json:"exp_time"`
	Status    int    `json:"status"`
	TunnelName string `json:"tunnel_name,omitempty"`
}

func Now() int64 { return time.Now().UnixMilli() }

// ---- 通用查询 ----

func (d *DB) ListNodes() ([]Node, error) {
	rows, err := d.Query(`SELECT id,name,secret,server_ip,port_start,port_end,status,version,cpu,mem,net_in,net_out,last_seen,created_at FROM node ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		if err := rows.Scan(&n.ID, &n.Name, &n.Secret, &n.ServerIP, &n.PortStart, &n.PortEnd, &n.Status, &n.Version, &n.CPU, &n.Mem, &n.NetIn, &n.NetOut, &n.LastSeen, &n.CreatedAt); err == nil {
			out = append(out, n)
		}
	}
	return out, nil
}

func (d *DB) GetNode(id int64) (*Node, error) {
	n := &Node{}
	err := d.QueryRow(`SELECT id,name,secret,server_ip,port_start,port_end,status,version,cpu,mem,net_in,net_out,last_seen,created_at FROM node WHERE id=?`, id).
		Scan(&n.ID, &n.Name, &n.Secret, &n.ServerIP, &n.PortStart, &n.PortEnd, &n.Status, &n.Version, &n.CPU, &n.Mem, &n.NetIn, &n.NetOut, &n.LastSeen, &n.CreatedAt)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (d *DB) GetNodeBySecret(secret string) (*Node, error) {
	n := &Node{}
	err := d.QueryRow(`SELECT id,name,secret,server_ip,port_start,port_end,status,version,cpu,mem,net_in,net_out,last_seen,created_at FROM node WHERE secret=?`, secret).
		Scan(&n.ID, &n.Name, &n.Secret, &n.ServerIP, &n.PortStart, &n.PortEnd, &n.Status, &n.Version, &n.CPU, &n.Mem, &n.NetIn, &n.NetOut, &n.LastSeen, &n.CreatedAt)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (d *DB) ListTunnels() ([]Tunnel, error) {
	rows, err := d.Query(`SELECT id,name,type,in_node_id,out_node_id,in_port_start,in_port_end,out_port_start,out_port_end,protocol,listen_addr,flow_mode,traffic_ratio,status,created_at FROM tunnel ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tunnel
	for rows.Next() {
		var t Tunnel
		if err := rows.Scan(&t.ID, &t.Name, &t.Type, &t.InNodeID, &t.OutNodeID, &t.InPortStart, &t.InPortEnd, &t.OutPortStart, &t.OutPortEnd, &t.Protocol, &t.ListenAddr, &t.FlowMode, &t.TrafficRatio, &t.Status, &t.CreatedAt); err != nil {
			return nil, fmt.Errorf("隧道行扫描失败: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) GetTunnel(id int64) (*Tunnel, error) {
	t := &Tunnel{}
	err := d.QueryRow(`SELECT id,name,type,in_node_id,out_node_id,in_port_start,in_port_end,out_port_start,out_port_end,protocol,listen_addr,flow_mode,traffic_ratio,status,created_at FROM tunnel WHERE id=?`, id).
		Scan(&t.ID, &t.Name, &t.Type, &t.InNodeID, &t.OutNodeID, &t.InPortStart, &t.InPortEnd, &t.OutPortStart, &t.OutPortEnd, &t.Protocol, &t.ListenAddr, &t.FlowMode, &t.TrafficRatio, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

const forwardCols = `f.id,f.tunnel_id,f.user_id,f.user_tunnel_id,f.name,f.in_port,f.out_port,f.remote_addr,f.strategy,f.status,f.in_flow,f.out_flow,f.created_at,
	COALESCE(t.name,''),COALESCE(u.username,''),COALESCE(t.type,0)`

const forwardFrom = `forward f LEFT JOIN tunnel t ON f.tunnel_id=t.id LEFT JOIN user u ON f.user_id=u.id`

func scanForward(r interface{ Scan(...any) error }) (*Forward, error) {
	f := &Forward{}
	err := r.Scan(&f.ID, &f.TunnelID, &f.UserID, &f.UserTunnelID, &f.Name, &f.InPort, &f.OutPort, &f.RemoteAddr, &f.Strategy, &f.Status, &f.InFlow, &f.OutFlow, &f.CreatedAt, &f.TunnelName, &f.UserName, &f.TunnelType)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (d *DB) ListForwards(userID int64, tunnelID int64) ([]Forward, error) {
	q := "SELECT " + forwardCols + " FROM " + forwardFrom + " WHERE 1=1"
	args := []any{}
	if userID > 0 {
		q += " AND f.user_id=?"
		args = append(args, userID)
	}
	if tunnelID > 0 {
		q += " AND f.tunnel_id=?"
		args = append(args, tunnelID)
	}
	q += " ORDER BY f.tunnel_id, f.id"
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Forward
	for rows.Next() {
		if f, err := scanForward(rows); err == nil {
			out = append(out, *f)
		}
	}
	return out, nil
}

func (d *DB) GetForward(id int64) (*Forward, error) {
	return scanForward(d.QueryRow("SELECT "+forwardCols+" FROM "+forwardFrom+" WHERE f.id=?", id))
}

func (d *DB) ListUsers() ([]User, error) {
	rows, err := d.Query(`SELECT id,username,role,COALESCE(exp_time,0),flow_gb,in_flow,out_flow,flow_reset_time,num,status,created_at FROM user ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.ExpTime, &u.FlowGB, &u.InFlow, &u.OutFlow, &u.FlowResetTime, &u.Num, &u.Status, &u.CreatedAt); err == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

func (d *DB) GetUser(id int64) (*User, error) {
	u := &User{}
	err := d.QueryRow(`SELECT id,username,pwd_hash,role,COALESCE(exp_time,0),flow_gb,in_flow,out_flow,flow_reset_time,num,status,created_at FROM user WHERE id=?`, id).
		Scan(&u.ID, &u.Username, &u.PwdHash, &u.Role, &u.ExpTime, &u.FlowGB, &u.InFlow, &u.OutFlow, &u.FlowResetTime, &u.Num, &u.Status, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (d *DB) GetUserByName(username string) (*User, error) {
	u := &User{}
	err := d.QueryRow(`SELECT id,username,pwd_hash,role,COALESCE(exp_time,0),flow_gb,in_flow,out_flow,flow_reset_time,num,status,created_at FROM user WHERE username=?`, username).
		Scan(&u.ID, &u.Username, &u.PwdHash, &u.Role, &u.ExpTime, &u.FlowGB, &u.InFlow, &u.OutFlow, &u.FlowResetTime, &u.Num, &u.Status, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (d *DB) ListUserTunnels(userID int64) ([]UserTunnel, error) {
	q := `SELECT ut.id,ut.user_id,ut.tunnel_id,ut.num,ut.flow_gb,ut.in_flow,ut.out_flow,COALESCE(ut.exp_time,0),ut.status,COALESCE(t.name,'')
		FROM user_tunnel ut LEFT JOIN tunnel t ON ut.tunnel_id=t.id`
	args := []any{}
	if userID > 0 {
		q += " WHERE ut.user_id=?"
		args = append(args, userID)
	}
	q += " ORDER BY ut.id"
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserTunnel
	for rows.Next() {
		var ut UserTunnel
		if err := rows.Scan(&ut.ID, &ut.UserID, &ut.TunnelID, &ut.Num, &ut.FlowGB, &ut.InFlow, &ut.OutFlow, &ut.ExpTime, &ut.Status, &ut.TunnelName); err == nil {
			out = append(out, ut)
		}
	}
	return out, nil
}

func (d *DB) GetUserTunnelByUserTunnel(userID, tunnelID int64) (*UserTunnel, error) {
	ut := &UserTunnel{}
	err := d.QueryRow(`SELECT id,user_id,tunnel_id,num,flow_gb,in_flow,out_flow,COALESCE(exp_time,0),status,'' FROM user_tunnel WHERE user_id=? AND tunnel_id=?`, userID, tunnelID).
		Scan(&ut.ID, &ut.UserID, &ut.TunnelID, &ut.Num, &ut.FlowGB, &ut.InFlow, &ut.OutFlow, &ut.ExpTime, &ut.Status, &ut.TunnelName)
	if err != nil {
		return nil, err
	}
	return ut, nil
}

func (d *DB) GetUserTunnel(id int64) (*UserTunnel, error) {
	ut := &UserTunnel{}
	err := d.QueryRow(`SELECT id,user_id,tunnel_id,num,flow_gb,in_flow,out_flow,COALESCE(exp_time,0),status,'' FROM user_tunnel WHERE id=?`, id).
		Scan(&ut.ID, &ut.UserID, &ut.TunnelID, &ut.Num, &ut.FlowGB, &ut.InFlow, &ut.OutFlow, &ut.ExpTime, &ut.Status, &ut.TunnelName)
	if err != nil {
		return nil, err
	}
	return ut, nil
}

// Setting 读写键值
func (d *DB) GetSetting(key string) (string, error) {
	var v string
	err := d.QueryRow(`SELECT value FROM setting WHERE key=?`, key).Scan(&v)
	return v, err
}

func (d *DB) SetSetting(key, value string) error {
	_, err := d.Exec(`INSERT INTO setting(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// AddFlowHour 累加小时流量
func (d *DB) AddFlowHour(hour string, bytes int64) error {
	_, err := d.Exec(`INSERT INTO flow_hour(hour,bytes) VALUES(?,?) ON CONFLICT(hour) DO UPDATE SET bytes=bytes+excluded.bytes`, hour, bytes)
	return err
}

func (d *DB) ListFlowHour(hours int) ([]map[string]any, error) {
	rows, err := d.Query(`SELECT hour,bytes FROM flow_hour ORDER BY hour DESC LIMIT ?`, hours)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var h string
		var b int64
		if err := rows.Scan(&h, &b); err == nil {
			out = append(out, map[string]any{"hour": h, "bytes": b})
		}
	}
	return out, nil
}
