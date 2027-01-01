// 肥喵中转面板 fatcat-tunnel-panel
// 单二进制：管理 UI + REST API + 节点 WS 通道 + 流量上报，全走一个端口
package main

import (
	"crypto/md5"
	"embed"
	"encoding/hex"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"time"

	"fatcat-tunnel-panel/internal/agent"
	"fatcat-tunnel-panel/internal/api"
	"fatcat-tunnel-panel/internal/flowapi"
	"fatcat-tunnel-panel/internal/importer"
	"fatcat-tunnel-panel/internal/manager"
	"fatcat-tunnel-panel/internal/store"
)

//go:embed web
var webFS embed.FS

func main() {
	addr := flag.String("addr", ":8080", "监听地址:端口")
	dbPath := flag.String("db", "panel.db", "SQLite 数据库文件路径")
	importFiles := flag.String("import", "", "老面板 mysqldump 文件（逗号分隔）导入后退出")
	initOnly := flag.Bool("init", false, "仅初始化管理员账号后退出（配合一键安装）")
	adminUser := flag.String("admin-user", os.Getenv("ADMIN_USER"), "首次初始化的管理员用户名（默认 admin）")
	adminPass := flag.String("admin-pass", os.Getenv("ADMIN_PASS"), "首次初始化的管理员密码（默认 admin）")
	flag.Parse()

	db, err := store.Open(*dbPath)
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}

	// 导入模式
	if *importFiles != "" {
		var files []string
		for _, f := range splitComma(*importFiles) {
			files = append(files, f)
		}
		if err := importer.Import(db, files); err != nil {
			log.Fatalf("导入失败: %v", err)
		}
		return
	}

	// 空库初始化：创建管理员（账号密码由安装参数指定，默认 admin/admin）
	var userCnt int
	db.QueryRow(`SELECT COUNT(*) FROM user`).Scan(&userCnt)
	if userCnt == 0 {
		u := *adminUser
		if u == "" {
			u = "admin"
		}
		p := *adminPass
		if p == "" {
			p = "admin"
		}
		sum := md5.Sum([]byte(p))
		db.Exec(`INSERT INTO user(username,pwd_hash,role,exp_time,flow_gb,in_flow,out_flow,flow_reset_time,num,status,created_at) VALUES(?,?,0,0,0,0,0,0,0,1,?)`,
			u, hex.EncodeToString(sum[:]), store.Now())
		log.Printf("已创建管理员 %s / %s（请妥善保管，登录后可修改）", u, p)
	}
	if *initOnly {
		log.Printf("初始化完成")
		return
	}

	hub := agent.NewHub(db)
	m := &manager.Manager{DB: db, Hub: hub}
	hub.ResyncFn = m.DeployNodeForwards // 节点重连时补发配置

	flowH := &flowapi.Handler{DB: db, M: m}
	apiS := &api.Server{DB: db, Hub: hub, M: m, Handler: flowH}

	mux := http.NewServeMux()
	apiS.Register(mux)

	// 静态 UI
	sub, err := fs.Sub(webFS, "web")
	if err == nil {
		mux.Handle("/", http.FileServer(http.FS(sub)))
	}

	// 每日重置（对齐原版 ResetFlowAsync：0 点清零每日重置用户的用量）
	go dailyResetLoop(db)

	log.Printf("肥喵中转面板启动，监听 %s", *addr)
	srv := &http.Server{
		Addr:    *addr,
		Handler: mux,
	}
	log.Fatal(srv.ListenAndServe())
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == ',' || c == ' ' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func dailyResetLoop(db *store.DB) {
	lastDay := ""
	for {
		day := time.Now().Format("2006-01-02")
		if lastDay != "" && day != lastDay {
			res, err := db.Exec(`UPDATE user SET in_flow=0, out_flow=0 WHERE flow_reset_time=0`)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					log.Printf("[reset] 每日重置：%d 个用户用量清零", n)
				}
			}
			db.Exec(`UPDATE user_tunnel SET in_flow=0, out_flow=0 WHERE id IN (
				SELECT ut.id FROM user_tunnel ut JOIN user u ON ut.user_id=u.id WHERE u.flow_reset_time=0)`)
		}
		lastDay = day
		time.Sleep(60 * time.Second)
	}
}
