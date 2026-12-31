// Package importer：老面板 mysqldump 导入
// 用法：fatcat-tunnel-panel -import /path/flux_export.sql[,/path/user_export.sql]
// 排除规则：节点 9（广新IX，离线）及其隧道 13、相关转发与授权
package importer

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"fatcat-tunnel-panel/internal/store"
)

var excludeNodeIDs = map[int64]bool{9: true}
var excludeTunnelIDs = map[int64]bool{13: true}

// Import 从 mysqldump 文件导入
func Import(db *store.DB, files []string) error {
	// 检查是否已导入过
	var cnt int
	db.QueryRow(`SELECT COUNT(*) FROM user`).Scan(&cnt)
	if cnt > 0 {
		return fmt.Errorf("数据库已有数据（%d 个用户），拒绝重复导入。如需重新导入请先清空数据库", cnt)
	}

	for _, file := range files {
		if err := importFile(db, file); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}

	// 汇总
	var nNode, nTunnel, nUser, nUT, nFw int
	db.QueryRow(`SELECT COUNT(*) FROM node`).Scan(&nNode)
	db.QueryRow(`SELECT COUNT(*) FROM tunnel`).Scan(&nTunnel)
	db.QueryRow(`SELECT COUNT(*) FROM user`).Scan(&nUser)
	db.QueryRow(`SELECT COUNT(*) FROM user_tunnel`).Scan(&nUT)
	db.QueryRow(`SELECT COUNT(*) FROM forward`).Scan(&nFw)
	log.Printf("[import] 完成：节点=%d 隧道=%d 用户=%d 授权=%d 转发=%d", nNode, nTunnel, nUser, nUT, nFw)
	return nil
}

func importFile(db *store.DB, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// 先解析收集所有行，再按依赖顺序写入（forward 依赖 user_tunnel，dump 里顺序相反）
	collected := map[string][][]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<22), 1<<22) // 单行 INSERT 很大
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "INSERT INTO `") {
			continue
		}
		table := line[13 : strings.IndexByte(line[13:], '`')+13]
		valuesPart := line[strings.Index(line, "VALUES ")+7:]
		valuesPart = strings.TrimSuffix(valuesPart, ";")

		rows, err := parseTuples(valuesPart)
		if err != nil {
			return fmt.Errorf("解析 %s: %w", table, err)
		}
		collected[table] = append(collected[table], rows...)
	}
	if err := sc.Err(); err != nil {
		return err
	}

	// 依赖顺序：node → tunnel → user → user_tunnel → forward
	order := []string{"node", "tunnel", "user", "user_tunnel", "forward"}
	for _, table := range order {
		for _, row := range collected[table] {
			if err := insertRow(db, table, row); err != nil {
				return fmt.Errorf("写入 %s: %w", table, err)
			}
		}
		if n := len(collected[table]); n > 0 {
			log.Printf("[import] %s: %d 行", table, n)
		}
	}
	return nil
}

// insertRow 按老库列序写入新库
func insertRow(db *store.DB, table string, row []string) error {
	switch table {
	case "node":
		// id,name,secret,ip,server_ip,port_sta,port_end,version,created_time,updated_time,status
		id := num(row[0])
		if excludeNodeIDs[id] {
			return nil
		}
		_, err := db.Exec(`INSERT INTO node(id,name,secret,server_ip,port_start,port_end,status,version,created_at)
			VALUES(?,?,?,?,?,?,0,'',?)`,
			id, row[1], row[2], strings.TrimSpace(row[4]), int(num(row[5])), int(num(row[6])), store.Now())
		return err

	case "tunnel":
		// id,name,traffic_ratio,in_node_id,in_ip,out_node_id,out_ip,type,protocol,flow,tcp_listen_addr,udp_listen_addr,interface_name,created_time,updated_time,status
		id := num(row[0])
		inNodeID := num(row[3])
		outNodeID := num(row[5])
		if excludeTunnelIDs[id] || excludeNodeIDs[inNodeID] || excludeNodeIDs[outNodeID] {
			return nil
		}
		listenAddr := row[10]
		if listenAddr == "" {
			listenAddr = "0.0.0.0"
		}
		_, err := db.Exec(`INSERT INTO tunnel(id,name,type,in_node_id,out_node_id,in_port_start,in_port_end,out_port_start,out_port_end,protocol,listen_addr,flow_mode,traffic_ratio,status,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, row[1], int(num(row[7])), inNodeID, outNodeID, 0, 0, 0, 0,
			row[8], listenAddr, int(num(row[9])), numF(row[2]), statusOf(row[15]), store.Now())
		return err

	case "user":
		// id,user,pwd,role_id,exp_time,flow,in_flow,out_flow,flow_reset_time,num,created_time,updated_time,status
		_, err := db.Exec(`INSERT INTO user(id,username,pwd_hash,role,exp_time,flow_gb,in_flow,out_flow,flow_reset_time,num,status,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			num(row[0]), row[1], row[2], int(num(row[3])), num(row[4]), num(row[5]), num(row[6]), num(row[7]),
			int(num(row[8])), num(row[9]), statusOf(row[12]), store.Now())
		return err

	case "user_tunnel":
		// id,user_id,tunnel_id,speed_id,num,flow,in_flow,out_flow,flow_reset_time,exp_time,status
		id := num(row[0])
		tunnelID := num(row[2])
		if excludeTunnelIDs[tunnelID] {
			return nil
		}
		_, err := db.Exec(`INSERT INTO user_tunnel(id,user_id,tunnel_id,num,flow_gb,in_flow,out_flow,exp_time,status)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			id, num(row[1]), tunnelID, num(row[4]), num(row[5]), num(row[6]), num(row[7]), num(row[9]), statusOf(row[10]))
		return err

	case "forward":
		// id,user_id,user_name,name,tunnel_id,in_port,out_port,remote_addr,strategy,interface_name,in_flow,out_flow,created_time,updated_time,status,inx
		id := num(row[0])
		tunnelID := num(row[4])
		if excludeTunnelIDs[tunnelID] {
			return nil
		}
		// user_tunnel 归属：普通用户的转发需要对应 user_tunnel.id
		utID := int64(0)
		userID := num(row[1])
		if userID != 1 { // 管理员=1，userTunnelId=0
			var found int64
			if db.QueryRow(`SELECT id FROM user_tunnel WHERE user_id=? AND tunnel_id=?`, userID, tunnelID).Scan(&found) == nil {
				utID = found
			} else {
				log.Printf("[import] 跳过转发 %d：用户 %d 在隧道 %d 无授权记录", id, userID, tunnelID)
				return nil
			}
		}
		outPort := int64(0)
		if row[6] != "NULL" {
			outPort = num(row[6])
		}
		remote := row[7]
		if remote == "NULL" {
			remote = ""
		}
		strategy := row[8]
		if strategy == "NULL" || strategy == "" {
			strategy = "fifo"
		}
		_, err := db.Exec(`INSERT INTO forward(id,tunnel_id,user_id,user_tunnel_id,name,in_port,out_port,remote_addr,strategy,status,in_flow,out_flow,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, tunnelID, userID, utID, row[3], int(num(row[5])), int(outPort), remote, strategy,
			fwdStatus(row[14]), num(row[10]), num(row[11]), store.Now())
		return err
	}
	return nil
}

func statusOf(s string) int {
	if num(s) == 1 {
		return 1
	}
	return 0
}

// fwdStatus: 1=运行，0/-1=暂停
func fwdStatus(s string) int {
	if num(s) == 1 {
		return 1
	}
	return 0
}

func num(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "NULL" || s == "" {
		return 0
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

// numF：解析浮点数值（如流量倍率 1.0），失败回退到整数解析，再失败返回 0
func numF(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "NULL" || s == "" {
		return 0
	}
	if v, err := strconv.ParseFloat(s, 64); err == nil {
		return v
	}
	return float64(num(s))
}

// parseTuples 解析 VALUES (...),(...),... 支持单引号转义与 NULL
func parseTuples(s string) ([][]string, error) {
	var rows [][]string
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == ',') {
			i++
		}
		if i >= n {
			break
		}
		if s[i] != '(' {
			return nil, fmt.Errorf("第 %d 字符处应为 '('，实为 %q", i, s[i])
		}
		i++ // skip (
		var fields []string
		var cur strings.Builder
		inStr := false
		for i < n {
			c := s[i]
			if inStr {
				if c == '\\' && i+1 < n { // MySQL 转义
					next := s[i+1]
					switch next {
					case 'n':
						cur.WriteByte('\n')
					case 'r':
						cur.WriteByte('\r')
					case 't':
						cur.WriteByte('\t')
					case '0':
						// \0 跳过
					default:
						cur.WriteByte(next)
					}
					i += 2
					continue
				}
				if c == '\'' {
					// '' 转义
					if i+1 < n && s[i+1] == '\'' {
						cur.WriteByte('\'')
						i += 2
						continue
					}
					inStr = false
					i++
					continue
				}
				cur.WriteByte(c)
				i++
				continue
			}
			switch c {
			case '\'':
				inStr = true
				i++
			case ',':
				fields = append(fields, cur.String())
				cur.Reset()
				i++
			case ')':
				fields = append(fields, cur.String())
				cur.Reset()
				rows = append(rows, fields)
				i++
				goto nextTuple
			default:
				cur.WriteByte(c)
				i++
			}
		}
		return nil, fmt.Errorf("元组未闭合")
	nextTuple:
	}
	return rows, nil
}
