// Package gostcmd：gost 指令 payload 构造器
// 严格对照原版 GostUtil.java 逆向结果，保证与 gost v1.2.0 节点二进制兼容
package gostcmd

import (
	"strconv"
	"strings"

	"fatcat-tunnel-panel/internal/store"
)

// 名字规则（与原版一致）：
//
//	主服务: <base>_tcp / <base>_udp        （base = <forwardId>_<userId>_<userTunnelId>）
//	出口中继: <base>_tls                    （listener.type = tunnel.protocol）
//	链:     <base>_chains
func BaseName(f *store.Forward) string {
	return strconv.FormatInt(f.ID, 10) + "_" +
		strconv.FormatInt(f.UserID, 10) + "_" +
		strconv.FormatInt(f.UserTunnelID, 10)
}

func formatInt(v int64) string { return strconv.FormatInt(v, 10) }

func formatPort(v int) string { return strconv.Itoa(v) }

// ---- 主服务（入口节点） ----

// AddServiceData 生成 AddService 的 data（tcp+udp 两个 service 组成的数组）
// tunnel.Type: 1=端口转发(带forwarder) 2=隧道转发(带chain)
func AddServiceData(f *store.Forward, t store.Tunnel) []map[string]any {
	return []map[string]any{
		mainService(f, t, "tcp"),
		mainService(f, t, "udp"),
	}
}

func mainService(f *store.Forward, t store.Tunnel, protocol string) map[string]any {
	base := BaseName(f)
	listener := map[string]any{"type": protocol}
	if protocol == "udp" { // 原版 udp listener 带 keepAlive
		listener["metadata"] = map[string]any{"keepAlive": true}
	}
	svc := map[string]any{
		"name":    base + "_" + protocol,
		"addr":    t.ListenAddr + ":" + formatPort(f.InPort),
		"handler": map[string]any{"type": protocol},
		"listener": listener,
	}

	if t.Type == 2 { // 隧道转发：handler 挂 chain
		svc["handler"].(map[string]any)["chain"] = base + "_chains"
	} else { // 端口转发：带 forwarder
		svc["forwarder"] = forwarder(f.RemoteAddr, f.Strategy)
	}
	return svc
}

func forwarder(remoteAddr, strategy string) map[string]any {
	if strategy == "" {
		strategy = "fifo"
	}
	nodes := []map[string]any{}
	for i, addr := range splitAddrs(remoteAddr) {
		nodes = append(nodes, map[string]any{"name": "node_" + strconv.Itoa(i+1), "addr": addr})
	}
	return map[string]any{
		"nodes": nodes,
		"selector": map[string]any{
			"strategy":    strategy,
			"maxFails":    1,
			"failTimeout": "600s", // 节点端会自动把字符串转成纳秒
		},
	}
}

func splitAddrs(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ---- 链（入口节点，隧道转发） ----

// AddChainData 生成 AddChains 的 data；outAddr = 出口节点 IP
func AddChainData(f *store.Forward, t store.Tunnel, outAddr string) map[string]any {
	base := BaseName(f)
	return map[string]any{
		"name": base + "_chains",
		"hops": []map[string]any{
			{
				"name": "hop-" + base,
				"nodes": []map[string]any{
					{
						"name":      "node-" + base,
						"addr":      joinHostPort(outAddr, f.OutPort),
						"connector": map[string]any{"type": "relay"},
						"dialer":    map[string]any{"type": t.Protocol},
					},
				},
			},
		},
	}
}

func joinHostPort(host string, port int) string {
	if strings.Contains(host, ":") { // IPv6
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// ---- 出口中继服务（出口节点，隧道转发） ----

func AddRemoteServiceData(f *store.Forward, t store.Tunnel) []map[string]any {
	base := BaseName(f)
	return []map[string]any{
		{
			"name":     base + "_tls",
			"addr":     ":" + formatPort(f.OutPort),
			"handler":  map[string]any{"type": "relay"},
			"listener": map[string]any{"type": t.Protocol},
			"forwarder": forwarder(f.RemoteAddr, f.Strategy),
		},
	}
}

// ---- Delete / Pause / Resume ----

func DeleteServiceData(base string) map[string]any {
	return map[string]any{"services": []string{base + "_tcp", base + "_udp"}}
}

func DeleteRemoteServiceData(base string) map[string]any {
	return map[string]any{"services": []string{base + "_tls"}}
}

func DeleteChainData(base string) map[string]any {
	return map[string]any{"chain": base + "_chains"}
}

func PauseServiceData(base string) map[string]any {
	return map[string]any{"services": []string{base + "_tcp", base + "_udp"}}
}

func ResumeServiceData(base string) map[string]any {
	return map[string]any{"services": []string{base + "_tcp", base + "_udp"}}
}

func PauseRemoteServiceData(base string) map[string]any {
	return map[string]any{"services": []string{base + "_tls"}}
}

func ResumeRemoteServiceData(base string) map[string]any {
	return map[string]any{"services": []string{base + "_tls"}}
}
