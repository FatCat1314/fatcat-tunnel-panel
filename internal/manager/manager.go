// Package manager：业务核心——转发部署/回收、用户超限处置
package manager

import (
	"log"

	"fatcat-tunnel-panel/internal/agent"
	"fatcat-tunnel-panel/internal/gostcmd"
	"fatcat-tunnel-panel/internal/store"
)

type Manager struct {
	DB  *store.DB
	Hub *agent.Hub
}

// DeployForward 在对应节点上下发一个转发的全部 gost 服务
// type=1: 入口节点 AddService
// type=2: 入口节点 AddChains + AddService(带chain)；出口节点 AddRemoteService
func (m *Manager) DeployForward(f *store.Forward) error {
	t, err := m.DB.GetTunnel(f.TunnelID)
	if err != nil {
		return err
	}
	base := gostcmd.BaseName(f)

	if t.Type == 2 {
		outNode, err := m.DB.GetNode(t.OutNodeID)
		if err != nil {
			return err
		}
		inNode, err := m.DB.GetNode(t.InNodeID)
		if err != nil {
			return err
		}
		// 1. 入口节点链
		if err := m.Hub.CallOK(inNode.ID, "AddChains", gostcmd.AddChainData(f, *t, outNode.ServerIP)); err != nil {
			return wrap("AddChains", err)
		}
		// 2. 出口节点中继
		if err := m.Hub.CallOK(outNode.ID, "AddService", gostcmd.AddRemoteServiceData(f, *t)); err != nil {
			m.Hub.Call(inNode.ID, "DeleteChains", gostcmd.DeleteChainData(base))
			return wrap("AddRemoteService", err)
		}
		// 3. 入口节点主服务
		if err := m.Hub.CallOK(inNode.ID, "AddService", gostcmd.AddServiceData(f, *t)); err != nil {
			m.Hub.Call(inNode.ID, "DeleteChains", gostcmd.DeleteChainData(base))
			m.Hub.Call(outNode.ID, "DeleteService", gostcmd.DeleteRemoteServiceData(base))
			return wrap("AddService", err)
		}
		return nil
	}

	inNode, err := m.DB.GetNode(t.InNodeID)
	if err != nil {
		return err
	}
	if err := m.Hub.CallOK(inNode.ID, "AddService", gostcmd.AddServiceData(f, *t)); err != nil {
		return wrap("AddService", err)
	}
	return nil
}

// UndeployForward 回收一个转发的全部 gost 服务（幂等，失败仅记日志）
func (m *Manager) UndeployForward(f *store.Forward) {
	t, err := m.DB.GetTunnel(f.TunnelID)
	if err != nil {
		log.Printf("[manager] UndeployForward 取隧道失败 id=%d: %v", f.ID, err)
		return
	}
	base := gostcmd.BaseName(f)

	inNode, err := m.DB.GetNode(t.InNodeID)
	if err == nil {
		if err := m.Hub.CallOK(inNode.ID, "DeleteService", gostcmd.DeleteServiceData(base)); err != nil {
			log.Printf("[manager] 删除主服务失败 forward=%d: %v", f.ID, err)
		}
	}
	if t.Type == 2 {
		if err == nil {
			_ = m.Hub.CallOK(inNode.ID, "DeleteChains", gostcmd.DeleteChainData(base))
		}
		if outNode, err := m.DB.GetNode(t.OutNodeID); err == nil {
			_ = m.Hub.CallOK(outNode.ID, "DeleteService", gostcmd.DeleteRemoteServiceData(base))
		}
	}
}

// PauseForward 暂停（不回收配置）
func (m *Manager) PauseForward(f *store.Forward) {
	t, err := m.DB.GetTunnel(f.TunnelID)
	if err != nil {
		return
	}
	base := gostcmd.BaseName(f)
	if inNode, err := m.DB.GetNode(t.InNodeID); err == nil {
		_ = m.Hub.CallOK(inNode.ID, "PauseService", gostcmd.PauseServiceData(base))
	}
	if t.Type == 2 {
		if outNode, err := m.DB.GetNode(t.OutNodeID); err == nil {
			_ = m.Hub.CallOK(outNode.ID, "PauseService", gostcmd.PauseRemoteServiceData(base))
		}
	}
}

// ResumeForward 恢复
func (m *Manager) ResumeForward(f *store.Forward) {
	t, err := m.DB.GetTunnel(f.TunnelID)
	if err != nil {
		return
	}
	base := gostcmd.BaseName(f)
	if inNode, err := m.DB.GetNode(t.InNodeID); err == nil {
		_ = m.Hub.CallOK(inNode.ID, "ResumeService", gostcmd.ResumeServiceData(base))
	}
	if t.Type == 2 {
		if outNode, err := m.DB.GetNode(t.OutNodeID); err == nil {
			_ = m.Hub.CallOK(outNode.ID, "ResumeService", gostcmd.ResumeRemoteServiceData(base))
		}
	}
}

// PauseUserForwards 暂停某用户的全部转发（用户配额/到期/状态触发）
func (m *Manager) PauseUserForwards(userID int64) {
	fs, err := m.DB.ListForwards(userID, 0)
	if err != nil {
		return
	}
	for i := range fs {
		m.PauseForward(&fs[i])
		m.DB.Exec(`UPDATE forward SET status=0 WHERE id=?`, fs[i].ID)
	}
}

// PauseUserTunnelForwards 暂停某用户在某隧道的全部转发（user_tunnel 配额/到期/状态触发）
func (m *Manager) PauseUserTunnelForwards(userID, tunnelID int64) {
	fs, err := m.DB.ListForwards(userID, tunnelID)
	if err != nil {
		return
	}
	for i := range fs {
		m.PauseForward(&fs[i])
		m.DB.Exec(`UPDATE forward SET status=0 WHERE id=?`, fs[i].ID)
	}
}

// PauseTunnelForwards 暂停隧道全部转发（隧道停用时）
func (m *Manager) PauseTunnelForwards(tunnelID int64) {
	fs, err := m.DB.ListForwards(0, tunnelID)
	if err != nil {
		return
	}
	for i := range fs {
		if fs[i].Status == 1 {
			m.PauseForward(&fs[i])
		}
	}
}

// ResumeTunnelForwards 恢复隧道全部转发（隧道启用时）
func (m *Manager) ResumeTunnelForwards(tunnelID int64) {
	fs, err := m.DB.ListForwards(0, tunnelID)
	if err != nil {
		return
	}
	for i := range fs {
		if fs[i].Status == 1 {
			m.ResumeForward(&fs[i])
		}
	}
}

// DeployTunnelForwards 在节点（重新）上线时，补发该节点涉及的所有转发
// 覆盖：作为入口节点的全部转发 + 作为出口节点的隧道转发（链+中继）
func (m *Manager) DeployNodeForwards(nodeID int64) {
	// 1. 该节点作为入口的所有启用转发
	for _, t := range mustList(m.DB.ListTunnels()) {
		if t.InNodeID != nodeID && t.OutNodeID != nodeID {
			continue
		}
		fs, err := m.DB.ListForwards(0, t.ID)
		if err != nil {
			continue
		}
		for i := range fs {
			f := &fs[i]
			if f.Status != 1 {
				continue
			}
			if t.InNodeID == nodeID && t.OutNodeID == nodeID {
				_ = m.DeployForward(f) // 本机闭环（端口转发型）
			} else if t.InNodeID == nodeID {
				// 入口侧：链 + 主服务
				if t.Type == 2 {
					if outNode, err := m.DB.GetNode(t.OutNodeID); err == nil {
						_ = m.Hub.CallOK(nodeID, "AddChains", gostcmd.AddChainData(f, t, outNode.ServerIP))
					}
				}
				_ = m.Hub.CallOK(nodeID, "AddService", gostcmd.AddServiceData(f, t))
			} else if t.OutNodeID == nodeID && t.Type == 2 {
				// 出口侧：中继服务
				_ = m.Hub.CallOK(nodeID, "AddService", gostcmd.AddRemoteServiceData(f, t))
			}
		}
	}
}

func mustList(ts []store.Tunnel, err error) []store.Tunnel {
	if err != nil {
		return nil
	}
	return ts
}

func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	log.Printf("[manager] %s 失败: %v", op, err)
	return err
}
