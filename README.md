# 🐱 肥喵中转面板 (fatcat-tunnel-panel)

轻量级流量转发面板 —— Go + SQLite 单二进制，专为小内存 VPS 设计（**2C1G 稳定运行，实测常驻 ~15MB**）。

> 节点协议 100% 兼容 [flux-panel](https://github.com/BrunuhVille/flux-panel) 生态的 gost v1.2.0 节点，可作为其平替面板。

## ✨ 特性

- **单二进制**：管理 UI、REST API、节点 WebSocket 通道、流量上报全在一个端口，无需 MySQL / Docker / phpMyAdmin
- **极低占用**：SQLite WAL（纯 Go 驱动无 CGO）+ 内嵌静态 UI，常驻内存 ~15MB
- **节点主动拨入**：gost 节点作为 WS 客户端连入面板，节点重连瞬间自动补发全部转发配置（秒级收敛）
- **多用户体系**：用户配额（流量/转发数）、用户-隧道授权、每日流量重置、到期时间、MD5 密码兼容迁移
- **流量统计**：增量上报 + 小时聚合 24h 曲线，单向/双向计费、隧道倍率
- **安装命令生成**：面板一键生成节点接入命令，支持自定义 GitHub 加速代理前缀
- **白天/黑夜双主题**，移动端自适应

## 🚀 一键安装

```bash
curl -sL https://raw.githubusercontent.com/<REPO_OWNER>/fatcat-tunnel-panel/main/install.sh | bash
```

或下载后执行：

```bash
wget https://github.com/<REPO_OWNER>/fatcat-tunnel-panel/releases/latest/download/install.sh
bash install.sh
```

安装过程可自定义（**直接回车 = 使用默认/随机值**）：

| 配置项 | 回车默认 |
|--------|---------|
| 监听端口 | 随机 10000-65000 |
| 管理员账号 | `admin` |
| 管理员密码 | 随机 16 位 |

## 🖥️ 面板截图

- 仪表板：节点在线 / 转发运行 / 累计流量 / 24h 流量曲线
- 节点监控：CPU / 内存进度条、实时上下行速率、2s 心跳
- 隧道 / 转发管理：增删改、暂停恢复、支持端口转发与跨节点隧道转发（tls/mtcp/ws/quic）
- 用户管理：配额、授权、用量、每日重置

## 📦 从老面板（flux）迁移

在老面板机器上导出配置：

```bash
docker exec gost-mysql sh -c 'mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" node tunnel forward speed_limit user_tunnel user' > flux_export.sql
```

新面板导入（支持剔除指定节点/隧道）：

```bash
./fatcat-tunnel-panel -db panel.db -import flux_export.sql
```

- 转发 ID / 用户 ID 原样保留，**用户 MD5 密码哈希原样迁移（无需重置密码）**
- 用量数据一并迁移

## ⚙️ 命令行参数

| 参数 | 说明 | 默认 |
|------|------|------|
| `-addr` | 监听地址:端口 | `:8080` |
| `-db` | SQLite 数据库路径 | `panel.db` |
| `-init` | 仅初始化管理员后退出 | - |
| `-admin-user` | 初始化管理员用户名（env: ADMIN_USER） | `admin` |
| `-admin-pass` | 初始化管理员密码（env: ADMIN_PASS） | `admin` |
| `-import` | 导入 mysqldump 后退出（逗号分隔多文件） | - |

## 🕸️ 节点接入

面板「节点监控」→「安装」按钮生成接入命令，在节点上以 root 执行即可。节点侧为 flux 生态的 gost v1.2.0 二进制（读取 `/etc/gost/config.json` 拨入面板 WS）。

支持在安装命令弹窗中自定义 **GitHub 加速代理前缀**（如 `https://gh-proxy.com/`），国内节点下载 gost 更快。

## 📄 协议

本项目节点通信协议依据 flux-panel 逆向规范独立实现（详见项目研究文档），与原版 gost 节点完全兼容。代码基于 MIT 协议开源。

## ⚠️ 免责声明

仅供学习和自用网络管理，请遵守所在地法律法规，勿用于违法违规用途。
