#!/bin/bash
# ============================================================
#  肥喵中转面板 (fatcat-tunnel-panel) 一键安装脚本
#  用法：bash install.sh 或
#       curl -sL https://raw.githubusercontent.com/<REPO>/main/install.sh | bash
#  安装过程可自定义端口、管理员账号密码，直接回车使用默认/随机值
# ============================================================
set -e

GITHUB_REPO="<REPO_OWNER>/fatcat-tunnel-panel"   # 发布仓库，安装时自动替换
INSTALL_DIR="/opt/fatcat-panel"
BIN="$INSTALL_DIR/fatcat-tunnel-panel"
SERVICE="fatcat-panel"

bold(){ echo -e "\033[1m$*\033[0m"; }
ok(){ echo -e "  \033[32m✔\033[0m $*"; }
info(){ echo -e "  \033[36m➜\033[0m $*"; }
err(){ echo -e "  \033[31m✘\033[0m $*" >&2; }

# 支持管道安装：交互输入走 /dev/tty
tty_read(){ if read -r "$1" </dev/tty; then return 0; else read -r "$1"; fi; }
tty_read_secret(){ if read -rs "$1" </dev/tty; then return 0; else read -rs "$1"; fi; }

rand_str(){ head -c 200 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c "$1"; }

echo ""
bold "=========================================="
bold "   肥喵中转面板 一键安装"
bold "   Go + SQLite 单二进制 · 2C1G 友好"
bold "=========================================="
echo ""

# ---- 环境检查 ----
if [ "$(id -u)" != "0" ]; then err "请用 root 运行：sudo bash install.sh"; exit 1; fi
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  GOARCH="amd64" ;;
  aarch64) GOARCH="arm64" ;;
  *) err "不支持的架构: $ARCH"; exit 1 ;;
esac
ok "系统架构: $ARCH ($GOARCH)"

if command -v systemctl >/dev/null 2>&1; then ok "systemd 可用"; else err "需要 systemd（Debian/Ubuntu/CentOS 等）"; exit 1; fi

# ---- 交互配置 ----
echo ""
bold "—— 安装配置（直接回车 = 使用默认/随机）——"

printf "  监听端口 [回车=随机]: "
tty_read PORT_IN
if [ -n "$PORT_IN" ]; then
  case "$PORT_IN" in
    ''|*[!0-9]*) err "端口必须是数字"; exit 1 ;;
  esac
  if [ "$PORT_IN" -lt 1 ] 2>/dev/null || [ "$PORT_IN" -gt 65535 ] 2>/dev/null; then err "端口范围 1-65535"; exit 1; fi
  PORT="$PORT_IN"
else
  PORT=$(shuf -i 10000-65000 -n 1)
  info "已随机选择端口: $PORT"
fi

printf "  管理员账号 [回车=admin]: "
tty_read ADMIN_USER
ADMIN_USER=${ADMIN_USER:-admin}

printf "  管理员密码 [回车=随机]: "
tty_read_secret ADMIN_PASS
echo ""
if [ -n "$ADMIN_PASS" ]; then
  info "使用自定义密码"
else
  ADMIN_PASS=$(rand_str 16)
  info "已生成随机密码: $ADMIN_PASS"
fi

# ---- 下载 ----
if [ -d "$INSTALL_DIR" ] && [ -f "$BIN" ]; then
  echo ""
  bold "检测到已有安装"
  printf "  覆盖安装？[y/回车=取消]: "
  tty_read CONFIRM
  [ "$CONFIRM" = "y" ] || { info "已取消"; exit 0; }
fi

echo ""
bold "—— 下载程序 ——"
mkdir -p "$INSTALL_DIR"
DL_BASE="https://github.com/$GITHUB_REPO/releases/latest/download"
FILENAME="fatcat-tunnel-panel-linux-$GOARCH.tar.gz"

DL_URL="$DL_BASE/$FILENAME"
if curl -sfL --connect-timeout 8 -o /dev/null "$DL_URL" 2>/dev/null; then
  PROXY=""
else
  printf "  GitHub 直连失败，输入加速代理前缀 [回车=gh-proxy.com]: "
  tty_read PROXY_IN
  PROXY=${PROXY_IN:-https://gh-proxy.com/}
  case "$PROXY" in */) ;; *) PROXY="$PROXY/" ;; esac
  DL_URL="${PROXY}${DL_BASE}/$FILENAME"
fi

info "下载 $FILENAME"
TMP=$(mktemp -d)
if ! curl -fL --connect-timeout 15 --retry 2 -o "$TMP/pkg.tar.gz" "$DL_URL"; then
  err "下载失败，请检查网络或稍后重试"
  exit 1
fi
tar -xzf "$TMP/pkg.tar.gz" -C "$INSTALL_DIR"
chmod +x "$BIN"
rm -rf "$TMP"
ok "程序已安装到 $INSTALL_DIR"

# ---- 初始化管理员 ----
"$BIN" -db "$INSTALL_DIR/panel.db" -init -admin-user "$ADMIN_USER" -admin-pass "$ADMIN_PASS" >/dev/null 2>&1 || true

# ---- systemd ----
bold "—— 写入系统服务 ——"
cat > /etc/systemd/system/$SERVICE.service << EOF
[Unit]
Description=Fatcat Tunnel Panel
After=network.target

[Service]
WorkingDirectory=$INSTALL_DIR
ExecStart=$BIN -addr :$PORT -db $INSTALL_DIR/panel.db
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now $SERVICE >/dev/null 2>&1 || systemctl restart $SERVICE
sleep 1
if systemctl is-active --quiet $SERVICE; then ok "服务已启动并设为开机自启"; else err "服务启动失败，请查看: journalctl -u $SERVICE -n 30"; exit 1; fi

# ---- 完成 ----
IP=$(curl -s --connect-timeout 3 ip.sb 2>/dev/null || hostname -I | awk '{print $1}')
echo ""
bold "=========================================="
bold "   ✔ 安装完成！"
bold "=========================================="
echo ""
echo -e "  面板地址 : \033[1;36mhttp://$IP:$PORT\033[0m"
echo -e "  管理员   : \033[1;36m$ADMIN_USER\033[0m"
echo -e "  密码     : \033[1;36m$ADMIN_PASS\033[0m"
echo ""
echo "  常用命令："
echo "    systemctl status  $SERVICE"
echo "    systemctl restart $SERVICE"
echo "    journalctl -u     $SERVICE -f"
echo ""
echo "  提示：节点在面板「节点监控」页点「安装」按钮获取接入命令"
echo ""
