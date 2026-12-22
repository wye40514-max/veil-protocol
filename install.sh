#!/usr/bin/env bash
# VEIL/2 服务端一键安装脚本（Debian/Ubuntu VPS）
# 用法:
#   bash install.sh [install|uninstall|status|update]
# 环境变量（可选）:
#   VEIL_SNI=your.domain     伪装域名（默认 example.com，仅示例，生产请换自己域名）
#   VEIL_PORT=8443           监听端口（默认 8443；设为 random 则随机高位端口）
#   VEIL_UUID=<uuid>         指定 UUID（默认随机生成）
#   VEIL_REPO=owner/repo     代码仓库（默认 wye40514-max/veil-protocol）
#   VEIL_BRANCH=main         分支
#   VEIL_LOCAL_SRC=/path     从本地目录复制代码（离线/测试用，不走 GitHub）
#   VEIL_PREFIX=/opt/veil    代码安装目录
#   VEIL_ETC=/etc/veil       配置/证书目录
#   VEIL_NO_SYSTEMD=1        强制不用 systemd，改 nohup 后台运行
#
# 诚实边界：VEIL 是未经安全审计的原型，回落是 SNI 级而非 Reality 的
# ClientHello 鉴权级。本脚本默认生成自签名证书，仅供跑通测试；
# 生产部署请换自己域名 + Let's Encrypt 真证书（见 TUTORIAL.md）。
set -euo pipefail

REPO="${VEIL_REPO:-wye40514-max/veil-protocol}"
BRANCH="${VEIL_BRANCH:-main}"
PREFIX="${VEIL_PREFIX:-/opt/veil}"
ETC="${VEIL_ETC:-/etc/veil}"
SYSTEMD_DIR="${VEIL_SYSTEMD_DIR:-/etc/systemd/system}"
SERVICE="veil"
CONFIG="$ETC/config.json"
CERT="$ETC/cert.pem"
KEY="$ETC/key.pem"
PIDFILE="$ETC/veil.pid"
LOGFILE="$ETC/veil.log"

log()  { printf '[veil] %s\n' "$*"; }
warn() { printf '[veil] 警告: %s\n' "$*" >&2; }
die()  { printf '[veil] 错误: %s\n' "$*" >&2; exit 1; }

have_systemd() {
    [ -z "${VEIL_NO_SYSTEMD:-}" ] && command -v systemctl >/dev/null 2>&1 \
        && [ -d /run/systemd/system ]
}

ensure_deps() {
    local missing=()
    command -v python3 >/dev/null 2>&1 || missing+=(python3)
    command -v openssl >/dev/null 2>&1 || missing+=(openssl)
    if [ -z "${VEIL_LOCAL_SRC:-}" ]; then
        command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 \
            || missing+=(curl)
    fi
    if [ "${#missing[@]}" -gt 0 ]; then
        if command -v apt-get >/dev/null 2>&1; then
            log "安装依赖: ${missing[*]}"
            apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
        else
            die "缺少依赖 ${missing[*]}，且没有 apt-get，请手动安装后重试"
        fi
    fi
    python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
        || die "需要 Python 3.9+，当前: $(python3 --version 2>&1)"
}

fetch_code() {
    mkdir -p "$PREFIX"
    if [ -n "${VEIL_LOCAL_SRC:-}" ]; then
        log "从本地目录复制代码: $VEIL_LOCAL_SRC"
        local f
        for f in server.py common.py client.py; do
            [ -f "$VEIL_LOCAL_SRC/$f" ] || die "本地目录缺少 $f"
            cp "$VEIL_LOCAL_SRC/$f" "$PREFIX/$f"
        done
    else
        log "从 GitHub 拉取代码: $REPO@$BRANCH"
        local f url
        for f in server.py common.py client.py; do
            url="https://raw.githubusercontent.com/$REPO/$BRANCH/$f"
            if command -v curl >/dev/null 2>&1; then
                curl -fsSL "$url" -o "$PREFIX/$f" || die "下载失败: $url"
            else
                wget -qO "$PREFIX/$f" "$url" || die "下载失败: $url"
            fi
        done
    fi
    chmod 644 "$PREFIX"/*.py
}

gen_uuid() {
    if [ -n "${VEIL_UUID:-}" ]; then echo "$VEIL_UUID"; return; fi
    if [ -r /proc/sys/kernel/random/uuid ]; then
        cat /proc/sys/kernel/random/uuid
    else
        python3 -c 'import uuid; print(uuid.uuid4())'
    fi
}

pick_port() {
    local p="${VEIL_PORT:-8443}"
    if [ "$p" = "random" ]; then
        python3 -c 'import random; print(random.randint(20000, 60000))'
    else
        echo "$p"
    fi
}

write_config() {
    local sni="$1" port="$2" uuid="$3"
    mkdir -p "$ETC"
    chmod 700 "$ETC" 2>/dev/null || true
    if [ ! -f "$CERT" ] || [ ! -f "$KEY" ]; then
        log "生成自签名证书 (CN/SAN=$sni) —— 仅供测试，生产请换真证书"
        openssl req -x509 -newkey rsa:2048 -keyout "$KEY" -out "$CERT" \
            -days 365 -nodes -subj "/CN=$sni" \
            -addext "subjectAltName=DNS:$sni" >/dev/null 2>&1 \
            || die "openssl 生成证书失败"
        chmod 600 "$KEY"
        chmod 644 "$CERT"
    else
        log "保留已有证书: $CERT"
    fi
    cat > "$CONFIG" <<EOF
{"listen":"0.0.0.0","port":$port,"cert":"$CERT","key":"$KEY",
 "sni":"$sni","fallback":"$sni:443","vision":true,
 "users":[{"name":"default","uuid":"$uuid"}]}
EOF
    chmod 600 "$CONFIG"
}

start_service() {
    if have_systemd; then
        cat > "$SYSTEMD_DIR/$SERVICE.service" <<EOF
[Unit]
Description=VEIL/2 proxy server (prototype)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$(command -v python3) $PREFIX/server.py --config $CONFIG
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable "$SERVICE" >/dev/null 2>&1 || true
        systemctl restart "$SERVICE"
        log "systemd 服务 $SERVICE 已启动并设为开机自启"
    else
        warn "未检测到 systemd，降级为 nohup 后台运行（重启机器后需手动再跑 install）"
        stop_nohup
        nohup python3 "$PREFIX/server.py" --config "$CONFIG" \
            >>"$LOGFILE" 2>&1 &
        echo $! > "$PIDFILE"
        sleep 1
        kill -0 "$(cat "$PIDFILE")" 2>/dev/null \
            || die "服务启动失败，查看日志: $LOGFILE"
        log "服务已后台启动 (pid $(cat "$PIDFILE"))，日志: $LOGFILE"
    fi
}

stop_nohup() {
    if [ -f "$PIDFILE" ]; then
        local pid; pid="$(cat "$PIDFILE" 2>/dev/null || true)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            sleep 1
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$PIDFILE"
    fi
}

server_ip() {
    hostname -I 2>/dev/null | awk '{print $1}' || true
}

cmd_install() {
    local sni="${VEIL_SNI:-}" port uuid ip
    if [ -z "$sni" ]; then
        if [ -t 0 ]; then
            read -r -p "伪装域名 SNI（回车用示例 example.com，生产请填自己域名）: " sni || true
        fi
        sni="${sni:-example.com}"
    fi
    if [ "$sni" = "example.com" ]; then
        warn "SNI 用的是示例域名 example.com + 自签名证书，只能跑通测试；"
        warn "生产请用自己域名 + Let's Encrypt 真证书，见 TUTORIAL.md。"
    fi
    ensure_deps
    fetch_code
    port="$(pick_port)"
    # 已有配置时保留原 UUID/端口，避免重装把客户端踢掉线
    if [ -f "$CONFIG" ] && [ -z "${VEIL_UUID:-}" ]; then
        uuid="$(python3 -c "
import json,sys
try:
    c=json.load(open('$CONFIG')); print(c['users'][0]['uuid'])
except Exception: pass" 2>/dev/null || true)"
        if [ -n "$uuid" ]; then
            log "检测到已有配置，保留原 UUID"
            if [ -z "${VEIL_PORT:-}" ]; then
                port="$(python3 -c "
import json
print(json.load(open('$CONFIG'))['port'])" 2>/dev/null || echo "$port")"
            fi
        fi
    fi
    uuid="${uuid:-$(gen_uuid)}"
    write_config "$sni" "$port" "$uuid"
    start_service
    ip="$(server_ip)"; ip="${ip:-<服务器IP>}"
    cat <<EOF

================ VEIL/2 安装完成 ================
服务端:  $ip:$port
SNI:     $sni   (fallback 回落到 $sni:443)
UUID:    $uuid
         ↑ 只打印这一次，请立刻保存；它等同于密码，不要发给任何人。
配置:    $CONFIG (权限 600)
证书:    $CERT (自签名，客户端需带上它验证)

客户端（在你自己的电脑上，先把服务端证书拷下来）:
  scp root@$ip:$CERT ./veil-cert.pem
  python3 client.py --socks 127.0.0.1:11080 --server $ip:$port \\
      --uuid $uuid --sni $sni --cafile veil-cert.pem --resume-file resume.token
然后在 Loon/Stash/Shadowrocket 里加一个 SOCKS5 节点指向 127.0.0.1:11080
（具体片段见 TUTORIAL.md）。client.py 从仓库下载:
  https://raw.githubusercontent.com/$REPO/$BRANCH/client.py
  https://raw.githubusercontent.com/$REPO/$BRANCH/common.py

记得在云厂商安全组/防火墙放行 TCP $port 端口。
查看状态:  bash install.sh status
更新代码:  bash install.sh update
卸载:      bash install.sh uninstall
==================================================
EOF
}

cmd_uninstall() {
    if have_systemd && [ -f "$SYSTEMD_DIR/$SERVICE.service" ]; then
        systemctl stop "$SERVICE" 2>/dev/null || true
        systemctl disable "$SERVICE" 2>/dev/null || true
        rm -f "$SYSTEMD_DIR/$SERVICE.service"
        systemctl daemon-reload 2>/dev/null || true
    fi
    stop_nohup
    rm -rf "$PREFIX" "$ETC"
    log "已卸载：服务停止，$PREFIX 与 $ETC 已删除"
}

cmd_status() {
    if have_systemd && [ -f "$SYSTEMD_DIR/$SERVICE.service" ]; then
        systemctl status "$SERVICE" --no-pager || true
    elif [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
        log "运行中 (nohup, pid $(cat "$PIDFILE"))，日志: $LOGFILE"
    else
        log "未运行"
    fi
    if [ -f "$CONFIG" ]; then
        python3 -c "
import json
c=json.load(open('$CONFIG'))
print(f\"[veil] 端口={c['port']} SNI={c['sni']} 用户数={len(c.get('users',[]))} (UUID 不回显)\")"
    else
        log "无配置文件（尚未安装？）"
    fi
}

cmd_update() {
    ensure_deps
    fetch_code
    if [ -f "$CONFIG" ]; then
        start_service
        log "已更新代码并重启服务（配置/UUID/证书不变）"
    else
        warn "尚无配置，只更新了代码；先跑 install 完成安装"
    fi
}

case "${1:-install}" in
    install)   cmd_install ;;
    uninstall) cmd_uninstall ;;
    status)    cmd_status ;;
    update)    cmd_update ;;
    *) echo "用法: bash install.sh [install|uninstall|status|update]" >&2; exit 1 ;;
esac
