#!/usr/bin/env bash
# ==============================================================================
# Real-Time VPS Login Security Alert via Telegram (SSH & VNC / Web Console)
# Strictly sent ONLY to Owner(s) (never sent to groups or allowed users)
# Supports: /root/vda_bot/config.js, /etc/ufasproxy-login-notify.env,
#           /etc/ufasproxy-induk/env, /root/ufasproxy/token.env, /opt/ufasproxy/token.env
# ==============================================================================

# Prevent alerts on session close (PAM triggers open_session and close_session)
if [ "${PAM_TYPE:-}" = "close_session" ]; then
    exit 0
fi

# Run entirely in background so it NEVER delays or blocks SSH/Console login
(
    umask 077
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

    _read_env_key() {
        local file="$1" key="$2"
        [ -f "$file" ] && [ -r "$file" ] || return 0
        awk -F= -v k="$key" '
            /^[[:space:]]*#/ { next }
            {
                sub(/^[[:space:]]*export[[:space:]]+/, "", $0)
                k0=$1; gsub(/^[[:space:]]+|[[:space:]]+$/, "", k0)
                if (k0 == k) {
                    v=substr($0, index($0, "=") + 1)
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
                    gsub(/^["'\'']|["'\'']$/, "", v)
                    print v
                    exit
                }
            }
        ' "$file" 2>/dev/null || true
    }

    BOT_TOKEN=""
    OWNER_IDS=""

    # 1. bot-deploy-vda config.js (highest priority when present)
    CONFIG_FILE="/root/vda_bot/config.js"
    if [ -f "$CONFIG_FILE" ] && [ -r "$CONFIG_FILE" ]; then
        BOT_TOKEN=$(grep -oE "TG_BOT_TOKEN:[[:space:]]*['\"][^'\"]+['\"]" "$CONFIG_FILE" 2>/dev/null | head -1 | sed -E "s/.*['\"]([^'\"]+)['\"].*/\1/")
        OWNER_IDS=$(grep "TG_OWNER_IDS" "$CONFIG_FILE" 2>/dev/null | grep -oE -- "-?[0-9]{5,18}" | tr '\n' ' ')
    fi

    # 2. Dedicated login-notify env or ufasproxy env fallbacks
    if [ -z "$BOT_TOKEN" ] || [ -z "$OWNER_IDS" ]; then
        for env_f in /etc/ufasproxy-login-notify.env /etc/ufasproxy-induk/env /root/ufasproxy/token.env /opt/ufasproxy/token.env /root/ufasproxy/.env; do
            [ -f "$env_f" ] && [ -r "$env_f" ] || continue
            if [ -z "$BOT_TOKEN" ]; then
                for k in TG_BOT_TOKEN UFASPROXY_LOGIN_TG_TOKEN INDUK_TG_TOKEN UFASPROXY_TG_TOKEN; do
                    v=$(_read_env_key "$env_f" "$k")
                    if [ -n "$v" ]; then BOT_TOKEN="$v"; break; fi
                done
            fi
            if [ -z "$OWNER_IDS" ]; then
                for k in TG_OWNER_IDS UFASPROXY_LOGIN_TG_CHAT INDUK_TG_CHAT_ID UFASPROXY_TG_CHAT_ID; do
                    v=$(_read_env_key "$env_f" "$k")
                    if [ -n "$v" ]; then
                        OWNER_IDS=$(printf '%s' "$v" | grep -oE -- "-?[0-9]{5,18}" | tr '\n' ' ')
                        [ -n "$OWNER_IDS" ] && break
                    fi
                done
            fi
            [ -n "$BOT_TOKEN" ] && [ -n "$OWNER_IDS" ] && break
        done
    fi

    # 3. Fallback: Induk agent relay (zero TG secrets needed on worker/VIP VPS)
    INDUK_RELAY_URL=""
    INDUK_AGENT_TOK=""
    if [ -z "$BOT_TOKEN" ] || [ -z "$OWNER_IDS" ]; then
        for ag_f in /etc/ufasproxy-agent/env "${HOME:-/root}/.ufasproxy-agent/env" /opt/ufasproxy/.agent_env; do
            [ -f "$ag_f" ] && [ -r "$ag_f" ] || continue
            [ -z "$INDUK_RELAY_URL" ] && INDUK_RELAY_URL=$(_read_env_key "$ag_f" "INDUK_URL")
            [ -z "$INDUK_AGENT_TOK" ] && INDUK_AGENT_TOK=$(_read_env_key "$ag_f" "AGENT_TOKEN")
            [ -n "$INDUK_RELAY_URL" ] && [ -n "$INDUK_AGENT_TOK" ] && break
        done
    fi

    if [ -n "$BOT_TOKEN" ] && [ -n "$OWNER_IDS" ]; then
        # Strict token format guard before passing to curl config stdin
        printf '%s' "$BOT_TOKEN" | grep -qE '^[0-9]+:[A-Za-z0-9_-]+$' || exit 0
    elif [ -n "$INDUK_RELAY_URL" ] && [ -n "$INDUK_AGENT_TOK" ]; then
        printf '%s' "$INDUK_RELAY_URL" | grep -qE '^https?://[^[:space:]]+$' || exit 0
        printf '%s' "$INDUK_AGENT_TOK" | grep -qE '^[A-Za-z0-9._-]+$' || exit 0
    else
        exit 0
    fi

    USER_NAME="${PAM_USER:-$(whoami 2>/dev/null || echo unknown)}"
    TTY_NAME="${PAM_TTY:-$(tty 2>/dev/null || echo 'pts')}"
    RHOST="${PAM_RHOST:-}"

    if [ -z "$RHOST" ] && [ -n "${SSH_CONNECTION:-}" ]; then
        RHOST=$(printf '%s' "$SSH_CONNECTION" | awk '{print $1}')
    fi
    if [ -z "$RHOST" ] && [ -n "${SSH_CLIENT:-}" ]; then
        RHOST=$(printf '%s' "$SSH_CLIENT" | awk '{print $1}')
    fi

    # Safe lock directory (never world-writable /tmp) + consistent dedupe key across PAM and profile.d
    if [ -w /run ]; then
        LOCK_DIR="/run/login-notify"
    else
        LOCK_DIR="${XDG_RUNTIME_DIR:-${HOME:-/tmp}/.cache}/login-notify"
    fi
    mkdir -p "$LOCK_DIR" 2>/dev/null || exit 0
    chmod 700 "$LOCK_DIR" 2>/dev/null || true

    LOCK_KEY=$(printf '%s_%s' "$USER_NAME" "${RHOST:-local}" | tr -cd '[:alnum:]_.-')
    LOCK_FILE="${LOCK_DIR}/alert_${LOCK_KEY}"
    NOW=$(date +%s)
    _dedupe_check_and_stamp() {
        if [ -f "$LOCK_FILE" ] && [ ! -L "$LOCK_FILE" ]; then
            LAST_TIME=$(head -n 1 "$LOCK_FILE" 2>/dev/null || echo 0)
            case "$LAST_TIME" in
                ''|*[!0-9]*) LAST_TIME=0 ;;
            esac
            DIFF=$((NOW - LAST_TIME))
            if [ "$DIFF" -ge 0 ] && [ "$DIFF" -lt 5 ]; then
                return 1
            fi
        fi
        TMP_LOCK="${LOCK_FILE}.tmp.$$"
        if printf '%s\n' "$NOW" > "$TMP_LOCK" 2>/dev/null; then
            mv -f "$TMP_LOCK" "$LOCK_FILE" 2>/dev/null || rm -f "$TMP_LOCK"
        fi
        return 0
    }
    if command -v flock >/dev/null 2>&1; then
        exec 9>"${LOCK_FILE}.flock" 2>/dev/null || true
        flock -w 2 9 2>/dev/null || true
        _dedupe_check_and_stamp || exit 0
        flock -u 9 2>/dev/null || true
        exec 9>&- 2>/dev/null || true
    else
        _dedupe_check_and_stamp || exit 0
    fi

    # Detect Server WAN IP (skip host tun/tap VPN interfaces so real VPS IP is reported)
    SERVER_IP=""
    if command -v ip >/dev/null 2>&1; then
        RT_LINE=$(ip -4 route get 1.1.1.1 2>/dev/null || true)
        if ! printf '%s' "$RT_LINE" | grep -qE '\bdev[[:space:]]+(tun|tap)'; then
            SERVER_IP=$(printf '%s' "$RT_LINE" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
        fi
        if [ -z "$SERVER_IP" ]; then
            SERVER_IP=$(ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(tun|tap|ovh|docker|br-|veth|lo)/ {sub(/\/.*/, "", $4); print $4; exit}')
        fi
    fi
    if [ -z "$SERVER_IP" ] && command -v curl >/dev/null 2>&1; then
        CAND_IP=$(curl -fsS --max-time 2 https://api.ipify.org 2>/dev/null || true)
        if printf '%s' "$CAND_IP" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
            SERVER_IP="$CAND_IP"
        fi
    fi
    [ -z "$SERVER_IP" ] && SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    [ -z "$SERVER_IP" ] && SERVER_IP="unknown"
    SERVER_NAME=$(hostname 2>/dev/null || echo "vps")
    LOGIN_TIME=$(TZ='Asia/Jakarta' date '+%d/%m/%Y %H:%M:%S WIB')

    _html_esc() {
        printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
    }

    SAFE_SERVER_IP=$(_html_esc "$SERVER_IP")
    SAFE_SERVER_NAME=$(_html_esc "$SERVER_NAME")
    SAFE_USER=$(_html_esc "$USER_NAME")
    SAFE_TTY=$(_html_esc "$TTY_NAME")
    SAFE_TIME=$(_html_esc "$LOGIN_TIME")

    GEO=""
    if [ -n "$RHOST" ] && [ "$RHOST" != "localhost" ] && [ "$RHOST" != "127.0.0.1" ] && [ "$RHOST" != "::1" ]; then
        # Strict IPv4/IPv6 validation before GeoIP lookup
        if printf '%s' "$RHOST" | grep -qE '^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)$'; then
            if command -v curl >/dev/null 2>&1; then
                RAW_GEO=$(curl -fsS --max-time 2 "http://ip-api.com/line/${RHOST}?fields=status,city,country,org" 2>/dev/null || true)
                GEO_STATUS=$(printf '%s\n' "$RAW_GEO" | head -n 1)
                if [ "$GEO_STATUS" = "success" ]; then
                    GEO=$(printf '%s\n' "$RAW_GEO" | tail -n +2 | awk 'NF' | paste -sd ", " -)
                fi
            fi
        fi
        SAFE_RHOST=$(_html_esc "$RHOST")
        TITLE="🚨 <b>SECURITY ALERT: SSH LOGIN</b>"
        SOURCE="🌐 <b>Remote IP</b>: <code>${SAFE_RHOST}</code>"
        if [ -n "$GEO" ]; then
            SAFE_GEO=$(_html_esc "$GEO")
            SOURCE="${SOURCE}
🏢 <b>Lokasi / ISP</b>: <code>${SAFE_GEO}</code>"
        fi
        SOURCE="${SOURCE}
📟 <b>Terminal</b>: <code>${SAFE_TTY}</code>"
    else
        TITLE="⚠️ <b>SECURITY ALERT: CONSOLE / VNC LOGIN</b>"
        SOURCE="🖥️ <b>Akses</b>: <code>DigitalOcean Web Console / VNC / TTY</code>
📟 <b>Terminal</b>: <code>${SAFE_TTY}</code>"
    fi

    TEXT="${TITLE}
━━━━━━━━━━━━━━━━━━
📍 <b>Server</b>: <code>${SAFE_SERVER_IP}</code> (<code>${SAFE_SERVER_NAME}</code>)
👤 <b>User</b>: <code>${SAFE_USER}</code>
${SOURCE}
⏰ <b>Waktu</b>: <code>${SAFE_TIME}</code>
━━━━━━━━━━━━━━━━━━"

    if [ -n "$BOT_TOKEN" ] && [ -n "$OWNER_IDS" ]; then
        # Send strictly to Owner(s) private chat without exposing BOT_TOKEN in process argv
        for OWNER_ID in $OWNER_IDS; do
            if command -v curl >/dev/null 2>&1; then
                printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$BOT_TOKEN" | \
                    curl -fsS --max-time 4 -K - -X POST \
                        -d "chat_id=${OWNER_ID}" \
                        --data-urlencode "text=${TEXT}" \
                        -d "parse_mode=HTML" >/dev/null 2>&1 || true
            elif command -v python3 >/dev/null 2>&1; then
                TG_TOK_ENV="$BOT_TOKEN" TG_CHAT_ENV="$OWNER_ID" TG_TXT_ENV="$TEXT" python3 - <<'PYEOF' >/dev/null 2>&1 || true
import os, urllib.parse, urllib.request
tok = os.environ["TG_TOK_ENV"]
data = urllib.parse.urlencode({"chat_id": os.environ["TG_CHAT_ENV"], "text": os.environ["TG_TXT_ENV"], "parse_mode": "HTML"}).encode()
req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, method="POST")
urllib.request.urlopen(req, timeout=4).read()
PYEOF
            fi
        done
    else
        RELAY_EP="${INDUK_RELAY_URL%/}/api/v1/agent/login-alert"
        _json_esc() {
            printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/ /g' | tr -d '\r\n'
        }
        if command -v python3 >/dev/null 2>&1 && ! command -v curl >/dev/null 2>&1; then
            RELAY_URL_ENV="$RELAY_EP" RELAY_TOK_ENV="$INDUK_AGENT_TOK" \
            LN_USER="$USER_NAME" LN_TTY="$TTY_NAME" LN_RHOST="$RHOST" \
            LN_SIP="$SERVER_IP" LN_SNAME="$SERVER_NAME" LN_GEO="$GEO" LN_TIME="$LOGIN_TIME" \
            python3 - <<'PYEOF' >/dev/null 2>&1 || true
import json, os, urllib.request
body = json.dumps({
    "user": os.environ.get("LN_USER", ""),
    "tty": os.environ.get("LN_TTY", ""),
    "rhost": os.environ.get("LN_RHOST", ""),
    "server_ip": os.environ.get("LN_SIP", ""),
    "server_name": os.environ.get("LN_SNAME", ""),
    "geo": os.environ.get("LN_GEO", ""),
    "login_time": os.environ.get("LN_TIME", ""),
}).encode("utf-8")
req = urllib.request.Request(
    os.environ["RELAY_URL_ENV"],
    data=body,
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["RELAY_TOK_ENV"]},
    method="POST",
)
urllib.request.urlopen(req, timeout=5).read()
PYEOF
        elif command -v curl >/dev/null 2>&1; then
            JSON_BODY=$(printf '{"user":"%s","tty":"%s","rhost":"%s","server_ip":"%s","server_name":"%s","geo":"%s","login_time":"%s"}' \
                "$(_json_esc "$USER_NAME")" "$(_json_esc "$TTY_NAME")" "$(_json_esc "$RHOST")" \
                "$(_json_esc "$SERVER_IP")" "$(_json_esc "$SERVER_NAME")" "$(_json_esc "$GEO")" "$(_json_esc "$LOGIN_TIME")")
            printf 'url = "%s"\nheader = "Authorization: Bearer %s"\n' "$RELAY_EP" "$INDUK_AGENT_TOK" | \
                curl -fsS --max-time 5 -K - -X POST -H "Content-Type: application/json" -d "$JSON_BODY" >/dev/null 2>&1 || true
        fi
    fi
) >/dev/null 2>&1 &
