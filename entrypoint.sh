#!/bin/sh
set -e

PORT="${LISTEN_PORT:-12345}"
CONFIG="/etc/xray/config.json"

# =========================================================
# Supported protocols: VLESS, VMess, Shadowsocks (inc 2022),
#   Trojan, Hysteria2 (hy2://, hysteria2://)
# Supported transports: tcp/raw, ws, grpc, h2/http,
#   httpupgrade, xhttp/splithttp, kcp/mkcp, hysteria
# Supported security: none, tls, reality
# =========================================================

# --- Helpers ---

url_decode() {
    printf '%s' "$1" | sed \
        -e 's/%2F/\//g' -e 's/%2f/\//g' \
        -e 's/%3D/=/g'  -e 's/%3d/=/g' \
        -e 's/%2B/+/g'  -e 's/%2b/+/g' \
        -e 's/%20/ /g'  -e 's/%23/#/g' \
        -e 's/%3A/:/g'  -e 's/%3a/:/g' \
        -e 's/%40/@/g'  -e 's/%26/\&/g' \
        -e 's/%3F/?/g'  -e 's/%3f/?/g' \
        -e 's/%25/%/g'
}

get_param() {
    printf '%s' "$1" | tr '&' '\n' | grep "^${2}=" | head -1 | cut -d= -f2-
}

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# --- Transport + Security → streamSettings JSON ---
# $1=network $2=security $3=sni $4=fp $5=pbk $6=sid
# $7=alpn $8=path $9=serviceName $10=host $11=mode $12=server_addr
build_stream() {
    local network="$1" security="$2" sni="$3" fp="$4" pbk="$5" sid="$6"
    local alpn="$7" path="$8" serviceName="$9"
    shift 9
    local host="$1" mode="$2" server_addr="$3"

    case "$network" in
        raw)       network="tcp";;
        splithttp) network="xhttp";;
        mkcp)      network="kcp";;
        h2)        network="http";;
    esac
    # WebSocket/HTTPUpgrade need HTTP/1.1; alpn=h2 from share links breaks the upgrade
    case "$network" in ws|httpupgrade) alpn="";; esac

    # --- security ---
    local sec_j=""
    case "$security" in
        reality)
            sec_j="\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"${sni:-$server_addr}\",\"fingerprint\":\"${fp:-chrome}\",\"publicKey\":\"$pbk\",\"shortId\":\"${sid:-}\"}"
            ;;
        tls)
            local alpn_j=""
            [ -n "$alpn" ] && alpn_j="\"alpn\":[\"$(echo "$alpn" | sed 's/,/","/g')\"],"
            sec_j="\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"${sni:-$server_addr}\",\"fingerprint\":\"${fp:-chrome}\",${alpn_j}\"allowInsecure\":false}"
            ;;
        *)
            sec_j="\"security\":\"none\""
            ;;
    esac

    # --- transport ---
    local net_j=""
    case "$network" in
        tcp)
            ;;
        ws)
            local ws_h=""
            [ -n "$host" ] && ws_h=",\"headers\":{\"Host\":\"$host\"}"
            net_j=",\"wsSettings\":{\"path\":\"${path:-/}\"$ws_h}"
            ;;
        grpc)
            local mm="true"
            case "$mode" in gun|false) mm="false";; esac
            net_j=",\"grpcSettings\":{\"serviceName\":\"${serviceName:-grpc}\",\"multiMode\":$mm}"
            ;;
        http)
            local h2h=""
            [ -n "$host" ] && h2h="\"host\":[\"$host\"],"
            net_j=",\"httpSettings\":{${h2h}\"path\":\"${path:-/}\"}"
            ;;
        httpupgrade)
            local huh=""
            [ -n "$host" ] && huh=",\"host\":\"$host\""
            net_j=",\"httpupgradeSettings\":{\"path\":\"${path:-/}\"$huh}"
            ;;
        xhttp)
            local xh=""
            [ -n "$host" ] && xh=",\"host\":\"$host\""
            local xm=""
            [ -n "$mode" ] && xm=",\"mode\":\"$mode\""
            net_j=",\"xhttpSettings\":{\"path\":\"${path:-/}\"$xh$xm}"
            ;;
        kcp)
            local ks=""
            [ -n "$path" ] && ks=",\"seed\":\"$path\""
            local kh=""
            [ -n "$host" ] && kh=",\"header\":{\"type\":\"$host\"}"
            net_j=",\"kcpSettings\":{\"uplinkCapacity\":12,\"downlinkCapacity\":100$ks$kh}"
            ;;
    esac

    printf '"streamSettings":{"network":"%s",%s%s}' "$network" "$sec_j" "$net_j"
}

# --- Protocol parsers ---

parse_vless() {
    local body="${1#vless://}"
    local tag="$(url_decode "${body##*#}")"; body="${body%%#*}"
    local userhost="${body%%\?*}"; local params="${body#*\?}"
    [ "$params" = "$body" ] && params=""
    local uuid="${userhost%%@*}"
    local hostport="${userhost#*@}"; local host="${hostport%%:*}"; local port="${hostport##*:}"

    local security=$(get_param "$params" security)
    local network=$(get_param "$params" type)
    local sni=$(get_param "$params" sni)
    local fp=$(get_param "$params" fp)
    local pbk=$(get_param "$params" pbk)
    local sid=$(get_param "$params" sid)
    local flow=$(get_param "$params" flow)
    local spath=$(url_decode "$(get_param "$params" serviceName)")
    local path=$(url_decode "$(get_param "$params" path)")
    local alpn=$(get_param "$params" alpn)
    local phost=$(get_param "$params" host)
    local mode=$(get_param "$params" mode)

    [ -z "$network" ] && network="tcp"
    [ -z "$tag" ] && tag="proxy-$IDX"
    local jtag=$(json_escape "$tag")
    local flow_j=""
    [ -n "$flow" ] && flow_j="\"flow\":\"$flow\","

    local stream=$(build_stream "$network" "$security" "$sni" "$fp" "$pbk" "$sid" "$alpn" "$path" "$spath" "$phost" "$mode" "$host")

    printf '{"tag":"%s","protocol":"vless","settings":{"vnext":[{"address":"%s","port":%s,"users":[{%s"id":"%s","encryption":"none"}]}]},%s}' \
        "$jtag" "$host" "$port" "$flow_j" "$uuid" "$stream"
}

parse_vmess() {
    local b64="${1#vmess://}"
    local json=$(printf '%s' "$b64" | base64 -d 2>/dev/null)

    local host=$(printf '%s' "$json" | sed -n 's/.*"add"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local port=$(printf '%s' "$json" | sed -n 's/.*"port"[[:space:]]*:[[:space:]]*\([0-9"]*\).*/\1/p' | tr -d '"')
    local uuid=$(printf '%s' "$json" | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local aid=$(printf '%s' "$json" | sed -n 's/.*"aid"[[:space:]]*:[[:space:]]*\([0-9"]*\).*/\1/p' | tr -d '"')
    local net=$(printf '%s' "$json" | sed -n 's/.*"net"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local tls=$(printf '%s' "$json" | sed -n 's/.*"tls"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local sni=$(printf '%s' "$json" | sed -n 's/.*"sni"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local path=$(printf '%s' "$json" | sed -n 's/.*"path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local tag=$(printf '%s' "$json" | sed -n 's/.*"ps"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local vhost=$(printf '%s' "$json" | sed -n 's/.*"host"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local alpn=$(printf '%s' "$json" | sed -n 's/.*"alpn"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local fp=$(printf '%s' "$json" | sed -n 's/.*"fp"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    local scy=$(printf '%s' "$json" | sed -n 's/.*"scy"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

    [ -z "$aid" ] && aid=0; [ -z "$net" ] && net="tcp"
    [ -z "$tag" ] && tag="proxy-$IDX"
    [ -z "$scy" ] && scy="auto"
    local jtag=$(json_escape "$tag")
    local security="none"
    [ "$tls" = "tls" ] && security="tls"

    local stream=$(build_stream "$net" "$security" "$sni" "$fp" "" "" "$alpn" "$path" "" "$vhost" "" "$host")

    printf '{"tag":"%s","protocol":"vmess","settings":{"vnext":[{"address":"%s","port":%s,"users":[{"id":"%s","alterId":%s,"security":"%s"}]}]},%s}' \
        "$jtag" "$host" "$port" "$uuid" "$aid" "$scy" "$stream"
}

parse_ss() {
    local body="${1#ss://}"
    local tag="$(url_decode "${body##*#}")"; body="${body%%#*}"
    local method="" password="" host="" port=""

    if printf '%s' "$body" | grep -q '@'; then
        local userinfo="${body%%@*}"
        local hostport="${body#*@}"; hostport="${hostport%%\?*}"
        local decoded=$(printf '%s' "$userinfo" | base64 -d 2>/dev/null || echo "")
        if [ -z "$decoded" ] || ! printf '%s' "$decoded" | grep -q ':'; then
            decoded="$userinfo"
        fi
        method="${decoded%%:*}"; password="${decoded#*:}"
        host="${hostport%%:*}"; port="${hostport##*:}"
    else
        local hostpart="${body%%\?*}"
        local decoded=$(printf '%s' "$hostpart" | base64 -d 2>/dev/null)
        method="${decoded%%:*}"
        local rest="${decoded#*:}"
        password="${rest%%@*}"
        local hostport="${rest#*@}"
        host="${hostport%%:*}"; port="${hostport##*:}"
    fi

    [ -z "$tag" ] && tag="proxy-$IDX"
    printf '{"tag":"%s","protocol":"shadowsocks","settings":{"servers":[{"address":"%s","port":%s,"method":"%s","password":"%s"}]}}' \
        "$(json_escape "$tag")" "$host" "$port" "$method" "$(json_escape "$password")"
}

parse_trojan() {
    local body="${1#trojan://}"
    local tag="$(url_decode "${body##*#}")"; body="${body%%#*}"
    local passhost="${body%%\?*}"; local params="${body#*\?}"
    [ "$params" = "$body" ] && params=""
    local password="${passhost%%@*}"
    local hostport="${passhost#*@}"; local host="${hostport%%:*}"; local port="${hostport##*:}"

    local security=$(get_param "$params" security)
    local network=$(get_param "$params" type)
    local sni=$(get_param "$params" sni)
    local fp=$(get_param "$params" fp)
    local path=$(url_decode "$(get_param "$params" path)")
    local phost=$(get_param "$params" host)
    local alpn=$(get_param "$params" alpn)
    local spath=$(url_decode "$(get_param "$params" serviceName)")
    local mode=$(get_param "$params" mode)

    [ -z "$security" ] && security="tls"
    [ -z "$network" ] && network="tcp"
    [ -z "$tag" ] && tag="proxy-$IDX"

    local stream=$(build_stream "$network" "$security" "$sni" "$fp" "" "" "$alpn" "$path" "$spath" "$phost" "$mode" "$host")

    printf '{"tag":"%s","protocol":"trojan","settings":{"servers":[{"address":"%s","port":%s,"password":"%s"}]},%s}' \
        "$(json_escape "$tag")" "$host" "$port" "$(json_escape "$password")" "$stream"
}

parse_hy2() {
    # hysteria2://PASSWORD@HOST:PORT?params#TAG  or  hy2://...
    # Xray config: protocol "hysteria", settings.version=2,
    #   streamSettings.network="hysteria", hysteriaSettings.version=2, .auth=PASSWORD
    local body="$1"
    body="${body#hysteria2://}"; body="${body#hy2://}"
    local tag="$(url_decode "${body##*#}")"; body="${body%%#*}"
    local passhost="${body%%\?*}"; local params="${body#*\?}"
    [ "$params" = "$body" ] && params=""
    local password="${passhost%%@*}"
    local hostport="${passhost#*@}"; local host="${hostport%%:*}"; local port="${hostport##*:}"

    local sni=$(get_param "$params" sni)
    local insecure=$(get_param "$params" insecure)
    local obfs=$(get_param "$params" obfs)
    local obfs_pw=$(url_decode "$(get_param "$params" obfs-password)")
    local alpn=$(get_param "$params" alpn)

    [ -z "$sni" ] && sni="$host"
    [ -z "$tag" ] && tag="proxy-$IDX"
    local jtag=$(json_escape "$tag")
    local jpass=$(json_escape "$password")

    local insecure_j="false"
    [ "$insecure" = "1" ] && insecure_j="true"

    local alpn_j=""
    [ -n "$alpn" ] && alpn_j="\"alpn\":[\"$(echo "$alpn" | sed 's/,/","/g')\"],"

    # Salamander obfuscation goes in finalmask/udpmasks (Xray v26+)
    local obfs_j=""
    if [ "$obfs" = "salamander" ] && [ -n "$obfs_pw" ]; then
        obfs_j=",\"finalmask\":{\"udpmasks\":{\"type\":\"salamander\",\"password\":\"$(json_escape "$obfs_pw")\"}}"
    fi

    printf '{"tag":"%s","protocol":"hysteria","settings":{"version":2,"address":"%s","port":%s},"streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"%s"},"security":"tls","tlsSettings":{"serverName":"%s",%s"allowInsecure":%s}%s}}' \
        "$jtag" "$host" "$port" "$jpass" "$sni" "$alpn_j" "$insecure_j" "$obfs_j"
}

# --- Main ---

if [ -z "$PROXY_LINKS" ]; then
    echo "ERROR: PROXY_LINKS env is empty. Pass one or more proxy links." >&2
    exit 1
fi

TMPLINKS=/tmp/_links.txt
printf '%s\n' "$PROXY_LINKS" | tr ' ' '\n' | grep -v '^$' > "$TMPLINKS"

OUTBOUND_LIST=""
IDX=0
while IFS= read -r link; do
    [ -z "$link" ] && continue
    OB=""
    case "$link" in
        vless://*)      OB=$(parse_vless "$link");;
        vmess://*)      OB=$(parse_vmess "$link");;
        ss://*)         OB=$(parse_ss "$link");;
        trojan://*)     OB=$(parse_trojan "$link");;
        hysteria2://*)  OB=$(parse_hy2 "$link");;
        hy2://*)        OB=$(parse_hy2 "$link");;
        *)              echo "SKIP unknown: ${link:0:40}..." >&2; continue;;
    esac
    [ -z "$OB" ] && continue
    # mux packs many client connections into one TLS connection; incompatible with vision flow and hysteria
    if [ "${MUX:-0}" -gt 0 ] && ! echo "$OB" | grep -q -e '"flow"' -e '"protocol":"hysteria"'; then
        OB="${OB%\}},\"mux\":{\"enabled\":true,\"concurrency\":$MUX}}"
    fi
    [ -n "$OUTBOUND_LIST" ] && OUTBOUND_LIST="$OUTBOUND_LIST,$OB" || OUTBOUND_LIST="$OB"
    IDX=$((IDX+1))
done < "$TMPLINKS"
rm -f "$TMPLINKS"

[ -z "$OUTBOUND_LIST" ] && { echo "ERROR: no valid proxy links parsed" >&2; exit 1; }

mkdir -p /etc/xray
cat > "$CONFIG" <<EOCFG
{
  "log":{"loglevel":"${LOGLEVEL:-warning}"},
  "policy":{"levels":{"0":{"connIdle":${CONN_IDLE:-120}}}},
  "inbounds":[{
    "tag":"redir","port":$PORT,"protocol":"dokodemo-door",
    "settings":{"network":"tcp","followRedirect":true},
    "streamSettings":{"sockopt":{"tproxy":"redirect"}}
  }],
  "outbounds":[$OUTBOUND_LIST,{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]
}
EOCFG

echo "--- generated xray config ---"
cat "$CONFIG"
echo ""
# Router routes marked traffic here; REDIRECT must happen in this netns so xray can read SO_ORIGINAL_DST
IPT=$(command -v iptables-legacy || command -v iptables)
IFACE=$(ip route | awk '/^default/{print $5; exit}')
RULE="PREROUTING -i $IFACE -p tcp -m addrtype ! --dst-type LOCAL -j REDIRECT --to-ports $PORT"
$IPT -t nat -C $RULE 2>/dev/null || $IPT -t nat -A $RULE
echo "--- redirect: tcp in on $IFACE -> :$PORT ---"

echo "--- starting xray on :$PORT ($IDX outbound(s)) ---"
/usr/bin/xray run -test -config "$CONFIG" >/dev/null || { echo "ERROR: xray rejected the config" >&2; exit 1; }

# restart xray if it dies (e.g. OOM-killed under load) instead of leaving the container stopped
set +e
trap 'kill "$PID" 2>/dev/null; exit 0' TERM INT
while :; do
    /usr/bin/xray run -config "$CONFIG" &
    PID=$!
    wait "$PID"
    echo "--- xray exited (code $?), restarting in 3s ---" >&2
    sleep 3
done
