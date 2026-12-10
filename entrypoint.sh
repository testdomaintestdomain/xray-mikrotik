#!/bin/sh
set -e

PORT="${LISTEN_PORT:-12345}"
CONFIG="/etc/xray/config.json"

# Share-link schemes: vless, vmess (base64 JSON and URI), trojan, ss (SIP002/SIP022/legacy),
# hysteria2/hy2, socks/socks5, wireguard/wg. Param names follow libXray, 3x-ui and v2rayN;
# JSON field names follow Xray-core v26 infra/conf.

# --- JSON / URL helpers (all return 0: they run inside $(...) under set -e) ---

url_decode() { printf '%b' "$(printf '%s' "$1" | sed 's/%\([0-9A-Fa-f][0-9A-Fa-f]\)/\\x\1/g')"; }
get_param()  { printf '%s' "$1" | tr '&' '\n' | grep "^${2}=" | head -1 | cut -d= -f2-; }
qp()         { url_decode "$(get_param "$1" "$2")"; }
js()         { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"; }
opt()        { [ -z "$2" ] || printf ',"%s":%s' "$1" "$(js "$2")"; }
optnum()     { case "$2" in ''|*[!0-9]*) ;; *) printf ',"%s":%s' "$1" "$2";; esac; }
jlist()      { printf '[%s]' "$(printf '%s' "$1" | tr ',' '\n' | sed 's/\\/\\\\/g; s/"/\\"/g; s/.*/"&"/' | paste -sd, -)"; }
optlist()    { [ -z "$2" ] || printf ',"%s":%s' "$1" "$(jlist "$2")"; }
is_port()    { case "$1" in ''|*[!0-9]*) return 1;; esac; }

# base64 that tolerates URL-safe alphabet and missing padding (3x-ui emits RawURLEncoding)
b64d() {
    local s
    s=$(printf '%s' "$1" | tr '_-' '/+')
    case $(( ${#s} % 4 )) in 2) s="$s==";; 3) s="$s=";; esac
    printf '%s' "$s" | base64 -d 2>/dev/null || true
}

# vmess JSON field (string or number); "\/" unescaped
jget() { printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" | head -1 | sed 's#\\/#/#g'; }

# scheme://userinfo@host:port?query#tag -> U_USER U_HOST U_PORT U_QUERY U_TAG (IPv6 [..] aware)
parse_url() {
    local b="${1#*://}"
    U_TAG=""; U_QUERY=""; U_USER=""
    case "$b" in *'#'*) U_TAG=$(url_decode "${b#*#}"); b="${b%%#*}";; esac
    case "$b" in *'?'*) U_QUERY="${b#*\?}"; b="${b%%\?*}";; esac
    case "$b" in *@*) U_USER="${b%@*}"; b="${b##*@}";; esac
    b="${b%/}"
    case "$b" in
        \[*) U_HOST="${b%%]*}"; U_HOST="${U_HOST#[}"; U_PORT="${b##*]:}";;
        *)   U_HOST="${b%:*}"; U_PORT="${b##*:}";;
    esac
}

load_query() {
    local q="$1"
    Q_TYPE=$(get_param "$q" type);        Q_SEC=$(get_param "$q" security)
    Q_SNI=$(qp "$q" sni);                 Q_FP=$(get_param "$q" fp)
    Q_PBK=$(qp "$q" pbk);                 Q_SID=$(get_param "$q" sid)
    Q_SPX=$(qp "$q" spx);                 Q_PQV=$(qp "$q" pqv)
    Q_ALPN=$(qp "$q" alpn);               Q_PATH=$(qp "$q" path)
    Q_HOST=$(qp "$q" host);               Q_SVC=$(qp "$q" serviceName)
    Q_MODE=$(get_param "$q" mode);        Q_EXTRA=$(qp "$q" extra)
    Q_HEADER=$(get_param "$q" headerType); Q_SEED=$(qp "$q" seed)
    Q_AUTH=$(qp "$q" authority);          Q_ECH=$(qp "$q" ech)
    Q_PCS=$(qp "$q" pcs);                 Q_VCN=$(qp "$q" vcn)
    Q_CS=$(qp "$q" cs);                   Q_FM=$(qp "$q" fm)
    Q_MTU=$(get_param "$q" mtu);          Q_TTI=$(get_param "$q" tti)
}

reset_query() {
    Q_TYPE=; Q_SEC=; Q_SNI=; Q_FP=; Q_PBK=; Q_SID=; Q_SPX=; Q_PQV=; Q_ALPN=; Q_PATH=; Q_HOST=; Q_SVC=
    Q_MODE=; Q_EXTRA=; Q_HEADER=; Q_SEED=; Q_AUTH=; Q_ECH=; Q_PCS=; Q_VCN=; Q_CS=; Q_FM=; Q_MTU=; Q_TTI=
}

# insecure/allowInsecure were removed from Xray v26 TLS; a link relying on them can't verify the server
check_insecure() {
    case "$(get_param "$1" insecure)$(get_param "$1" allowInsecure)" in
        *1*|*true*) echo "SKIP $2: insecure=1 is not supported by Xray v26 (use pcs=<cert sha256> in the link)" >&2; return 1;;
    esac
}

# --- streamSettings from Q_* (SERVER = outbound address, for SNI fallback) ---

tls_block() {
    printf ',"security":"tls","tlsSettings":{"serverName":%s' "$(js "$1")"
    [ -z "$Q_FP" ] || printf ',"fingerprint":%s' "$(js "$Q_FP")"
    optlist alpn "$Q_ALPN"
    opt pinnedPeerCertSha256 "$Q_PCS"
    opt verifyPeerCertByName "$Q_VCN"
    opt echConfigList "$Q_ECH"
    opt cipherSuites "$Q_CS"
    printf '}'
}

build_stream() {
    local net="${Q_TYPE:-raw}" mode="$Q_MODE" sni="$Q_SNI" sec="" tr="" fm=""
    case "$net" in
        tcp) net=raw;; splithttp) net=xhttp;; mkcp) net=kcp;; websocket) net=ws;;
        # Xray v26 removed the HTTP/2 transport; its official replacement is XHTTP stream-one
        h2|http) net=xhttp; mode=stream-one;;
    esac
    [ -n "$sni" ] || case "$net" in ws|httpupgrade) sni="$Q_HOST";; esac
    [ -n "$sni" ] || sni="$SERVER"
    [ -n "$Q_FP" ] || Q_FP=chrome

    case "$Q_SEC" in
        reality)
            sec=$(printf ',"security":"reality","realitySettings":{"serverName":%s,"fingerprint":%s,"publicKey":%s%s%s%s}' \
                "$(js "$sni")" "$(js "$Q_FP")" "$(js "$Q_PBK")" "$(opt shortId "$Q_SID")" "$(opt spiderX "$Q_SPX")" "$(opt mldsa65Verify "$Q_PQV")");;
        tls|xtls) sec=$(tls_block "$sni");;
    esac

    case "$net" in
        raw)
            if [ "$Q_HEADER" = http ]; then
                tr=$(printf ',"rawSettings":{"header":{"type":"http","request":{"path":%s%s}}}' \
                    "$(jlist "${Q_PATH:-/}")" "$([ -z "$Q_HOST" ] || printf ',"headers":{"Host":%s}' "$(jlist "$Q_HOST")")")
            fi;;
        ws)          tr=$(printf ',"wsSettings":{"path":%s%s}' "$(js "${Q_PATH:-/}")" "$(opt host "$Q_HOST")");;
        httpupgrade) tr=$(printf ',"httpupgradeSettings":{"path":%s%s}' "$(js "${Q_PATH:-/}")" "$(opt host "$Q_HOST")");;
        grpc)
            local mm=false; [ "$mode" = multi ] && mm=true
            tr=$(printf ',"grpcSettings":{"serviceName":%s,"multiMode":%s%s}' "$(js "$Q_SVC")" "$mm" "$(opt authority "$Q_AUTH")");;
        xhttp)
            tr=$(printf ',"xhttpSettings":{"path":%s%s%s%s}' "$(js "${Q_PATH:-/}")" "$(opt host "$Q_HOST")" "$(opt mode "$mode")" "${Q_EXTRA:+,\"extra\":$Q_EXTRA}");;
        kcp)
            tr=$(printf ',"kcpSettings":{"uplinkCapacity":12,"downlinkCapacity":100%s%s}' "$(optnum mtu "$Q_MTU")" "$(optnum tti "$Q_TTI")")
            # v26 moved mKCP seed/header obfuscation into finalmask (same layout as v2rayN)
            local masks='{"type":"mkcp-legacy"}' hdr=""
            [ -z "$Q_SEED" ] || masks=$(printf '{"type":"mkcp-legacy","settings":{"value":%s}}' "$(js "$Q_SEED")")
            case "$Q_HEADER" in srtp|utp|dtls|wireguard|dns) hdr="$Q_HEADER";; wechat-video) hdr=wechat;; esac
            [ -z "$hdr" ] || masks="$masks,{\"type\":\"mkcp-legacy\",\"settings\":{\"header\":\"$hdr\"}}"
            fm=",\"finalmask\":{\"udp\":[$masks]}";;
    esac
    [ -z "$Q_FM" ] || fm=",\"finalmask\":$Q_FM"

    printf '"streamSettings":{"network":"%s"%s%s%s}' "$net" "$sec" "$tr" "$fm"
}

# --- Protocol parsers: print one outbound JSON, or return 1 with a reason on stderr ---

parse_vless() {
    parse_url "$1"; load_query "$U_QUERY"; SERVER="$U_HOST"
    is_port "$U_PORT" || { echo "SKIP vless: bad port '$U_PORT'" >&2; return 1; }
    local enc flow
    enc=$(qp "$U_QUERY" encryption); flow=$(get_param "$U_QUERY" flow)
    printf '{"tag":%s,"protocol":"vless","settings":{"address":%s,"port":%s,"id":%s,"encryption":%s%s},%s}' \
        "$(js "$TAG")" "$(js "$U_HOST")" "$U_PORT" "$(js "$(url_decode "$U_USER")")" "$(js "${enc:-none}")" "$(opt flow "$flow")" "$(build_stream)"
}

parse_vmess() {
    local body="${1#vmess://}" scy
    body="${body%%#*}"
    case "$body" in
    *@*)  # AEAD URI form: vmess://uuid@host:port?encryption=auto&type=...
        parse_url "$1"; load_query "$U_QUERY"; SERVER="$U_HOST"
        scy=$(get_param "$U_QUERY" encryption)
        is_port "$U_PORT" || { echo "SKIP vmess: bad port" >&2; return 1; }
        printf '{"tag":%s,"protocol":"vmess","settings":{"address":%s,"port":%s,"id":%s,"security":%s},%s}' \
            "$(js "$TAG")" "$(js "$U_HOST")" "$U_PORT" "$(js "$(url_decode "$U_USER")")" "$(js "${scy:-auto}")" "$(build_stream)"
        return;;
    esac
    local j host port id net
    j=$(b64d "$body")
    host=$(jget "$j" add); port=$(jget "$j" port); id=$(jget "$j" id)
    is_port "$port" && [ -n "$host" ] && [ -n "$id" ] || { echo "SKIP vmess: can't decode JSON" >&2; return 1; }
    [ -n "$TAG_FROM_LINK" ] || TAG=$(jget "$j" ps)
    [ -n "$TAG" ] || TAG="proxy-$IDX"
    reset_query; SERVER="$host"
    net=$(jget "$j" net); Q_TYPE="$net"
    Q_SEC=$(jget "$j" tls); Q_SNI=$(jget "$j" sni); Q_ALPN=$(jget "$j" alpn); Q_FP=$(jget "$j" fp)
    Q_HOST=$(jget "$j" host); Q_PATH=$(jget "$j" path); Q_HEADER=$(jget "$j" type)
    Q_ECH=$(jget "$j" ech); Q_PCS=$(jget "$j" pcs); Q_VCN=$(jget "$j" vcn); Q_AUTH=$(jget "$j" authority)
    Q_MODE=$(jget "$j" mode)
    case "$net" in
        grpc) Q_SVC="$Q_PATH"; [ "$Q_HEADER" = multi ] && Q_MODE=multi;;   # vmess JSON keeps serviceName in "path"
        kcp|mkcp) Q_SEED="$Q_PATH";;
    esac
    scy=$(jget "$j" scy)
    printf '{"tag":%s,"protocol":"vmess","settings":{"address":%s,"port":%s,"id":%s,"security":%s},%s}' \
        "$(js "$TAG")" "$(js "$host")" "$port" "$(js "$id")" "$(js "${scy:-auto}")" "$(build_stream)"
}

parse_trojan() {
    parse_url "$1"; load_query "$U_QUERY"; SERVER="$U_HOST"
    check_insecure "$U_QUERY" trojan || return 1
    is_port "$U_PORT" || { echo "SKIP trojan: bad port" >&2; return 1; }
    [ -n "$Q_SEC" ] || Q_SEC=tls
    printf '{"tag":%s,"protocol":"trojan","settings":{"address":%s,"port":%s,"password":%s},%s}' \
        "$(js "$TAG")" "$(js "$U_HOST")" "$U_PORT" "$(js "$(url_decode "$U_USER")")" "$(build_stream)"
}

parse_ss() {
    local body="${1#ss://}" method pass dec ui plugin stream=""
    body="${body%%#*}"
    case "${body%%\?*}" in
        *@*) parse_url "$1"
             ui=$(url_decode "$U_USER")
             case "$ui" in *:*) dec="$ui";; *) dec=$(b64d "$U_USER");; esac;;   # SIP022 plain or SIP002 base64
        *)   # legacy: ss://BASE64(method:pass@host:port)#tag
             dec=$(b64d "${body%%\?*}")
             parse_url "ss://$dec${1#"ss://${body%%\?*}"}"
             dec="${dec%@*}";;
    esac
    method="${dec%%:*}"; pass="${dec#*:}"
    [ -n "$method" ] && [ "$method" != "$dec" ] || { echo "SKIP ss: can't decode method:password" >&2; return 1; }
    is_port "$U_PORT" || { echo "SKIP ss: bad port" >&2; return 1; }
    load_query "$U_QUERY"; SERVER="$U_HOST"
    plugin=$(qp "$U_QUERY" plugin)
    if [ -n "$plugin" ]; then
        case ";$plugin;" in
            *';obfs=http;'*|*';obfs-local;obfs=http'*|obfs-local*obfs=http*)
                Q_TYPE=raw; Q_HEADER=http; Q_PATH=/
                Q_HOST=$(printf '%s' "$plugin" | tr ';' '\n' | grep '^obfs-host=' | cut -d= -f2-);;
            *) echo "SKIP ss: plugin '${plugin%%;*}' is not supported by Xray" >&2; return 1;;
        esac
    fi
    [ -z "$Q_TYPE$Q_SEC" ] || stream=",$(build_stream)"
    printf '{"tag":%s,"protocol":"shadowsocks","settings":{"address":%s,"port":%s,"method":%s,"password":%s}%s}' \
        "$(js "$TAG")" "$(js "$U_HOST")" "$U_PORT" "$(js "$method")" "$(js "$pass")" "$stream"
}

parse_hy2() {
    parse_url "$1"; SERVER="$U_HOST"
    local q="$U_QUERY" ports="$U_PORT" port obfs opw psize masks="" quic=""
    check_insecure "$q" hysteria2 || return 1
    [ -z "$(get_param "$q" pinSHA256)" ] || { echo "SKIP hysteria2: pinSHA256 is not supported by Xray (use pcs=)" >&2; return 1; }
    load_query "$q"
    [ -z "$(get_param "$q" ports)" ] || ports=$(qp "$q" ports)
    [ -z "$(get_param "$q" mport)" ] || ports=$(qp "$q" mport)
    port=$(printf '%s' "$ports" | sed 's/[^0-9].*//')
    is_port "$port" || { echo "SKIP hysteria2: bad port '$ports'" >&2; return 1; }

    obfs=$(get_param "$q" obfs); opw=$(qp "$q" obfs-password)
    case "$obfs" in
        ''|none) ;;
        salamander|gecko)
            psize=""
            [ "$obfs" != gecko ] || psize="$(get_param "$q" minPacketSize)-$(get_param "$q" maxPacketSize)"
            masks=$(printf '{"type":"salamander","settings":{"password":%s%s}}' "$(js "$opw")" "$(opt packetSize "${psize#-}")");;
        *) echo "SKIP hysteria2: obfs '$obfs' not supported" >&2; return 1;;
    esac
    case "$ports" in *[,-]*)   # port hopping must wrap the raw socket, so it goes last
        local iv; iv=$(get_param "$q" hop-interval)
        masks="${masks:+$masks,}$(printf '{"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","interval":%s,"remotePorts":%s}}' "${iv:-30}" "$(js "$ports")")";;
    esac
    local up down; up=$(qp "$q" up); down=$(qp "$q" down)
    [ -z "$up$down" ] || quic=$(printf '"quicParams":{"congestion":"brutal"%s%s}' "$(opt brutalUp "$up")" "$(opt brutalDown "$down")")
    local fm=""
    if [ -n "$Q_FM" ]; then fm=",\"finalmask\":$Q_FM"
    elif [ -n "$masks$quic" ]; then fm=",\"finalmask\":{${masks:+\"udp\":[$masks]}${masks:+${quic:+,}}$quic}"
    fi
    printf '{"tag":%s,"protocol":"hysteria","settings":{"version":2,"address":%s,"port":%s},"streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"auth":%s}%s%s}}' \
        "$(js "$TAG")" "$(js "$U_HOST")" "$port" "$(js "$(url_decode "$U_USER")")" "$(tls_block "${Q_SNI:-$U_HOST}")" "$fm"
}

parse_socks() {
    parse_url "$1"
    is_port "$U_PORT" || { echo "SKIP socks: bad port" >&2; return 1; }
    local cred="" u
    if [ -n "$U_USER" ]; then
        u=$(url_decode "$U_USER")
        case "$u" in *:*) ;; *) u=$(b64d "$U_USER");; esac
        cred=$(printf '%s%s' "$(opt user "${u%%:*}")" "$(opt pass "${u#*:}")")
    fi
    printf '{"tag":%s,"protocol":"socks","settings":{"address":%s,"port":%s%s}}' "$(js "$TAG")" "$(js "$U_HOST")" "$U_PORT" "$cred"
}

parse_wireguard() {
    parse_url "$1"
    is_port "$U_PORT" || { echo "SKIP wireguard: bad port" >&2; return 1; }
    local q="$U_QUERY" pub addr ep res=""
    pub=$(qp "$q" publickey); addr=$(qp "$q" address)
    [ -n "$pub" ] && [ -n "$addr" ] || { echo "SKIP wireguard: publickey and address are required" >&2; return 1; }
    case "$U_HOST" in *:*) ep="[$U_HOST]:$U_PORT";; *) ep="$U_HOST:$U_PORT";; esac
    [ -z "$(get_param "$q" reserved)" ] || res=",\"reserved\":[$(qp "$q" reserved)]"
    # noKernelTun: the container has no writable /proc/sys, so use the userspace stack
    printf '{"tag":%s,"protocol":"wireguard","settings":{"noKernelTun":true,"secretKey":%s,"address":%s,"peers":[{"publicKey":%s,"endpoint":%s%s%s}]%s%s}}' \
        "$(js "$TAG")" "$(js "$(url_decode "$U_USER")")" "$(jlist "$addr")" "$(js "$pub")" "$(js "$ep")" \
        "$(opt preSharedKey "$(qp "$q" presharedkey)")" "$(optnum keepAlive "$(get_param "$q" keepalive)")" \
        "$(optnum mtu "$(get_param "$q" mtu)")" "$res"
}

# --- Main ---

if [ -z "$PROXY_LINKS" ]; then
    echo "ERROR: PROXY_LINKS env is empty. Pass one or more proxy links." >&2
    exit 1
fi

mkdir -p /etc/xray
TMPLINKS=/tmp/_links.txt
printf '%s\n' "$PROXY_LINKS" | tr ' ' '\n' | grep -v '^$' > "$TMPLINKS"

OUTBOUND_LIST=""
TAGS=","
IDX=0
while IFS= read -r link; do
    [ -z "$link" ] && continue
    reset_query
    TAG=""; TAG_FROM_LINK=""
    case "$link" in *'#'*) TAG=$(url_decode "${link##*#}"); TAG_FROM_LINK=1;; esac
    # vmess base64 JSON carries its name in "ps"; parse_vmess fills that in
    case "$link" in vmess://*@*) ;; vmess://*) ;; *) [ -n "$TAG" ] || TAG="proxy-$IDX";; esac
    [ -n "$TAG" ] || case "$link" in vmess://*@*) TAG="proxy-$IDX";; esac

    case "$link" in
        vless://*)                OB=$(parse_vless "$link") || continue;;
        vmess://*)                OB=$(parse_vmess "$link") || continue;;
        trojan://*)               OB=$(parse_trojan "$link") || continue;;
        ss://*)                   OB=$(parse_ss "$link") || continue;;
        hysteria2://*|hy2://*)    OB=$(parse_hy2 "$link") || continue;;
        socks://*|socks5://*)     OB=$(parse_socks "$link") || continue;;
        wireguard://*|wg://*)     OB=$(parse_wireguard "$link") || continue;;
        *) echo "SKIP unsupported scheme: $(printf '%s' "$link" | cut -c1-40)..." >&2; continue;;
    esac

    # mux packs client connections into fewer server connections; not valid with vision, hysteria, wireguard
    if [ "${MUX:-0}" -gt 0 ] && ! printf '%s' "$OB" | grep -q -e '"flow"' -e '"protocol":"hysteria"' -e '"protocol":"wireguard"'; then
        OB="${OB%\}},\"mux\":{\"enabled\":true,\"concurrency\":$MUX}}"
    fi

    # one bad link must not take the others down: validate each outbound on its own
    printf '{"outbounds":[%s]}' "$OB" > /tmp/_ob.json
    if ! ERR=$(/usr/bin/xray run -test -config /tmp/_ob.json 2>&1); then
        echo "SKIP $(printf '%s' "$link" | cut -d'?' -f1 | sed 's/:\/\/[^@]*@/:\/\/***@/'): $(printf '%s' "$ERR" | tail -1)" >&2
        continue
    fi
    T=$(printf '%s' "$OB" | sed -n 's/^{"tag":"\([^"]*\)".*/\1/p')
    case "$TAGS" in *",$T,"*) OB="{\"tag\":\"$T-$IDX\"${OB#\{\"tag\":\"$T\"}"; T="$T-$IDX";; esac
    TAGS="$TAGS$T,"
    [ -n "$OUTBOUND_LIST" ] && OUTBOUND_LIST="$OUTBOUND_LIST,$OB" || OUTBOUND_LIST="$OB"
    IDX=$((IDX+1))
done < "$TMPLINKS"
rm -f "$TMPLINKS" /tmp/_ob.json

[ -z "$OUTBOUND_LIST" ] && { echo "ERROR: no valid proxy links parsed" >&2; exit 1; }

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
