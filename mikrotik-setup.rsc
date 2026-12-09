# ============================================================
# MikroTik RouterOS 7 — Xray container + domain-based routing
# ============================================================
# Xray = тупой туннель, получает только IP через dst-nat.
# Домены резолвятся на MikroTik, IP попадают в address-list.
#
# Правь: LAN_SUBNET, PROXY_LINKS, домены в секции DNS
# ============================================================

# --- 1. Переменные (подставь свои) ---
:local lanSubnet "192.168.88.0/24"

# --- 2. Veth + Bridge для контейнера ---
/interface/veth
add name=veth-xray address=172.17.0.2/24 gateway=172.17.0.1

/interface/bridge
add name=br-xray

/interface/bridge/port
add bridge=br-xray interface=veth-xray

/ip/address
add address=172.17.0.1/24 interface=br-xray

# NAT для контейнера (чтобы xray мог ходить в интернет)
/ip/firewall/nat
add chain=srcnat src-address=172.17.0.0/24 action=masquerade comment="xray-container-nat"

# --- 3. Контейнер (после загрузки .tar на disk1/) ---
# Envs — сюда кидаешь ссылки
/container/envs
add name=xray-env key=PROXY_LINKS value="vless://UUID@SERVER:443?security=reality&type=tcp&sni=example.com&fp=chrome&pbk=KEY&sid=SID&flow=xtls-rprx-vision#my-server"
add name=xray-env key=LISTEN_PORT value="12345"

/container
add file=disk1/xray-mikrotik.tar interface=veth-xray \
    envlist=xray-env root-dir=disk1/xray hostname=xray logging=yes

# Запуск: /container start 0

# --- 4. DNS static — домены через прокси ---
# Каждый домен резолвится через 8.8.8.8 и IP попадает в address-list "via-proxy"
# timeout=1h — IP живёт час, потом перерезолвится
/ip/dns/static

# YouTube
add forward-to=8.8.8.8 type=FWD regexp=".*\\.youtube\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.googlevideo\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.ytimg\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.ggpht\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.youtube-nocookie\\.com" address-list=via-proxy address-list-timeout=1h

# Instagram
add forward-to=8.8.8.8 type=FWD regexp=".*\\.instagram\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.cdninstagram\\.com" address-list=via-proxy address-list-timeout=1h

# Twitter/X
add forward-to=8.8.8.8 type=FWD regexp=".*\\.twitter\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.twimg\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.x\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.t\\.co" address-list=via-proxy address-list-timeout=1h

# Facebook
add forward-to=8.8.8.8 type=FWD regexp=".*\\.facebook\\.com" address-list=via-proxy address-list-timeout=1h
add forward-to=8.8.8.8 type=FWD regexp=".*\\.fbcdn\\.net" address-list=via-proxy address-list-timeout=1h

# Добавляй свои:
# add forward-to=8.8.8.8 type=FWD regexp=".*\\.example\\.com" address-list=via-proxy address-list-timeout=1h

# --- 5. Mangle — маркируем трафик к via-proxy ---
/ip/firewall/mangle
add chain=prerouting dst-address-list=via-proxy src-address=192.168.88.0/24 \
    action=mark-routing new-routing-mark=to-xray passthrough=no \
    comment="mark-proxy-traffic"

# --- 6. Routing — маркированный трафик идёт в контейнер ---
/ip/route
add dst-address=0.0.0.0/0 gateway=172.17.0.2 routing-mark=to-xray distance=1 comment="xray-route"

# --- 7. dst-nat — перенаправляем на порт Xray ---
/ip/firewall/nat
add chain=dstnat routing-mark=to-xray protocol=tcp \
    action=dst-nat to-addresses=172.17.0.2 to-ports=12345 \
    comment="xray-dstnat-tcp"
add chain=dstnat routing-mark=to-xray protocol=udp \
    action=dst-nat to-addresses=172.17.0.2 to-ports=12345 \
    comment="xray-dstnat-udp"

# --- 8. DHCP — клиенты используют DNS роутера ---
# (иначе DNS static не сработает)
/ip/dhcp-server/network
set [find] dns-server=192.168.88.1
