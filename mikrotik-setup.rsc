# MikroTik hAP ac3 (RouterOS 7, arm) - xray container, domain-based routing
# LAN = 192.168.88.0/24, router = 192.168.88.1 - change if yours differ.
# Paste block by block into the terminal.

# --- 0. Remove rules from the old (broken) setup, if they were added ---
/ip/route remove [find comment="xray-route"]
/ip/firewall/nat remove [find comment~"xray"]
/ip/firewall/mangle remove [find comment~"xray"]

# --- 1. Container package + device-mode (once) ---
# Upload container-<your ROS version>-arm.npk (from "Extra packages" for your version) to Files, then:
#   /system/reboot
# Then:
#   /system/device-mode/update container=yes
# and within 5 minutes press the reset/mode button on the router (or power-cycle it).

# --- 2. Container network ---
/interface/veth add name=veth-xray address=172.17.0.2/24 gateway=172.17.0.1
/interface/bridge add name=br-xray
/interface/bridge/port add bridge=br-xray interface=veth-xray
/ip/address add address=172.17.0.1/24 interface=br-xray
# so the container can reach the router's DNS (default config drops input from non-LAN)
/interface/list/member add list=LAN interface=br-xray
/ip/firewall/nat add chain=srcnat src-address=172.17.0.0/24 out-interface-list=WAN action=masquerade comment="xray-nat"
/ip/dns set allow-remote-requests=yes

# --- 3. Container ---
# In the link, every "?" must be written as "\?" or the RouterOS terminal eats it.
/container/config set registry-url=https://ghcr.io tmpdir=tmp
/container/envs add name=xray key=PROXY_LINKS value="vless://UUID@HOST:443\?security=tls&type=grpc&serviceName=grpc&fp=chrome&alpn=h2#my-server"
/container add remote-image=testdomaintestdomain/xray-mikrotik:latest interface=veth-xray root-dir=xray envlist=xray dns=172.17.0.1 start-on-boot=yes logging=yes
# wait until /container print shows status=stopped (image extracted), then:
/container start [find root-dir=xray]

# --- 4. Domains -> address-list via-proxy ---
/ip/dns/static
add name=youtube.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=googlevideo.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=ytimg.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=ggpht.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=youtu.be match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=instagram.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=cdninstagram.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=x.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=twitter.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=twimg.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=facebook.com match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy
add name=fbcdn.net match-subdomain=yes type=FWD forward-to=8.8.8.8 address-list=via-proxy

# --- 5. Routing: TCP to via-proxy -> container (no dst-nat on the router!) ---
/routing/table add name=to-xray fib
/ip/route add dst-address=0.0.0.0/0 gateway=172.17.0.2 routing-table=to-xray comment="xray"

/ip/firewall/mangle
add chain=prerouting src-address=192.168.88.0/24 dst-address-list=via-proxy protocol=tcp connection-mark=no-mark action=mark-connection new-connection-mark=xray passthrough=yes comment="xray"
add chain=prerouting src-address=192.168.88.0/24 connection-mark=xray action=mark-routing new-routing-mark=to-xray passthrough=no comment="xray"

# FastTrack skips mangle - exclude marked connections from it
/ip/firewall/filter set [find action=fasttrack-connection] connection-mark=no-mark
# QUIC (UDP 443) can't go through the tunnel - reject it so browsers fall back to TCP
/ip/firewall/filter add chain=forward src-address=192.168.88.0/24 dst-address-list=via-proxy protocol=udp dst-port=443 action=reject reject-with=icmp-port-unreachable place-before=0 comment="xray-noquic"

# --- 6. Clients must use the router as DNS ---
/ip/dhcp-server/network set [find] dns-server=192.168.88.1

# --- Checks ---
# /container print
# /log print where topics~"container"
# /ip/firewall/address-list print where list=via-proxy
# /ip/firewall/mangle print stats where comment="xray"
