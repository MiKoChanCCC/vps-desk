#!/bin/sh
set -eu
export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin
umask 077
session=/private/var/run/vps-desk-wg
conf="$session/vps-desk-wg.conf"
anchor=com.apple/vps-desk-wg
wg_job_label=com.vpsdesk.wg
wg_plist="$session/wg.plist"
wg_log="$session/wg-quick.log"
wg_done="$session/wg.done"
quick=$1
action=$2

fail() {
    echo "$1" >&2
    exit 1
}

is_static_host_route() {
    info=$(route -n get "$1" 2>/dev/null) || return 1
    flags=$(printf '%s\n' "$info" | awk '/flags:/{print $2;exit}')
    case "$flags" in
        *HOST*) ;;
        *) return 1 ;;
    esac
    case "$flags" in
        *STATIC*) ;;
        *) return 1 ;;
    esac
    case "$flags" in
        *WASCLONED*) return 1 ;;
    esac
    if [ "${2:-}" != "" ]; then
        printf '%s\n' "$info" | awk '/gateway:/{print $2;exit}' | grep -Fxq "$2"
    fi
}

iface_ipv4_cidr() {
    ifconfig "$1" 2>/dev/null | awk '$1=="inet" && $3=="netmask" {print $2, $4; exit}' | {
        read -r ip mask || return 1
        case "$mask" in
            0x?*)
                hex=${mask#0x}
                case "$hex" in
                    *[!0-9a-fA-F]*) return 1 ;;
                esac
                ;;
            *) return 1 ;;
        esac
        IFS=. read -r a b c d <<EOF
$ip
EOF
        mask_val=$(($mask))
        ip_val=$(((a << 24) | (b << 16) | (c << 8) | d))
        net_val=$((ip_val & mask_val))
        prefix=0
        bit=31
        while [ "$bit" -ge 0 ]; do
            if [ $(((mask_val >> bit) & 1)) -eq 1 ]; then
                prefix=$((prefix + 1))
            fi
            bit=$((bit - 1))
        done
        printf '%d.%d.%d.%d/%d\n' \
            $(((net_val >> 24) & 255)) \
            $(((net_val >> 16) & 255)) \
            $(((net_val >> 8) & 255)) \
            $((net_val & 255)) \
            "$prefix"
    }
}

clear_stale_wg_name() {
    wg_dir=${1:-/var/run/wireguard}
    name_file="$wg_dir/vps-desk-wg.name"
    [ -f "$name_file" ] || return 0
    stale=$(cat "$name_file" 2>/dev/null) || return 1
    case "$stale" in
        utun[0-9]*)
            suffix=${stale#utun}
            case "$suffix" in
                *[!0-9]*) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
    active=$(wg show interfaces 2>/dev/null) || return 1
    case " $active " in
        *" $stale "*) return 1 ;;
    esac
    rm -f "$wg_dir/$stale.sock" "$name_file"
}

xml_escape() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

write_wg_launchd_plist() {
    q_xml=$(xml_escape "$1")
    c_xml=$(xml_escape "$2")
    l_xml=$(xml_escape "$3")
    d_xml=$(xml_escape "$4")
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$wg_job_label</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>umask 077; export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin; "\$1" up "\$2" &gt;"\$3" 2&gt;&amp;1; rc=\$?; printf '%s\n' "\$rc" &gt;"\$4.tmp" &amp;&amp; mv -f "\$4.tmp" "\$4"; if [ "\$rc" -eq 0 ]; then utun=\$(cat /var/run/wireguard/vps-desk-wg.name 2&gt;/dev/null || true); while [ -n "\$utun" ] &amp;&amp; ifconfig "\$utun" &gt;/dev/null 2&gt;&amp;1; do sleep 5; done; fi; exit "\$rc"</string>
        <string>vps-desk-wg</string>
        <string>$q_xml</string>
        <string>$c_xml</string>
        <string>$l_xml</string>
        <string>$d_xml</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>AbandonProcessGroup</key>
    <false/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
EOF
}

bootout_wg_job() {
    launchctl bootout "system/$wg_job_label" >/dev/null 2>&1 || true
    bootout_i=0
    while launchctl print "system/$wg_job_label" >/dev/null 2>&1; do
        bootout_i=$((bootout_i + 1))
        [ "$bootout_i" -lt 25 ] || return 1
        sleep 0.2
    done
    return 0
}

cleanup() {
    failed=0
    if [ -f "$session/pf" ]; then
        if pfctl -a "$anchor" -F nat >/dev/null && pfctl -a "$anchor" -F rules >/dev/null; then
            rm -f "$session/pf"
        else
            failed=1
        fi
    fi
    if [ -s "$session/bridge_cidr" ]; then
        pfctl -k "$(cat "$session/bridge_cidr")" >/dev/null 2>&1 || true
    fi
    if [ -s "$session/token" ]; then
        if pfctl -X "$(cat "$session/token")" >/dev/null; then
            rm -f "$session/token"
        else
            failed=1
        fi
    fi
    if [ -e "$session/up" ]; then
        if [ ! -s "$wg_done" ]; then
            bootout_wg_job || failed=1
        fi
        if "$quick" down "$conf" || [ ! -e /var/run/wireguard/vps-desk-wg.name ] || clear_stale_wg_name; then
            rm -f "$session/up"
        else
            failed=1
        fi
    fi
    bootout_wg_job || failed=1
    if [ -s "$session/endpoint" ] && [ -s "$session/gateway" ]; then
        endpoint=$(cat "$session/endpoint")
        gateway=$(cat "$session/gateway")
        if is_static_host_route "$endpoint" "$gateway"; then
            route -n delete -host "$endpoint" "$gateway" >/dev/null || failed=1
        fi
    fi
    if [ -s "$session/forward" ]; then
        sysctl -w "net.inet.ip.forwarding=$(cat "$session/forward")" >/dev/null || failed=1
    fi
    if [ "$failed" -ne 0 ]; then
        echo '热点清理未完成，请重试关闭。' >&2
        return 1
    fi
    rm -f "$conf" "$wg_plist" "$wg_log" "$wg_done" "$wg_done.tmp" "$session/bridge_cidr" "$session/forward" "$session/token" "$session/endpoint" "$session/gateway" "$session/utun"
    rmdir "$session"
}

if [ "$action" = stop ]; then
    if [ -d "$session" ]; then cleanup; fi
    exit 0
fi

stage=$3
endpoint=$4
client=$5
expected=$6
bridge=$7
[ "$(ifconfig "$bridge" | awk '/status:/{print $2}')" = active ] || fail '请先开启系统 Wi-Fi 互联网共享。'
pfctl -sn 2>/dev/null | grep -Fq 'nat-anchor "com.apple/*"' || fail '系统缺少可用的 NAT 锚点。'
pfctl -sn 2>/dev/null | grep -Fq 'rdr-anchor "com.apple/*"' || fail '系统缺少可用的 RDR 锚点。'
pfctl -sr 2>/dev/null | grep -Fq 'anchor "com.apple/*"' || fail '系统缺少可用的 PF 锚点。'
[ ! -e /var/run/wireguard/vps-desk-wg.name ] || fail '同名隧道正在使用，请先关闭。'
mkdir -m 700 "$session" || fail '上次热点会话尚未清理，请先关闭。'
trap 'cleanup' EXIT
trap 'exit 1' HUP INT TERM
install -m 600 "$stage" "$conf"
# Only accept the fields generated by the server. Never run configuration hooks.
awk '/^[[:space:]]*$/ || /^\[(Interface|Peer)\]$/ {next}
    /^(PrivateKey|Address|DNS|MTU|PublicKey|PresharedKey|Endpoint|AllowedIPs|PersistentKeepalive) = [a-zA-Z0-9:., +\/=]+$/ {next}
    {exit 1}' "$conf" || fail 'WireGuard 配置包含不支持的字段。'
if ! is_static_host_route "$endpoint"; then
    gateway=$(route -n get "$endpoint" 2>/dev/null | awk '/gateway:/{print $2;exit}')
    [ -n "$gateway" ] || gateway=$(route -n get default 2>/dev/null | awk '/gateway:/{print $2;exit}')
    [ -n "$gateway" ] || fail '未找到 VPS 的 IPv4 网关。'
    # Replace any WASCLONED host cache entry with a STATIC bypass route so
    # AllowedIPs = 0.0.0.0/1, 128.0.0.0/1 cannot loop WireGuard UDP back into utun.
    route -n delete -host "$endpoint" >/dev/null 2>&1 || true
    route -n add -host "$endpoint" "$gateway" >/dev/null
    printf '%s\n' "$gateway" > "$session/gateway"
    printf '%s\n' "$endpoint" > "$session/endpoint"
fi
touch "$session/up"
# Launch wg-quick in its own LaunchDaemon job instead of inheriting
# com.apple.security.authtrampoline (which has EnablePressuredExit=true and
# gets reaped by JETSAM_REASON_MEMORY_IDLE_EXIT, killing wireguard-go).
bootout_wg_job || fail '清理旧的 WireGuard 后台任务超时。'
rm -f "$wg_log" "$wg_done" "$wg_done.tmp"
write_wg_launchd_plist "$quick" "$conf" "$wg_log" "$wg_done" > "$wg_plist"
chown root:wheel "$wg_plist"
chmod 644 "$wg_plist"
launchctl bootstrap system "$wg_plist"
wait_i=0
while [ ! -s "$wg_done" ]; do
    wait_i=$((wait_i + 1))
    if [ "$wait_i" -ge 60 ]; then
        cat "$wg_log" >&2 2>/dev/null || true
        fail '启动 WireGuard 隧道超时。'
    fi
    sleep 0.5
done
wg_rc=$(cat "$wg_done")
if [ "$wg_rc" -ne 0 ]; then
    cat "$wg_log" >&2 2>/dev/null || true
    fail '启动 WireGuard 隧道失败。'
fi
cat "$wg_log" >&2 2>/dev/null || true
utun=$(ifconfig -a | awk -v address="$client" '/^[^ \t]/ {iface=$1;sub(":$", "", iface)}
    $1=="inet" && $2==address && iface ~ /^utun[0-9]+$/ {print iface;exit}')
[ -n "$utun" ] || fail '找不到本次 WireGuard 隧道地址。'
utun_index=$(netstat -I "$utun" -n | awk '$3 ~ /^<Link#[0-9]+>$/ {sub(/^<Link#/, "", $3); sub(/>$/, "", $3); print $3; exit}')
case "$utun_index" in
    ''|*[!0-9]*) fail '无法取得 WireGuard 隧道接口索引。' ;;
esac
utun_mtu=$(ifconfig "$utun" | awk '{for(i=1;i<NF;i++) if($i=="mtu"){print $(i+1); exit}}')
max_mss=1240
case "$utun_mtu" in
    ''|*[!0-9]*) ;;
    *) if [ "$utun_mtu" -ge 576 ] && [ "$utun_mtu" -le 1500 ]; then max_mss=$((utun_mtu - 40)); fi ;;
esac
attempt=0
until wg show "$utun" latest-handshakes | grep -Eq '[[:space:]][1-9][0-9]*$'; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 15 ] || fail 'WireGuard 握手超时。'
    sleep 1
done
for server in 1.1.1.1 8.8.8.8; do
    route -n get "$server" | awk '/interface:/{print $2}' | grep -Fxq "$utun" || fail 'DNS 路由未进入隧道。'
done
sysctl -n net.inet.ip.forwarding > "$session/forward"
sysctl -w net.inet.ip.forwarding=1 >/dev/null
pfctl -E 2>&1 | awk '/Token/ {print $NF}' > "$session/token"
grep -Eq '^[0-9]+$' "$session/token" || fail '无法取得 PF 引用。'
touch "$session/pf"
# Override com.apple.internet-sharing's rtable rule with quick + rtable <utun>,
# clamp TCP MSS to the tunnel MTU, redirect shared-interface DNS into the tunnel,
# and return immediately on IPv6 so clients do not stall waiting for timeouts.
pfctl -a "$anchor" -f - <<EOF
scrub in on $bridge inet proto tcp all max-mss $max_mss
nat on $utun inet from ($bridge:network) to any -> ($utun)
rdr on $bridge inet proto { udp tcp } from ($bridge:network) to ($bridge) port 53 -> 1.1.1.1 port 53
pass in quick on $bridge inet proto udp from any port 68 to any port 67 keep state
pass in quick on $bridge inet from ($bridge:network) to ($bridge:network) flags any keep state
pass in quick on $bridge inet from ($bridge:network) to any flags any keep state rtable $utun_index
block return in quick on $bridge inet6 all
EOF
pfctl -a "$anchor" -sn | grep -Fq "nat on $utun " || fail '热点 NAT 规则未生效。'
pfctl -a "$anchor" -sn | grep -Fq "rdr on $bridge " || fail '热点 DNS 规则未生效。'
pfctl -a "$anchor" -sr | grep -Fq "rtable $utun_index" || fail '热点转发规则未生效。'
bridge_cidr=$(iface_ipv4_cidr "$bridge" 2>/dev/null || true)
if [ -n "$bridge_cidr" ]; then
    printf '%s\n' "$bridge_cidr" > "$session/bridge_cidr"
    pfctl -k "$bridge_cidr" >/dev/null 2>&1 || true
fi
verified=0
for host in api.ipify.org checkip.amazonaws.com; do
    if result=$(curl -q -4 -fsS --noproxy '*' --max-time 8 -w '|%{local_ip}|%{remote_ip}' "https://$host/"); then
        result=$(printf '%s' "$result" | tr -d '\r\n')
        case "$result" in *'|198.18.'*|*'|198.19.'*) fail 'DNS 返回了虚拟地址。';; esac
        case "$result" in "$expected|$client|"*) verified=1; break;; *) fail '实际出口与隧道地址校验失败。';; esac
    fi
done
[ "$verified" -eq 1 ] || fail 'HTTPS 出口验证失败。'
printf '%s\n' "$utun" > "$session/utun"
chmod 644 "$session/utun"
chmod 711 "$session"
trap - EXIT HUP INT TERM
