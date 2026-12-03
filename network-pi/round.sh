#!/usr/bin/env bash
# network-pi store round: start | stop | status | net-up
#
# The store-install round proven on this project's earlier round host (hoya-jailbreak/tools/
# bootstrap-round.sh, whose host-name and domain constants are copied verbatim
# below and cited there), ported to the Pi-AP topology:
#
#   Echo Show --wifi--> wlan0 (hostapd, this Pi) --> dnsmasq :53 --> every query
#   forwarded to dns-rewrite.py on 127.0.0.1:5354, which points the store's own
#   hosts at us, NXDOMAINs the OTA/update names, and relays everything else to
#   the router's resolver; the unit's TLS to the pointed names lands on
#   https-serve.py :443 (our AAA-anchored chain), which answers the store JSON
#   from files/, serves the APK bytes by name on the download host, relays
#   mas-ext with the three getDownloadUrl fields patched to describe OUR file;
#   everything else forwards through us, MASQUERADEd out eth0. An unfiltered
#   tcpdump on wlan0 records the whole side of the conversation.
#
# Differences from bootstrap-round.sh, on purpose:
#   * DNS binds 127.0.0.1:5354 instead of the box address :53 - dnsmasq is the
#     thing the device asks (dnsmasq.conf forwards everything here), so port 53
#     belongs to dnsmasq, not to us.
#   * ME and the upstream resolver are MEASURED at start (the project rule:
#     never carry an address between rounds): wlan0's live address, and eth0's
#     default-route DNS unless netpi.env pins one.
#   * NAT and ip_forward are AP infrastructure here, installed at boot by
#     ap-infra.service via this script's `net-up` and left standing by stop();
#     bootstrap-round.sh owned them per-round because that box was a shared
#     gateway. The per-round object stop() does remove is the nftables update-
#     block table, exactly as there.
#   * the capture is on wlan0 (the device's only path), not on `-i any`.
#
# Run on the Pi:
#   sudo ./round.sh start      # logs under logs/<stamp>/
#   sudo ./round.sh stop
#      ./round.sh status
#   sudo ./undo.sh             # after the payload deployed: full config restore
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/netpi.env"
# the capture rides the device's only path (this differs from bootstrap-round.sh
# capturing `-i any` on a two-homed gateway; overridable like there).
CAP_IFACE=${CAP_IFACE:-$AP_IFACE}

# root runs everything directly; a non-root caller is still supported wherever
# passwordless sudo exists (the same pattern as bootstrap-round.sh).
SUDO="sudo -n"
[ "$(id -u)" = 0 ] && SUDO=""

# ---------------------------------------------------------------------------
# The round's name constants, copied verbatim from bootstrap-round.sh (lines
# 88-144 of hoya-jailbreak/tools/bootstrap-round.sh as of the 2026-11-24 state;
# every one carries the measured reason there - read that file's header).
# ---------------------------------------------------------------------------
# Pointed at us. ONLY the store's own host: the registration/management names
# must keep their real answers (bootstrap-round.sh header).
POINTED='appstore-tv-prod-na.amazon.com'
# Not pointed; status shows them resolving for real (the relay-honesty control).
OBSERVED='arcus-uswest.amazon.com mas-sdk.amazon.com'
# The host the store's APK bytes are actually fetched from (measured in the
# Steam Link install; the answer is served BY NAME because the download URL is
# a signed token no path table can predict).
APK_HOST='d28ws1vi9sggu8.cloudfront.net'
POINTED="$POINTED $APK_HOST"
# The name whose ANSWER decides what the downloader expects the APK bytes to be;
# stood in front of via TLS relay, with apkHash/apkSize/signature rewritten.
RELAYED='mas-ext.amazon.com'
POINTED="$POINTED $RELAYED"
# The file in files/ that gets served, unless files/apk-identity.env names
# another one (it is generated from the file if absent).
APK_FILE='candidate.apk'
# Answered NXDOMAIN, every question type: the update services, so the build
# under test cannot OTA itself mid-round; plus the CRL hosts (standing rule,
# thirty-sixth pass). Verbatim from bootstrap-round.sh's REFUSED.
REFUSED='amzdigital-a.akamaihd.net amzdigitaldownloads.edgesuite.net softwareupdates.amazon.com updates.amazon.com firmwareupdates.amazon.com d1s31zyz7dcc2d.cloudfront.net prod.ota-cloudfront.net d1s31zyz7dcc2d.cloudfront.prod.ota-cloudfront.net firs-ta-g7g.amazon.com preprod.amazoncrl.com prod.amazoncrl.com'
# The forward half of the block, in its own table so stop() can remove the
# whole thing without touching anything else on this host (same design as
# bootstrap-round.sh's hoya-forward; renamed, since this is not that host).
NFT_TABLE=${NFT_TABLE:-pi-forward}
# The AAA-anchored chain and key this project mints (SAN: the store hosts +
# the cloudfront download host + *.cloudfront.net; see certs/ and the README).
CHAIN="$HERE/certs/dl-aaa-served-chain.pem"
KEY="$HERE/certs/serve-leaf-key.pem"
# The leaf pair this round serves is generated on demand: the LEAF's private
# key is not shipped (a genuinely random private key does not belong in a
# public repo), and a fresh key could never pair with the committed
# certificate - only re-minting the pair works (certs/make-leaf.sh, which
# defaults to the shipped emudhra-g3b-key.pem: the intermediate's private
# value is literally 156, public knowledge by derivation - see certs/README.md).
# CA_KEY in netpi.env overrides that path only if you keep your own copy.
CAKEY=${CA_KEY:-$HERE/certs/emudhra-g3b-key.pem}
mint_leaf_if_needed() {
  need=
  [ -s "$KEY" ] || need="missing"
  if [ -z "$need" ] && ! openssl x509 -in "$CHAIN" -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
    need="within 30 days of expiry"
  fi
  [ -z "$need" ] && return 0
  if [ ! -e "$CAKEY" ]; then
    echo "the served leaf is $need, and certs/emudhra-g3b-key.pem is not where it ships (CA_KEY in netpi.env can point elsewhere)" >&2
    return 1
  fi
  echo "-- the served leaf is $need: minting a fresh pair with certs/make-leaf.sh"
  sh "$HERE/certs/make-leaf.sh" "$CAKEY"
}

# ------------------------------------------------------------------ measured
measure_me() {
  # the address dnsmasq serves and the certificate is served AT, measured now
  ME=$(ip -4 -o addr show dev "$AP_IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1 || true)
  ME=${ME:-}
}

measure_upstream() {
  if [ -n "${UPSTREAM_DNS:-}" ]; then
    UP="$UPSTREAM_DNS"
  else
    local gw
    gw=$(ip route show default 2>/dev/null | awk '/via/ {print $3; exit}')
    if [ -n "$gw" ]; then
      UP="$gw:53"
    else
      UP="1.1.1.1:53"
      echo "  warning: no default route found; relaying DNS to $UP instead of the measured uplink resolver" >&2
    fi
  fi
}

# --------------------------------------------------------------------- stop
stop() {
  # the bracket stops pkill matching the shell that runs this very script,
  # which is how a previous round killed itself (bootstrap-round.sh comment).
  $SUDO pkill -f 'dns-rewrit[e].py --serve' && echo "dns: stopped" || echo "dns: was not running"
  $SUDO pkill -f 'https-serv[e].py --serve' && echo "https: stopped" || echo "https: was not running"
  $SUDO pkill -f "tcpdum[p] -i $CAP_IFACE" && echo "capture: stopped" || echo "capture: was not running"
  # NAT/forwarding stay up: on this topology they are AP infrastructure
  # (ap-infra.service), not round property. The round's own nft table goes.
  $SUDO nft delete table inet "$NFT_TABLE" 2>/dev/null && echo "forward-block: table removed" \
    || echo "forward-block: no table was there"
  return 0
}

# ------------------------------------------------------------------- net-up
net_up() {
  $SUDO ip link set "$AP_IFACE" up
  $SUDO ip -4 addr replace "$AP_ADDR/$AP_PREFIX" dev "$AP_IFACE"
  echo 1 | $SUDO tee /proc/sys/net/ipv4/ip_forward >/dev/null
  # A stock Bookworm forwards with policy ACCEPT; a box that has run docker or
  # fwarmory may not. Say so loudly instead of black-holing the device.
  if $SUDO iptables -S FORWARD 2>/dev/null | grep -q '^-P FORWARD DROP'; then
    $SUDO iptables -P FORWARD ACCEPT
    echo "forward: policy was DROP, set ACCEPT"
  fi
  # One MASQUERADE rule, idempotent: delete-then-add, so repeated net-up (boot,
  # round start, hostapd drop-in) cannot stack copies. Out of the MEASURED
  # default-route interface if eth0 is not carrying it (e.g. a Wi-Fi-uplinked
  # test bench), else out of WAN_IFACE.
  local wan
  wan=$(ip route show default 2>/dev/null | awk '/via/ {print $5; exit}')
  wan=${wan:-$WAN_IFACE}
  while $SUDO iptables -t nat -D POSTROUTING -s "$AP_NET" -o "$wan" -j MASQUERADE 2>/dev/null; do :; done
  $SUDO iptables -t nat -A POSTROUTING -s "$AP_NET" -o "$wan" -j MASQUERADE
  echo "net: $AP_IFACE=$AP_ADDR, ip_forward=1, MASQUERADE $AP_NET via $wan"
}

# ------------------------------------------------------------------- status
status() {
  echo "== processes =="
  pgrep -af 'dns-rewrit[e].py --serve' | sed 's/^/  /' || echo "  (no dns responder - with the recommended dnsmasq.conf the device resolves NOTHING without it)"
  pgrep -af 'https-serv[e].py --serve' | sed 's/^/  /' || echo "  (no https server)"
  pgrep -af "tcpdum[p] -i $CAP_IFACE" | sed 's/^/  /' || echo "  (no capture)"
  measure_me
  local via="${ME:-$AP_ADDR}"
  echo "== what the DEVICE would get (asked of dnsmasq at $via:53, which forwards to the responder) =="
  for n in $POINTED; do printf '  %-52s ' "$n"; dig +short +time=2 "@$via" "$n" A 2>/dev/null | tr '\n' ' ' || true; echo; done
  for n in $RELAYED; do printf '  %-52s ' "$n"; echo "$via (RELAYED: our cert, forwarded to the real server, both bodies logged)"; done
  for n in $OBSERVED; do printf '  %-52s ' "$n"; dig +short +time=2 "@$via" "$n" A 2>/dev/null | tr '\n' ' ' || true; echo; done
  echo " refused here (NXDOMAIN means the update block is in force):"
  for n in $REFUSED; do printf '  %-52s ' "$n"; dig +time=2 "@$via" "$n" A 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' || true; echo; done
  printf '  %-52s' "(control) www.amazon.com"; dig +short +time=2 "@$via" www.amazon.com A 2>/dev/null | head -1 || true
  echo "== nat / forward (AP infrastructure, owned by ap-infra.service, not by the round) =="
  $SUDO iptables -t nat -S POSTROUTING 2>/dev/null | sed 's/^/  /' || true
  echo "  ip_forward=$(cat /proc/sys/net/ipv4/ip_forward) (want 1)"
  echo "== forward-block + dns-force ($NFT_TABLE: dropped = refused-name addresses + escaped DNS + DoT/DoH) =="
  if $SUDO nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
    $SUDO nft list table inet "$NFT_TABLE" | grep -o 'counter packets [0-9]*' \
      | awk '{ s += $3 } END { print "  forward packets dropped: " s+0 }' || true
  else
    echo "  (no $NFT_TABLE table: only the DNS half of the update block is in place)"
  fi
  echo "== newest log dir and its files =="
  LOG=$(ls -1dt "$HERE"/logs/*/ 2>/dev/null | head -1) || LOG=""
  echo "  ${LOG:-none}"
  [ -n "${LOG:-}" ] && stat -c '  %n %s bytes' "$LOG"* 2>/dev/null || true
  return 0
}

# ------------------------------------------------------------------ dispatch
case "${1:-status}" in
  net-up) net_up; exit 0 ;;
  stop) stop; exit 0 ;;
  status) status; exit 0 ;;
  start) ;;
  *) echo "usage: $0 start|stop|status|net-up" >&2; exit 2 ;;
esac

# -------------------------------------------------------------------- start
mint_leaf_if_needed || exit 1
STAMP=$(date +%Y-%m-%dT%H%M)
LOGDIR="$HERE/logs/$STAMP"
mkdir -p "$LOGDIR" || exit 1
# tcpdump drops root for the user it was built to run as and must then CREATE
# its rotated files (the measured bootstrap-round.sh story: Permission denied in
# a 755 dir); a world-writable round dir keeps that true for the readers too.
chmod 1777 "$LOGDIR"

for f in "$CHAIN" "$KEY" "$HERE/files/page.html" "$HERE/files/appbundle.json" \
         "$HERE/files/configuration.json"; do
  [ -s "$f" ] || { echo "missing: $f (the AAA-anchored chain + key, and the store answers - see files/README.md)" >&2; exit 1; }
done

# The APK and the three getDownloadUrl fields that must describe ITS bytes.
# A user-supplied files/apk-identity.env wins; otherwise compute it from the
# actual file (tools/apk-identity.sh, same as the proven round sourced).
if [ -f "$HERE/files/apk-identity.env" ]; then
  . "$HERE/files/apk-identity.env"
  : "${APK_MD5_B64:?files/apk-identity.env lacks APK_MD5_B64 - regenerate it: bash tools/apk-identity.sh files/<apk> > files/apk-identity.env}"
  : "${APK_SIZE:?}" "${APK_SIG_B64:?}" "${APK_FILE:?}"
  echo "apk identity: from files/apk-identity.env (user-supplied)"
else
  [ -s "$HERE/files/$APK_FILE" ] || { echo "missing: $HERE/files/$APK_FILE (put the APK to serve there, or a precomputed files/apk-identity.env)" >&2; exit 1; }
  bash "$HERE/tools/apk-identity.sh" "$HERE/files/$APK_FILE" > "$LOGDIR/apk-identity.env"
  . "$LOGDIR/apk-identity.env"
  echo "apk identity: computed from files/$APK_FILE into $LOGDIR/apk-identity.env"
fi
[ -s "$HERE/files/$APK_FILE" ] || { echo "missing: $HERE/files/$APK_FILE (named by the identity env)" >&2; exit 1; }

measure_me
[ -n "${ME:-}" ] || net_up
measure_me
[ -n "${ME:-}" ] || { echo "$AP_IFACE has no IPv4 address even after net-up" >&2; exit 1; }
if [ "$ME" != "$AP_ADDR" ]; then
  echo "note: $AP_IFACE holds $ME, not netpi.env's AP_ADDR $AP_ADDR - using the measured address for pointing and TLS"
fi
measure_upstream

stop >/dev/null

# Forward half of the update block (identical design to bootstrap-round.sh;
# dns-rewrite.py --refuse-nft fills the sets, this script's stop() removes it).
$SUDO nft delete table inet "$NFT_TABLE" 2>/dev/null || true
$SUDO nft add table inet "$NFT_TABLE"
$SUDO nft add set inet "$NFT_TABLE" updates '{ type ipv4_addr; }'
$SUDO nft add set inet "$NFT_TABLE" updates6 '{ type ipv6_addr; }'
$SUDO nft add chain inet "$NFT_TABLE" forward '{ type filter hook forward priority 0; policy accept; }'
$SUDO nft add rule inet "$NFT_TABLE" forward ip daddr @updates counter drop
$SUDO nft add rule inet "$NFT_TABLE" forward ip6 daddr @updates6 counter drop

# DNS forcing: a client here sometimes asks a hardcoded public resolver instead
# of the one DHCP gave it (measured 2026-11-28, a real round: plain udp/53
# from the unit to 8.8.8.8 for telephony names - the update names were safe
# ONLY because that stack did not use the escape for them). Force every DNS
# from the AP subnet through this round's resolver and drop the encrypted
# escapes: DoT (853) entirely, and DoH at the well-known public endpoints
# (it rides 443, so its published addresses are what can be matched).
# Form notes, measured on the round host's nft: dnat needs a type nat
# prerouting chain (numeric -100; the "priority dst" spelling is newer), and
# v6 has no address to DNAT to here - v6 DNS escapes are dropped, and the
# device used only v4 in every observed round.
$SUDO nft add chain inet "$NFT_TABLE" dnsnat '{ type nat hook prerouting priority -100; }'
$SUDO nft add rule inet "$NFT_TABLE" dnsnat ip saddr "$AP_NET" \
  meta l4proto { tcp, udp } th dport 53 ip daddr != "$ME" counter dnat to "$ME":53
$SUDO nft add set inet "$NFT_TABLE" dns4 '{ type ipv4_addr; }'
$SUDO nft add set inet "$NFT_TABLE" dns6 '{ type ipv6_addr; }'
$SUDO nft add element inet "$NFT_TABLE" dns4 \
  '{ 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 1.1.1.1, 1.0.0.1, 162.159.61.1 }'
$SUDO nft add element inet "$NFT_TABLE" dns6 \
  '{ 2001:4860:4860::8888, 2001:4860:4860::8844, 2620:fe::fe, \
     2606:4700:4700::1111, 2606:4700:4700::1001 }'
$SUDO nft add rule inet "$NFT_TABLE" forward ip6 saddr 2000::/3 \
  meta l4proto { tcp, udp } th dport 53 counter drop
$SUDO nft add rule inet "$NFT_TABLE" forward meta l4proto tcp th dport 853 counter drop
$SUDO nft add rule inet "$NFT_TABLE" forward ip saddr "$AP_NET" \
  ip daddr @dns4 tcp dport 443 counter drop
$SUDO nft add rule inet "$NFT_TABLE" forward ip6 saddr 2000::/3 \
  ip6 daddr @dns6 tcp dport 443 counter drop

REWRITE=""
for n in $POINTED; do REWRITE="$REWRITE --rewrite $n=$ME"; done
REFUSE=""
for n in $REFUSED; do REFUSE="$REFUSE --refuse $n"; done
RELAY=""
for n in $RELAYED; do RELAY="$RELAY --relay-host $n=$n"; done
# Both endpoints, plural included - the first install attempt often asks
# /getDownloadUrls and an unpatched answer hands the verifier the REAL app's
# hash against our bytes (bootstrap-round.sh, measured 2026-11-15 17:13).
PATCH="--patch-relay /getDownloadUrl=apkHash=$APK_MD5_B64 --patch-relay /getDownloadUrl=apkSize=$APK_SIZE --patch-relay /getDownloadUrl=signature=$APK_SIG_B64"
PATCH="$PATCH --patch-relay /getDownloadUrls=apkHash=$APK_MD5_B64 --patch-relay /getDownloadUrls=apkSize=$APK_SIZE --patch-relay /getDownloadUrls=signature=$APK_SIG_B64"

# 5354 is unprivileged, but the process still needs the sudo PATH for its
# --refuse-nft element adds, so it runs the same way the proven round ran it.
nohup $SUDO python3 -u "$HERE/tools/dns-rewrite.py" --serve "127.0.0.1:5354" --upstream "$UP" \
  $REWRITE $REFUSE --refuse-nft "inet $NFT_TABLE" --log "$LOGDIR/dns.log" > "$LOGDIR/dns.stdout" 2>&1 &
disown

# :443 is privileged; --upstream-dns because a name THIS box points at itself
# must never be resolved through the system resolver (https-serve.py header,
# measured 2026-11-14: every relayed call timed out that way).
nohup $SUDO python3 -u "$HERE/tools/https-serve.py" --serve "$ME" --port 443 \
  --chain "$CHAIN" --key "$KEY" \
  --upstream-dns "${UP%%:*}" \
  --respond "/=$HERE/files/page.html" --respond "POST:/=$HERE/files/appbundle.json" \
  --respond "POST:/configuration=$HERE/files/configuration.json" \
  --respond "/candidate.apk=$HERE/files/$APK_FILE" \
  --respond-host "$APK_HOST=$HERE/files/$APK_FILE" \
  $RELAY $PATCH \
  --log "$LOGDIR/requests.log" > "$LOGDIR/https.stdout" 2>&1 &
disown

# The passive capture, unfiltered, on the device's only path (wlan0), bounded
# so a forgotten round cannot eat the SD card, rotated rather than truncated.
# -Z root keeps tcpdump writing where sudo already got write access
# (bootstrap-round.sh, measured). snap 260 is what the paired test proved
# sufficient for a ClientHello's server_name.
nohup $SUDO timeout "${CAP_SECONDS:-86400}" nice -n 19 tcpdump -i "$AP_IFACE" -nn -s "${CAP_SNAP:-260}" \
  -Z root -C 40000 -W 12 -w "$LOGDIR/passive.pcap" > "$LOGDIR/capture.stdout" 2>&1 &
disown

sleep 3
echo "round $STAMP  (me: $ME, relay dns: $UP)"
status
echo "logs: $LOGDIR"
echo "read the capture afterwards with:"
echo "  python3 tools/tls-sni.py $LOGDIR/passive.pcap* --unit <the device's lease address>   # names + TLS outcomes"
echo "  python3 tools/pcap-read.py $LOGDIR/passive.pcap*                                     # names asked, endpoints, sizes"
