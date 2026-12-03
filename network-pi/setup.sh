#!/usr/bin/env bash
# network-pi one-shot setup. Run ONCE on the Pi, as root:  sudo ./setup.sh
#
# Target: Raspberry Pi OS Lite (Bookworm), the Pi's WiFi chip as the access
# point the Echo Show joins, Ethernet as the internet uplink. No VLANs, no
# an existing AP manager, no router-side configuration.
#
# What it does, precisely:
#   1. apt-get installs hostapd, dnsmasq, iptables (Bookworm's iptables IS the
#      iptables-nft backend), tcpdump (the round's capture), and
#      python3-cryptography (the only non-stdlib import in tools/apk-identity.sh).
#      python3 ships with the OS. NOT installed: bind9/unbound - dnsmasq is the
#      only name server on this box, and the proven responder (dns-rewrite.py)
#      answers on :5354, not :53.
#   2. Installs hostapd.conf -> /etc/hostapd/hostapd.conf and makes
#      /etc/default/hostapd's CONF_FILE point at it (the distro ships that line
#      commented out and the unit then fails with "Interface wlan0 not found"
#      style errors, so this edit is required, not cosmetic). If some earlier
#      setup (an existing AP-manager tool is known to do this) masked hostapd.service,
#      it is unmasked here and recorded, so undo.sh puts the mask back.
#   3. Installs dnsmasq.conf OVER /etc/dnsmasq.conf after backing the stock file
#      up once to /etc/dnsmasq.conf.orig-network-pi. The distro unit runs
#      `/usr/sbin/dnsmasq -k`, which reads that exact path; /etc/dnsmasq.d is
#      only consulted if /etc/default/dnsmasq uncomments CONFIG_DIR (stock does
#      not), so no drop-in dir is needed.
#   4. Keeps the network managers off wlan0: a NetworkManager keyfile drop-in
#      unmanages it (if NM is active), a dhcpcd.conf stanza gives it a static
#      address and no client behaviour (if dhcpcd is active), and an ifupdown
#      interfaces.d file covers the plain-Debian case. The address itself is
#      applied idempotently by `round.sh net-up` at every start, so it survives
#      whichever manager the image ships.
#   5. systemd-resolved: Bookworm images may run resolvstub at 127.0.0.53:53.
#      dnsmasq does NOT conflict with it (dnsmasq.conf binds only wlan0 via
#      bind-interfaces), but the host's own resolution is made deterministic
#      anyway: IF (and only if) systemd-resolved is enabled or active here,
#      setup.sh disables it and replaces the /etc/resolv.conf stub symlink with
#      a real file naming the measured upstream (eth0's DHCP-provided resolver,
#      else 1.1.1.1). If you would rather keep resolved, the equivalent minimal
#      change is `DNSStubListener=no` in /etc/systemd/resolved.conf plus a real
#      /etc/resolv.conf - the round works either way, because nothing in it
#      uses the system resolver (https-serve.py is given --upstream-dns).
#   6. Turns IPv4 forwarding on and persists it (/etc/sysctl.d), and installs
#      two units: ap-infra.service (runs `round.sh net-up` at boot: the wlan0
#      address, ip_forward, and the iptables MASQUERADE out of eth0, ordered
#      Before= hostapd/dnsmasq so dnsmasq finds an address to bind) and
#      round.service (`round.sh start|stop`, NOT enabled by default - see the
#      README's boot-round section). A small hostapd drop-in re-asserts the
#      address after hostapd takes the interface.
#   7. Records, under /var/lib/network-pi/, the few facts undo.sh cannot
#      re-detect later: whether THIS script disabled systemd-resolved, the
#      ip_forward value found before it was set, and the stock hostapd/dnsmasq
#      configs (backed up once to *.orig-network-pi next to themselves).
#      `sudo ./undo.sh` reverses everything this script changed and is meant to
#      be run once the payload has deployed successfully (README: "Undo").
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/netpi.env"

[ "$(id -u)" = 0 ] || { echo "run as root:  sudo ./setup.sh" >&2; exit 1; }

# State for undo.sh. Written once, kept until undo.sh removes it, so a re-run
# after a partial setup cannot clobber the true "before" values.
STATE_DIR=/var/lib/network-pi
STATE=$STATE_DIR/setup.state
state_set() {
  mkdir -p "$STATE_DIR"
  local tmp
  tmp=$(mktemp)
  grep -v "^$1=" "$STATE" >"$tmp" 2>/dev/null || true
  printf '%s=%s\n' "$1" "$2" >>"$tmp"
  mv "$tmp" "$STATE"
}
mkdir -p "$STATE_DIR"
if [ ! -f "$STATE" ]; then
  state_set ip_forward_prev "$(cat /proc/sys/net/ipv4/ip_forward)"
  state_set resolved_disabled_by_setup 0
fi

echo "== network-pi setup in $HERE =="

# ---------------------------------------------------------------- 1. packages
echo "-- installing hostapd dnsmasq iptables tcpdump python3-cryptography"
apt-get update -qq || echo "   (apt-get update failed; continuing with the local package cache)"
# python3 itself is preinstalled on Raspberry Pi OS; deliberately NOT binding/unbound.
apt-get install -y --no-install-recommends \
  hostapd dnsmasq iptables tcpdump python3-cryptography

# ------------------------------------------------- 2. hostapd config + CONF_FILE
if systemctl is-enabled hostapd.service 2>/dev/null | grep -q '^masked'; then
  state_set hostapd_was_masked 1
  systemctl unmask hostapd.service
  echo "-- hostapd: unit was masked by an earlier setup; unmasked (undo.sh will re-mask)"
fi
if [ -f /etc/hostapd/hostapd.conf ] && [ ! -f /etc/hostapd/hostapd.conf.orig-network-pi ]; then
  cp -a /etc/hostapd/hostapd.conf /etc/hostapd/hostapd.conf.orig-network-pi
fi
install -m 0644 "$HERE/hostapd.conf" /etc/hostapd/hostapd.conf
if grep -q '^#*CONF_FILE=' /etc/default/hostapd 2>/dev/null; then
  sed -i 's|^#\?CONF_FILE=.*|CONF_FILE=/etc/hostapd/hostapd.conf|' /etc/default/hostapd
else
  printf 'CONF_FILE=/etc/hostapd/hostapd.conf\n' >> /etc/default/hostapd
fi
echo "-- hostapd: /etc/hostapd/hostapd.conf installed, CONF_FILE set"

# ------------------------------------------------------------ 3. dnsmasq config
if [ -f /etc/dnsmasq.conf ] && [ ! -f /etc/dnsmasq.conf.orig-network-pi ]; then
  cp -a /etc/dnsmasq.conf /etc/dnsmasq.conf.orig-network-pi
  echo "-- dnsmasq: stock /etc/dnsmasq.conf backed up to .orig-network-pi"
fi
install -m 0644 "$HERE/dnsmasq.conf" /etc/dnsmasq.conf
echo "-- dnsmasq: config installed (forwards ALL queries to 127.0.0.1#5354)"

# ---------------------------------------- 4. keep wlan0 out of every DHCP client
if systemctl is-active --quiet NetworkManager 2>/dev/null; then
  mkdir -p /etc/NetworkManager/conf.d
  cat > /etc/NetworkManager/conf.d/90-network-pi.conf <<'NM'
# network-pi: wlan0 is a hostapd access point, never a DHCP client or a
# managed AP connection. Applied on the next NetworkManager start.
[keyfile]
unmanaged-devices=interface-name:wlan0
NM
  # The drop-in needs an NM restart to take effect, and restarting NM now would
  # interrupt the uplink. Apply the same thing live instead (measured on a
  # trixie/NM box: without this, NM reconnects its saved client network on
  # wlan0 a few minutes into the round and kicks the AP's clients):
  nmcli device set "$AP_IFACE" managed no 2>/dev/null || true
  nmcli device disconnect "$AP_IFACE" 2>/dev/null || true
  echo "-- NetworkManager: wlan0 marked unmanaged (drop-in + live 'managed no'; not restarting NM to keep the uplink)"
fi
if systemctl is-active --quiet dhcpcd 2>/dev/null && ! grep -q 'network-pi' /etc/dhcpcd.conf 2>/dev/null; then
  cat >> /etc/dhcpcd.conf <<DHCP

# --- network-pi: wlan0 is a static access point, not a DHCP client ---
interface wlan0
static ip_address=${AP_ADDR}/${AP_PREFIX}
nohook resolvconf
endinterface
DHCP
  echo "-- dhcpcd: wlan0 given a static address stanza (client behaviour off)"
fi
# The plain-ifupdown case (no NM, no dhcpcd). This file is inert on the other
# systems, and `round.sh net-up` asserts the address regardless.
if [ -d /etc/network/interfaces.d ]; then
  cat > /etc/network/interfaces.d/90-network-pi <<IFD
# network-pi: static AP address (net-up re-applies this at every round start)
auto ${AP_IFACE}
iface ${AP_IFACE} inet static
    address ${AP_ADDR}/${AP_PREFIX}
IFD
  echo "-- ifupdown: /etc/network/interfaces.d/90-network-pi written"
fi

# --------------------------------------- 5. resolved stub -> deterministic host DNS
UPSTREAM_IP=$(ip route show default 2>/dev/null | awk '/via/ {print $3; exit}')
UPSTREAM_IP=${UPSTREAM_IP:-1.1.1.1}
if systemctl is-enabled --quiet systemd-resolved 2>/dev/null || systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  systemctl disable --now systemd-resolved || true
  state_set resolved_disabled_by_setup 1
  rm -f /etc/resolv.conf
  { echo '# network-pi: written by setup.sh in place of the systemd-resolved stub (undo.sh restores it)'
    printf 'nameserver %s\n' "$UPSTREAM_IP"; } > /etc/resolv.conf
  echo "-- systemd-resolved: disabled; /etc/resolv.conf now names $UPSTREAM_IP (measured default route, fallback 1.1.1.1)"
else
  echo "-- systemd-resolved: not active here, nothing to disable (host DNS left as found)"
fi

# ---------------------------------------------------------- 6. forward + units
printf '# network-pi: the Pi routes its access-point subnet out the Ethernet uplink\nnet.ipv4.ip_forward=1\n' \
  > /etc/sysctl.d/90-network-pi.conf
sysctl --system >/dev/null 2>&1 || sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo "-- ip_forward=1 set and persisted"

# The two unit files reference /opt/network-pi; point them at wherever this
# directory actually is before installing them.
for u in ap-infra.service round.service; do
  sed "s@/opt/network-pi@$HERE@g" "$HERE/$u" > "/etc/systemd/system/$u"
done
mkdir -p /etc/systemd/system/hostapd.service.d
sed "s@/opt/network-pi@$HERE@g" "$HERE/hostapd-netup.drop-in.conf" \
  > /etc/systemd/system/hostapd.service.d/50-network-pi-netup.conf
systemctl daemon-reload
systemctl enable ap-infra.service hostapd.service dnsmasq.service >/dev/null
# round.service is INSTALLED but deliberately not enabled: the boot-round option
# is `sudo systemctl enable round` (README). Do not enable it silently here.

# ------------------------------------------------ 7. the served leaf pair (generated)
# Not shipped in the repo (a private key does not belong in a public repo), and
# only re-minting the PAIR can create it (certs/make-leaf.sh). Auto-does the
# right thing here: mints when CA_KEY (netpi.env) points at the recovered
# intermediate key; says what to do otherwise. A later `round.sh start` retries
# by itself, so this note is never fatal.
if [ ! -s "$HERE/certs/serve-leaf-key.pem" ] ||
   ! openssl x509 -in "$HERE/certs/dl-aaa-served-chain.pem" -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
  if [ -n "${CA_KEY:-}" ] && [ -e "${CA_KEY:-}" ]; then
    sh "$HERE/certs/make-leaf.sh" "$CA_KEY" || { echo "certs/make-leaf.sh failed" >&2; exit 1; }
  else
    echo "-- the served leaf pair is not minted yet: point CA_KEY in netpi.env at"
    echo "   the recovered intermediate key and re-run, or simply start a round -"
    echo "   round.sh mints on its own (certs/README.md)."
  fi
fi

# Start the access point now. ap-infra runs first (Before= in its unit), so
# dnsmasq binds an interface that already has its address.
systemctl restart ap-infra.service hostapd.service dnsmasq.service

echo
echo "== result =="
systemctl --no-pager -l status ap-infra.service hostapd.service dnsmasq.service | grep -E '^(  Active|●)|Loaded:' || true
ip -4 addr show dev "$AP_IFACE" | sed -n 's/^ *inet /  '"$AP_IFACE"' /p'
echo
echo "next: edit ssid/wpa_passphrase in $HERE/hostapd.conf and re-run this script"
echo "      (or: systemctl restart hostapd), drop a candidate.apk into files/,"
echo "      then:  sudo $HERE/round.sh start"
