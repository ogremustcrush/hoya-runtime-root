#!/usr/bin/env bash
# network-pi undo: restore the system's network configuration. Run ONCE on the
# Pi, as root, AFTER the payload has deployed successfully:  sudo ./undo.sh
#
# What it does, in order — the exact inverse of setup.sh plus `round.sh stop`:
#   1. round.sh stop (dns-rewrite, https-serve, tcpdump, the pi-forward nft
#      table).
#   2. Stops and disables ap-infra / hostapd / dnsmasq / round; removes the
#      unit files, the hostapd drop-in, and daemon-reloads.
#   3. Removes the files setup.sh created: the NetworkManager unmanage drop-in,
#      the dhcpcd.conf network-pi stanza, the interfaces.d file, the sysctl.d
#      ip_forward file.
#   4. Restores the configs setup.sh replaced, from the .orig-network-pi
#      backups it took (/etc/dnsmasq.conf, /etc/hostapd/hostapd.conf), and
#      re-comments /etc/default/hostapd's CONF_FILE line.
#   5. Only if setup.sh recorded that IT disabled systemd-resolved: re-enables
#      it and puts /etc/resolv.conf back as the resolved stub symlink.
#   6. Removes the MASQUERADE rule net-up installed for the AP subnet, restores
#      ip_forward to the value setup.sh found, takes the AP address off wlan0
#      and brings it down.
#   7. Deletes /var/lib/network-pi/ — a later setup.sh then starts clean.
#   8. Returns wlan0 to NetworkManager and lets it reconnect its own saved
#      network (undoing the live 'managed no' setup.sh applied).
#
# What it deliberately does NOT touch: the apt packages (hostapd/dnsmasq/
# tcpdump/… stay installed; remove them yourself with apt-get if you want),
# this directory and its logs/, and the FORWARD chain policy (net-up may have
# raised DROP to ACCEPT; reverting it blind can break unrelated services —
# check `iptables -S FORWARD` if you care). If NetworkManager was told to
# leave wlan0 unmanaged, its drop-in is gone but NM picks the interface back
# up on its own next start/reconnect; this script does not restart NM, the
# same reason setup.sh did not: it would interrupt eth0.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/netpi.env"

[ "$(id -u)" = 0 ] || { echo "run as root:  sudo ./undo.sh" >&2; exit 1; }

STATE_DIR=/var/lib/network-pi
STATE=$STATE_DIR/setup.state
state_get() { [ -f "$STATE" ] && sed -n "s/^$1=//p" "$STATE" | tail -1 || true; }

echo "== network-pi undo in $HERE =="
[ -f "$STATE" ] || echo "note: no $STATE — undoing what is detectably present (an older setup.sh recorded nothing; anything not present is skipped)"

# ------------------------------------------------------------ 1. round daemons
echo "-- round"
"$HERE/round.sh" stop | sed 's/^/   /'

# ------------------------------------------------------------- 2. units
echo "-- units"
for u in round ap-infra hostapd dnsmasq; do
  if systemctl is-enabled --quiet "$u.service" 2>/dev/null || systemctl is-active --quiet "$u.service" 2>/dev/null; then
    systemctl disable --now "$u.service" 2>/dev/null || true
    echo "   $u.service: stopped and disabled"
  else
    echo "   $u.service: not enabled (left as is)"
  fi
done
rm -f /etc/systemd/system/ap-infra.service /etc/systemd/system/round.service \
      /etc/systemd/system/hostapd.service.d/50-network-pi-netup.conf
rmdir /etc/systemd/system/hostapd.service.d 2>/dev/null || true
if [ "$(state_get hostapd_was_masked)" = "1" ]; then
  ln -sf /dev/null /etc/systemd/system/hostapd.service
  echo "   hostapd.service: re-masked (the state setup.sh found it in)"
fi
systemctl daemon-reload
echo "   unit files + hostapd drop-in removed"

# ------------------------------------------------- 3. files setup.sh created
echo "-- manager configs"
if [ -f /etc/NetworkManager/conf.d/90-network-pi.conf ]; then
  rm -f /etc/NetworkManager/conf.d/90-network-pi.conf
  echo "   NetworkManager: unmanage drop-in removed (NM re-manages wlan0 on its next start)"
else
  echo "   NetworkManager: no drop-in present"
fi
if [ -f /etc/dhcpcd.conf ] && grep -q '^# --- network-pi' /etc/dhcpcd.conf; then
  tmp=$(mktemp)
  awk '/^# --- network-pi/ { skip=1 }
       skip && /^endinterface$/ { skip=0; next }
       skip { next }
       { print }' /etc/dhcpcd.conf >"$tmp"
  cp "$tmp" /etc/dhcpcd.conf && rm -f "$tmp"
  echo "   dhcpcd.conf: network-pi stanza removed (takes effect on dhcpcd's next start)"
else
  echo "   dhcpcd.conf: no stanza present"
fi
if [ -f /etc/network/interfaces.d/90-network-pi ]; then
  rm -f /etc/network/interfaces.d/90-network-pi
  echo "   ifupdown: interfaces.d/90-network-pi removed"
else
  echo "   ifupdown: no file present"
fi

# ------------------------------------------- 4. restore replaced config files
echo "-- configs"
for f in /etc/dnsmasq.conf /etc/hostapd/hostapd.conf; do
  if [ -f "$f.orig-network-pi" ]; then
    if cmp -s "$f.orig-network-pi" "$HERE/$(basename "$f")" 2>/dev/null; then
      # a re-run after the first install backed up OUR file, and nothing was
      # there before (the hostapd package ships no /etc config): remove ours.
      rm -f "$f"
      echo "   $f removed (backup was our own file; nothing preceded it)"
    else
      cp -a "$f.orig-network-pi" "$f"
      echo "   $f restored from .orig-network-pi (backup kept)"
    fi
  else
    echo "   $f: no .orig-network-pi backup (setup.sh never backed one up); file left as is"
  fi
done
if grep -q '^CONF_FILE=' /etc/default/hostapd 2>/dev/null; then
  sed -i 's|^CONF_FILE=|#CONF_FILE=|' /etc/default/hostapd
  echo "   /etc/default/hostapd: CONF_FILE re-commented (stock state)"
fi

# ----------------------------------------------- 5. systemd-resolved, if we disabled it
if [ "$(state_get resolved_disabled_by_setup)" = "1" ]; then
  systemctl enable --now systemd-resolved 2>/dev/null && \
    echo "-- systemd-resolved: re-enabled" || echo "-- systemd-resolved: could not be re-enabled (check manually)"
  if [ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ]; then
    rm -f /etc/resolv.conf
    ln -s /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    echo "   /etc/resolv.conf: restored to the resolved stub symlink"
  fi
else
  echo "-- systemd-resolved: setup.sh did not disable it here — host DNS left exactly as found"
fi

# ------------------------------------------------- 6. runtime network state
echo "-- network runtime"
if ip link show "$AP_IFACE" >/dev/null 2>&1; then
  # remove any MASQUERADE rule carrying the AP subnet, whatever out-interface
  # net-up measured at the time it was installed. `iptables -S` prints
  # `-A POSTROUTING <spec>`; the delete form takes the chain then <spec>.
  if iptables -t nat -S POSTROUTING 2>/dev/null | grep -- "-s $AP_NET " | grep -q MASQUERADE; then
    iptables -t nat -S POSTROUTING | grep -- "-s $AP_NET " | grep MASQUERADE | \
      while read -r _dash_a chain args; do
        iptables -t nat -D "$chain" $args 2>/dev/null \
          && echo "   MASQUERADE rule for $AP_NET removed" || true
      done
  else
    echo "   no MASQUERADE rule for $AP_NET present"
  fi
  ip -4 addr flush dev "$AP_IFACE" 2>/dev/null || true
  ip link set "$AP_IFACE" down 2>/dev/null || true
  echo "   $AP_IFACE: address flushed, interface down (a client-role manager can take it again)"
else
  echo "   $AP_IFACE: not present, skipped"
fi
rm -f /etc/sysctl.d/90-network-pi.conf
echo "   sysctl.d ip_forward persistence removed"
PREV=$(state_get ip_forward_prev || true)
if [ -n "${PREV:-}" ]; then
  sysctl -w "net.ipv4.ip_forward=$PREV" >/dev/null && echo "   ip_forward restored to $PREV (the value setup.sh found)"
else
  echo "   ip_forward left at $(cat /proc/sys/net/ipv4/ip_forward) (no recorded prior value; the sysctl.d file is gone either way, so a reboot reverts to the system default)"
fi

# ------------------------------------------------------------ 7. state + summary
# setup.sh took wlan0 away from NetworkManager live ('managed no'); hand it
# back and let the box rejoin whatever it was joined to before.
if systemctl is-active --quiet NetworkManager 2>/dev/null && ip link show "$AP_IFACE" >/dev/null 2>&1; then
  nmcli device set "$AP_IFACE" managed yes 2>/dev/null || true
  nmcli device connect "$AP_IFACE" 2>/dev/null || true
  echo "-- NetworkManager: wlan0 returned to NM (autoconnect to its saved network starts now)"
fi
rm -rf "$STATE_DIR"
echo
echo "== undo complete =="
echo "left in place on purpose: the apt packages, this directory (logs/ included),"
echo "and the FORWARD policy. The device now has no AP to join — move it back to"
echo "its normal Wi-Fi in Settings. A later 'sudo ./setup.sh' starts from scratch."
