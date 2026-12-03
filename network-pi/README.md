# network-pi — the hoya store round on a Raspberry Pi access point

One self-contained copy of this project's **proven store-install round**
(point the FireOS app store's own hosts at us → answer its JSON → serve our
APK from the download host the service names → block the OTA/update names →
capture everything), repackaged for a different host topology:

```
   Echo Show 15 (hoya)                        home router / internet
        |  Wi-Fi: SSID from hostapd.conf              ^
        |  DHCP lease from dnsmasq:                   | eth0 (MASQUERADE,
        v                                             | ip_forward=1)
  +------------------------ this Pi -------------------+------------------+
  |  hostapd (wlan0 AP)                                                    |
  |  dnsmasq  :53 on 10.7.0.1 ---- every query ----> dns-rewrite.py      |
  |    (DHCP: DNS+GW = this Pi)                     127.0.0.1:5354        |
  |                                                  | points store hosts|
  |                                                  | to 10.7.0.1,      |
  |                                                  | NXDOMAINs OTA     |
  |                                                  | names, relays the |
  |                                                  | rest to the router|
  |  device TLS to pointed names ---- :443 ----> https-serve.py          |
  |    GET  /                  -> page.html (cert path proof)             |
  |    POST /                  -> appbundle.json                          |
  |    POST /configuration     -> configuration.json                     |
  |    any request naming d28ws1vi9sggu8.cloudfront.net -> candidate.apk |
  |    mas-ext.amazon.com      -> RELAYED to the real server, with       |
  |                               apkHash/apkSize/signature rewritten to |
  |                               describe OUR file (tools/apk-identity) |
  |  tcpdump -i wlan0 -> logs/<stamp>/passive.pcap*                      |
  +----------------------------------------------------------------------+
```

No VLANs, no existing AP tooling, no router-side config: the unit joins the Pi's AP and the
Pi is the only path its traffic has. The certificate served is the AAA-anchored
chain the unit's platform trust store can path-build (`certs/`, README there);
that is the whole reason the store client connects.

## Where this came from

Everything that does real work is copied, not rewritten, from
`hoya-jailbreak/tools/` as it ran on this project's earlier round host (2026-11-24 state):

| here | provenance |
|---|---|
| `tools/dns-rewrite.py`, `tools/https-serve.py` | verbatim copies (stdlib only) |
| `tools/apk-identity.sh` | verbatim (the only non-stdlib import is python `cryptography`; setup.sh installs it) |
| `tools/pcap-read.py`, `tools/tls-sni.py` | verbatim capture readers |
| `certs/dl-aaa-served-chain.pem` | from `hoya-jailbreak/data/2026-11-11-firmware/` (2.3 KB). `certs/serve-leaf-key.pem` is deliberately NOT in the repo (private key): setup and any round that finds the key missing or the leaf within 30 days of expiry re-mint the pair automatically via `certs/make-leaf.sh` — it only needs `CA_KEY` in `netpi.env` |
| `files/appbundle.json`, `files/configuration.json` | from `hoya-jailbreak/tools/` (proven minimal bodies; see `files/README.md`) |
| `round.sh` name constants | **verbatim** from `tools/bootstrap-round.sh` lines 88–144 (pointed store host, `d28ws1vi9sggu8.cloudfront.net` download host, `mas-ext` relay, the 11-name refuse list, the both-endpoints `--patch-relay` block) |
| `round.sh` shape (start/stop/status, `[.]` pkill trick, nft forward-block, tcpdump `-s 260 -Z root -C 40000 -W 12`, log-dir-per-round) | ported from `tools/bootstrap-round.sh`; the diffs are listed in its header |

## Requirements

Verified live 2026-11-28: full cycle (setup → AP join → store install through the round,
byte-exact → `undo.sh` full restore) on a Pi 5 running Debian 13 (trixie) — one newer OS
release than the target below, no deltas beyond the two hardenings already folded into
`setup.sh`/`undo.sh` (a pre-masked `hostapd.service`, and applying the NM unmanage live).

- Raspberry Pi 3B+/4/5 (dual-band) or Pi 3B/Zero 2 W (2.4 GHz only — the unit
  joins fine, the default `hw_mode=g` exists for exactly that), Raspberry Pi OS
  Lite Bookworm or newer. AP mode: `iw list | grep -A4 'Supported interfaces'`
  must show `* AP` on wlan0 (it does on every Pi with onboard WiFi).
- Ethernet plugged into the home router = the internet uplink. Nothing to
  configure on the router.

## Quickstart

```bash
# 1. copy this directory to the Pi (any path; units get rewritten to it)
scp -r network-pi/ pi@<pi-address>:/opt/network-pi
# 2. set the two marked lines (SSID + PSK), and point CA_KEY in netpi.env at
#    the recovered intermediate key - that is all the automatic leaf-minting
#    (setup + rounds) needs; see certs/README.md
ssh pi@<pi> 'sudo nano /opt/network-pi/hostapd.conf'
# 3. one-shot install (packages, configs, units, NAT — it prints what it did)
ssh pi@<pi> 'cd /opt/network-pi && sudo ./setup.sh'
# 4. put the APK to serve next to the JSON answers, and arm the round
#    (files/README.md explains the payload files; identity fields are computed
#     from the actual file at start)
ssh pi@<pi> 'cp ~/Downloads/myapp.apk /opt/network-pi/files/candidate.apk; cd /opt/network-pi && sudo ./round.sh start'
# 5. on the unit: Settings -> Wi-Fi -> that SSID, then open the Apps store.
#    Watch it live:
ssh pi@<pi> 'cd /opt/network-pi && ./round.sh status'
# 6. once the payload has deployed successfully, restore the Pi's normal
#    network configuration (stops the round + reverses every setup.sh change):
ssh pi@<pi> 'cd /opt/network-pi && sudo ./undo.sh'
```

**What the device must do:** connect to the SSID (DHCP gives it the Pi as DNS
and gateway — no static configuration on the device), then open the store app
and pick any app; the install downloads our `candidate.apk`. That channel — the
unit's own system-privileged store client installing a file we serve — is what
this project proved end to end (hoya-jailbreak README, 2026-11-14 sections).
While the round runs the unit also cannot OTA itself (every update name answers
NXDOMAIN and their learned addresses are forward-dropped). The round also
FORCES DNS: a measured escape (2026-11-28) showed the unit's own stack asking
a hardcoded public resolver — plain udp/53 to 8.8.8.8 — instead of the
DHCP-provided one, so port 53 from the AP subnet is DNAT-ed to this round's
resolver whatever server the client asks, DoT (tcp/853) is dropped, and DoH is
dropped at the well-known public endpoints (it rides 443, so its published
addresses are what can be matched). A good next-round check: names that used
to escape (`*.sip-edge.amc.amazon.dev`, `dss-na.amazon.com`) should now show
up in `dns.log` instead.

**Armed = required:** with the recommended `dnsmasq.conf`, all DNS forwards to
`dns-rewrite.py`, so **when no round is running the device joins the Wi-Fi but
names do not resolve**. That is by design (the round owns the wire); the
one-line always-internet variant is noted in `dnsmasq.conf` itself.

## Undo

Once the payload has deployed successfully — or whenever you want the box back
as it was — run:

```bash
sudo ./undo.sh
```

It is the exact inverse of `setup.sh` plus `round.sh stop`: stops and disables
the units, removes every file `setup.sh` created, restores `/etc/dnsmasq.conf`
and `/etc/hostapd/hostapd.conf` from the `.orig-network-pi` backups,
re-comments `/etc/default/hostapd`'s `CONF_FILE`, removes the NAT rule and the
ip_forward persistence (restoring the recorded prior value), and re-enables
systemd-resolved **only if setup.sh was the one that disabled it** (recorded in
`/var/lib/network-pi/`, which undo deletes at the end, so a later setup starts
clean). Every step is guarded — running it after a partial setup, or twice, is
safe; each line reports restored / not-present. It deliberately does not remove
the apt packages, touch this directory's logs, or revert a FORWARD policy that
`net-up` may have raised. Re-running the round afterwards just means
`sudo ./setup.sh` (fresh) or `sudo ./round.sh start` if you only undid at the
round level.

## Units / boot options

- `hostapd.service`, `dnsmasq.service` — the distro units; setup.sh installs
  our configs, sets `/etc/default/hostapd` `CONF_FILE`, and enables them.
- `ap-infra.service` (enabled by setup.sh) — at boot: `round.sh net-up`
  (wlan0 address, ip_forward, MASQUERADE), ordered `Before=` hostapd/dnsmasq.
- `round.service` (installed, **not** enabled). The boot-round option is
  explicit: `sudo systemctl enable round` → every boot arms the round
  (`round.sh start`), stop/shutdown tears it down (`round.sh stop`).

## What gets logged where

`round.sh status` prints the newest round dir with every file's size. Files,
per round (`logs/<YYYY-MM-DDTHHMM>/`):

| file | written by | contents |
|---|---|---|
| `dns.log` | dns-rewrite.py | every device query (via dnsmasq): POINTED / REFUSED / relayed, one timestamped line each |
| `dns.stdout` | nohup | responder startup line + anything it prints |
| `requests.log` | https-serve.py | every TLS request: client address, **SNI**, method/path/Host/User-Agent, relay bodies real-and-patched, 200/206 answers |
| `https.stdout` | nohup | what payloads were loaded, any handshake failures |
| `apk-identity.env` | apk-identity.sh | the exact three fields this round told the store about its bytes |
| `passive.pcap00…11` | tcpdump (wlan0, snap 260, rotate 12×40 MB, ≤ `CAP_SECONDS`=24 h) | the whole device-side conversation, unfiltered |
| `capture.stdout` | nohup | tcpdump's own messages (packets captured at exit) |

Outside the round dir: `/var/log/dnsmasq.log` (`log-queries`) shows the
device-side query stream as dnsmasq sees it (the unit's real source address
appears there; `dns.log` sees dnsmasq at 127.0.0.1), and
`journalctl -u hostapd -u dnsmasq -u ap-infra -u round` for the units.

Reading the capture after a round (neither needs decrypted traffic):

```bash
python3 tools/tls-sni.py logs/<stamp>/passive.pcap* --unit <the unit's lease address>
    # per name: the SNI wanted, handshake completed / which alert killed it
python3 tools/pcap-read.py logs/<stamp>/passive.pcap*
    # endpoints, names asked, transfer sizes
```

## Troubleshooting

- **port 53 / systemd-resolved.** Bookworm's resolvstub listens on
  `127.0.0.53:53` only; `dnsmasq.conf` here uses `bind-interfaces` +
  `interface=wlan0`, so dnsmasq never binds that address — no conflict is
  possible. setup.sh additionally disables systemd-resolved *only if it is
  enabled on that box* and writes a real `/etc/resolv.conf` naming the
  measured upstream. Check: `ss -lun 'sport = :53'` should show dnsmasq on
  10.7.0.1 (and 127.0.0.53 if you kept resolved).
- **wrong band.** `iw reg set US` before any 5 GHz use (`hw_mode=a`), and the
  3B/Zero 2 W chip physically has no 5 GHz — that is why the shipped default
  is 2.4 GHz channel 6. Pick a channel with few neighbours
  (`sudo apt install -y iw && iw dev wlan0 scan | grep freq` with the card in
  client mode, or a phone Wi-Fi analyzer).
- **the chain expires and only covers the pointed hosts.** Measured: leaf
  `notAfter = 2029-05-03` (`certs/README.md`). It was minted from the
  recovered eMudhra intermediate key and its SAN names exactly the store hosts
  + `*.cloudfront.net` — point any other name and the unit's client answers
  `certificate_unknown` (tls-sni.py shows alert 46). That is the design's
  boundary, not a misconfiguration.
   Expiry is not one either: a round that finds the leaf within 30 days of
   expiry (or the key absent) re-mints the pair by itself (`CA_KEY`,
   `netpi.env`).
- **device stuck at "Verifying Wi-Fi…"**: usually no round running (see
  "Armed = required" above), or dnsmasq not bound: `./round.sh status` shows
  the device-side view of every name in one screen.
- **Install Failure** on the unit: the store verified our bytes against a field
  that didn't describe them. The fail codes are 20001 = checksum, 20005 =
  signer (hoya-jailbreak pass 33). Check `logs/<stamp>/apk-identity.env`
  describes the file actually in `files/` (the round computes it from the file
  itself — do not hand-edit), and `requests.log` for the patched relay lines.
- **our APK wasn't the one downloaded**: the real `mas-ext` service chooses the
  CDN host per offer; only `d28ws1vi9sggu8.cloudfront.net` is pointed at us
  (the cert covers `*.cloudfront.net`, so any other such host still *works* —
  it just answers from the real CDN, past us). `requests.log` +
  `tls-sni.py` show which host the device was sent to. Re-point
  `APK_HOST` in `round.sh` if your device consistently gets another one.
