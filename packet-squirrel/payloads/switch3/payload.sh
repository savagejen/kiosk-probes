#!/bin/bash
# ============================================================================
# kiosk-vpn-capture  -  Packet Squirrel Mark 1 payload (switch position 3)
# ============================================================================
# PURPOSE:
#   Passively capture every frame that crosses the kiosk's wired uplink, so the
#   capture can later be audited (vpnaudit.py) to prove that all kiosk traffic
#   is inside the VPN tunnel and nothing readable leaks onto the physical
#   network.
#
# TEST CONDITIONS:
#   Squirrel is cabled INLINE on the kiosk's uplink:
#       network  --[ one RJ45 ]  Packet Squirrel  [ other RJ45 ]--  kiosk
#   A USB flash drive is in the USB-A port. On the Mark 1 the drive must be
#   formatted so the device's old kernel can mount it: ext4 created WITHOUT the
#   newer features, e.g.
#       mkfs.ext4 -O ^64bit,^metadata_csum,^metadata_csum_seed,^orphan_file ...
#   Run NETMODE TRANSPARENT so the Squirrel is a silent bridge: it takes no IP
#   on the data path and injects no traffic, so the capture reflects exactly
#   what the kiosk really sends.
#
# SECURITY CONTEXT:
#   This is a read-only measurement of your own kiosk on a network you control.
#   It captures; it does not modify, inject, or decrypt.
#
# CAPTURE INTERFACE:
#   We capture on the physical port eth0 (not a bridge interface - on this
#   firmware the transparent bridge is not a named interface; the device only
#   has eth0, eth1, lo). Per Hak5's docs, in transparent/bridge mode eth0 and
#   eth1 are bridged and symmetric: either port can face the kiosk and either
#   works for capture. eth0 is the required capture interface in the routed
#   modes (NAT etc.), so we default to eth0 for anyone who later changes NETMODE.
#
# CAPTURE DEPTH (set SNAPLEN / EXCLUDE below):
#   The Mark 1's CPU bridges in software, so capturing full frames of ALL
#   traffic bogs the kiosk down. Two settings control the trade-off:
#
#     SNAPLEN=160  headers only (L2-L4). Fast. Enough for vpnaudit.py to say
#                  WHICH flows leaked and where - but NOT what is inside them.
#     SNAPLEN=0    full frames, including payloads. Needed to inspect leaking
#                  cleartext for sensitive values (e.g. a PCI/PAN audit).
#
#     EXCLUDE      a tcpdump filter for traffic to skip. Set it to your VPN
#                  tunnel (e.g. "not udp port 51820" for WireGuard) so the big,
#                  already-encrypted tunnel is not captured. That lets you run
#                  SNAPLEN=0 and still stay light, because only the non-tunnel
#                  traffic - exactly what you must audit - is written in full.
#                  Match by PORT, not IP, so it covers a whole VPN pool.
#
#   For a content audit: SNAPLEN=0 and EXCLUDE set to your tunnel port.
#   Stop cleanly with the button so libpcap's buffer flushes to disk.
#
# HANDLING THE CAPTURE (PCI):
#   A full-frame capture of a payment environment can CONTAIN cardholder data
#   if anything leaks in cleartext. The .pcap and this USB stick then count as
#   sensitive media: protect them (encryption at rest), limit who can read
#   them, keep them only as long as the test needs, and securely wipe the stick
#   afterwards. Do not leave cleartext CHD sitting on an unprotected drive.
#
# OPERATION:
#   LED magenta (SETUP)  - bringing up the bridge and mounting the USB disk.
#   LED cyan   (ATTACK)  - capturing. Let the kiosk run through a full cycle:
#                          boot, idle, and every task it normally performs, so
#                          any occasional cleartext (DNS, NTP, update checks,
#                          captive-portal probes) has a chance to appear.
#   Press the button     - stops the capture, flushes, and unmounts.
#   LED green  (FINISH)  - done. Safe to remove the USB drive.
#   LED red    (FAIL)    - USB never mounted, or tcpdump could not start.
#                          See vpn-audit/tcpdump.log on the stick, or logread.
#
#   Then, on your workstation:
#       python3 vpnaudit.py audit loot/vpn-audit/kiosk-*.pcap -c vpnaudit.json
#
# NOTE:
#   In TRANSPARENT mode the Squirrel has no IP on the data path, so it injects
#   no traffic of its own and there is nothing to filter out of the capture.
# ============================================================================

CAPIF=eth0

# Capture depth. See "CAPTURE DEPTH" in the header above.
#   SNAPLEN=0   -> full frames (payloads included; needed for a PCI content audit)
#   SNAPLEN=160 -> headers only (fast; leak detection but no payloads)
SNAPLEN=0
# Traffic to skip, as a tcpdump filter. Set to your VPN tunnel port so the big
# encrypted tunnel is not captured, keeping a full-frame run light. Empty = keep
# everything. Example (WireGuard): EXCLUDE="not udp port 51820"
EXCLUDE=""

LED SETUP

# Bridge both Ethernet ports; take no address on the data path. Fully passive.
NETMODE TRANSPARENT

# Wait for the USB stick to actually mount at /mnt (the firmware auto-mounts it
# there). We wait on the MOUNT, not on a pre-existing loot folder, so a freshly
# formatted drive works and nothing is ever written to internal flash by
# mistake. If it never mounts, fail loudly instead of capturing to nowhere.
WAITED=0
while ! grep -q ' /mnt ' /proc/mounts; do
    sleep 1
    WAITED=$((WAITED + 1))
    if [ "$WAITED" -ge 30 ]; then
        LED FAIL
        exit 1
    fi
done

CAPDIR=/mnt/loot/vpn-audit
mkdir -p "$CAPDIR" || { LED FAIL; exit 1; }
STAMP=$(date +%Y%m%d-%H%M%S)
PCAP="$CAPDIR/kiosk-$STAMP.pcap"
LOG="$CAPDIR/tcpdump.log"

# Capture to classic pcap (what vpnaudit.py reads) with normal buffering for
# speed. Depth and any skip-filter come from SNAPLEN / EXCLUDE above. stderr
# goes to a log on the stick so a failure can be diagnosed later. EXCLUDE is
# intentionally unquoted so it expands into filter tokens (or nothing).
# -Z root: this old tcpdump drops root to a service user by default, and that
# user may not exist on the Squirrel, which kills it on startup. Stay root.
LED ATTACK
tcpdump -i "$CAPIF" -s "$SNAPLEN" -Z root -w "$PCAP" $EXCLUDE >"$LOG" 2>&1 &
TPID=$!

# Make sure tcpdump actually came up (bad interface, unwritable path, etc.).
# Without this check a dead tcpdump would still show the capturing LED and
# leave no file - exactly the failure this payload used to have.
sleep 2
if ! kill -0 "$TPID" 2>/dev/null; then
    # tcpdump died at startup. Flush its log to the stick NOW so the reason
    # survives a yank, then show red and wait for the button - you can't SSH
    # in during a capture, so the button is how you stop and collect. The log
    # is at vpn-audit/tcpdump.log on the drive.
    sync
    LED FAIL
    BUTTON
    sync
    exit 1
fi

# Capture until the operator presses the button.
BUTTON

# SIGTERM makes tcpdump flush its buffer and close the file cleanly.
kill "$TPID" 2>/dev/null
sleep 2
sync
# Unmount so every buffer - the kernel's and the stick's own cache - is flushed
# and the filesystem is left clean. Only after this does green mean the pcap is
# really on the drive and safe to pull.
umount /mnt 2>/dev/null
# Only call it safe if the stick actually unmounted. If something held /mnt the
# data is at least synced, but a clean pull isn't guaranteed - show red so green
# never lies.
if grep -q ' /mnt ' /proc/mounts; then
    sync
    LED FAIL
    exit 1
fi

LED FINISH
