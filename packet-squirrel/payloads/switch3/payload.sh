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
#       wall jack / switch  --[ETH IN]  Packet Squirrel  [ETH OUT]--  kiosk
#   A USB flash drive (ext4 or FAT, enough free space for the capture) is in
#   the USB port. Run NETMODE TRANSPARENT so the Squirrel is a silent bridge:
#   it takes no IP on the data path and injects no traffic, so the capture
#   reflects exactly what the kiosk really sends.
#
# SECURITY CONTEXT:
#   This is a read-only measurement of your own kiosk on a network you control.
#   It captures, it does not modify, inject, or decrypt. 
#
# OPERATION:
#   LED magenta (SETUP)  - bringing up the bridge and mounting the USB disk.
#   LED blue   (ATTACK)  - capturing. Let the kiosk run through a full cycle:
#                          boot, idle, and every task it normally performs, so
#                          any occasional cleartext (DNS, NTP, update checks,
#                          captive-portal probes) has a chance to appear.
#   Press the button     - stops the capture, flushes, and unmounts.
#   LED green  (FINISH)  - done. Safe to remove the USB drive.
#   LED red    (FAIL)    - no USB storage mounted; nothing was captured.
#
#   Then, on your workstation:
#       python3 vpnaudit.py audit loot/vpn-audit/kiosk-*.pcap -c vpnaudit.json
#
# NOTE:
#   In TRANSPARENT mode you manage the Squirrel out-of-band, so no management
#   traffic rides the captured link. If you do SSH in over this link, add a
#   capture filter for your admin host, or treat those SSH flows as expected.
# ============================================================================

LED SETUP

# Bridge both Ethernet ports; take no address on the data path. Fully passive.
NETMODE TRANSPARENT

# Wait for USB storage. The library mounts it under /mnt; loot lives in /mnt/loot.
WAITED=0
while [ ! -d /mnt/loot ]; do
    sleep 1
    WAITED=$((WAITED + 1))
    if [ "$WAITED" -ge 20 ]; then
        LED FAIL
        exit 1
    fi
done

CAPDIR=/mnt/loot/vpn-audit
mkdir -p "$CAPDIR"
STAMP=$(date +%Y%m%d-%H%M%S)
PCAP="$CAPDIR/kiosk-$STAMP.pcap"

# Capture on the bridge: full frames (-s 0), packet-buffered (-U) so nothing is
# lost if the drive is yanked, classic pcap on disk (what vpnaudit.py reads),
# rotated into 100 MB files so a long run can't fill the disk in one file.
LED ATTACK
tcpdump -i br-lan -s 0 -U -w "$PCAP" -C 100 -W 50 >/dev/null 2>&1 &
TPID=$!

# Capture until the operator presses the button.
BUTTON

kill "$TPID" 2>/dev/null
# Give tcpdump a moment to flush its last buffer, then sync the filesystem.
sleep 1
sync

LED FINISH
