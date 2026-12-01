#!/bin/bash
# ============================================================================
# kiosk-vpn-capture  -  Packet Squirrel Mark 1 payload (switch position 3)
# ============================================================================
# PURPOSE:
#   Passively capture the traffic crossing the kiosk's wired uplink, so the
#   capture can later be audited (vpnaudit.py) to prove that all kiosk traffic
#   is inside the VPN tunnel and nothing readable leaks onto the physical
#   network.
#
# TEST CONDITIONS:
#   Squirrel is cabled INLINE on the kiosk's uplink:
#       network  --[ one RJ45 ]  Packet Squirrel  [ other RJ45 ]--  kiosk
#   A USB flash drive is in the USB-A port. On the Mark 1 the drive must be
#   formatted so the device's old (kernel 3.18) ext4 can mount it: created
#   WITHOUT the newer features, e.g.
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
# CAPTURE DEPTH (set SNAPLEN below):
#   SNAPLEN=0   full frames - the default. A full capture lets you inspect any
#               non-VPN cleartext for sensitive values (a PCI/PAN audit) AND
#               verify the VPN tunnel payload is genuinely encrypted rather than
#               assuming it. The encrypted tunnel is captured too; vpnaudit.py
#               uses it to account for how much traffic is tunnelled.
#   SNAPLEN=160 headers only (L2-L4) - a quick, light confirmation run. Enough
#               for vpnaudit.py to say WHICH flows leaked, but not what is in
#               them. Use it to prove the pipeline works, then switch back to 0.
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
#   LED green  (FINISH)  - done, stick unmounted. Safe to remove the USB drive.
#   LED red    (FAIL)    - USB never mounted, interface never stabilised, or
#                          tcpdump could not start. See vpn-audit/tcpdump.log on
#                          the stick, or logread.
#
#   Then, on your workstation:
#       python3 vpnaudit.py audit loot/vpn-audit/kiosk-*.pcap -c vpnaudit.json
#
# NOTE:
#   In TRANSPARENT mode the Squirrel has no IP on the data path, so it injects
#   no traffic of its own. Power the Squirrel up to the cyan LED first, THEN
#   boot the kiosk, so the capture covers the kiosk's whole boot and VPN setup.
# ============================================================================

CAPIF=eth0

# Capture depth. 0 = full frames (the default; see "CAPTURE DEPTH" above).
# Set 160 for a quick headers-only confirmation run.
SNAPLEN=0

# The Squirrel clears the LED when the payload script exits, so a final
# FINISH/FAIL state would only flash and vanish. hold keeps the script running
# so the light stays lit until you pull the drive and power-cycle the device.
hold() { while :; do sleep 1; done; }

# Flush and unmount the stick so it is safe to pull, then show red and hold.
fail() { sync; umount /mnt 2>/dev/null; LED FAIL; hold; }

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
        LED FAIL      # no USB mounted: nothing to flush, just fail
        hold
    fi
done

CAPDIR=/mnt/loot/vpn-audit
mkdir -p "$CAPDIR" || fail
STAMP=$(date +%Y%m%d-%H%M%S)
PCAP="$CAPDIR/kiosk-$STAMP.pcap"
LOG="$CAPDIR/tcpdump.log"

LED ATTACK

# Stabilise the interface and start the capture. In TRANSPARENT mode NETMODE
# reconfigures the bridge asynchronously and briefly downs eth0 AFTER setup,
# which kills a tcpdump that started too early ("interface went down"). So we
# re-up the interface and restart tcpdump until it survives a few seconds; by
# then NETMODE has settled and eth0 is stable. Each failed attempt just rewrites
# the pcap header; the surviving one does the real capture. The kiosk can't send
# traffic until that bridge is up anyway, so nothing real is missed meanwhile.
# -Z root: this old tcpdump drops root to a service user that may not exist
# here, which would kill it on startup; stay root.
TRIES=0
while :; do
    ip link set "$CAPIF" up 2>/dev/null || ifconfig "$CAPIF" up 2>/dev/null
    tcpdump -i "$CAPIF" -s "$SNAPLEN" -Z root -w "$PCAP" >"$LOG" 2>&1 &
    TPID=$!
    sleep 3
    kill -0 "$TPID" 2>/dev/null && break     # survived -> interface stable
    TRIES=$((TRIES + 1))
    if [ "$TRIES" -ge 20 ]; then             # ~60s of trying -> give up
        fail
    fi
done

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
else
    LED FINISH
fi

# Keep the final light on (solid green = safe to pull; red = see above) until
# you remove the drive and power-cycle. Without this the LED just goes dark.
hold
