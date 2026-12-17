#!/bin/bash
set -euo pipefail
umask 077
[[ $1 =~ ^[1-9][0-9]{0,19}$ && $2 == /* && -x $2 ]] || exit 42
unit="runs-$1.service"
stage="/opt/runs-$1"
jobid="$1"
test ! -e "$stage"
sudo -n mkdir -m 755 "$stage"
scratch=''
names=(chrome chrome_crashpad_handler chrome_100_percent.pak chrome_200_percent.pak icudtl.dat resources.pak locales/en-US.pak v8_context_snapshot.bin libvk_swiftshader.so libvulkan.so.1)
cleanup(){
  local status=$?
  trap - EXIT
  set +e
  sudo -n systemctl stop "$unit" >/dev/null 2>&1
  [[ ! -e /sys/fs/cgroup/system.slice/$unit ]] || exit 46
  if [[ -n "$scratch" ]]; then
    [[ "$scratch" == /tmp/runs-"$jobid".???????????? ]] || exit 46
    rm -rf -- "$scratch" || exit 46
    test ! -e "$scratch" || exit 46
  fi
  for name in "${names[@]}"; do sudo -n rm -f -- "$stage/image/$name" || exit 46; done
  if [[ -d "$stage/image/locales" ]]; then sudo -n rmdir "$stage/image/locales" || exit 46; fi
  if [[ -d "$stage/image" ]]; then sudo -n rmdir "$stage/image" || exit 46; fi
  sudo -n rm -f -- "$stage"/{node,supervise.py,observe.mjs,driver.mjs,relay.mjs,index.html,runs.js,pins.json} || exit 46
  sudo -n rmdir "$stage" || exit 46
  test ! -e "$stage" || exit 46
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
scratch=$(mktemp -d "/tmp/runs-$jobid.XXXXXXXXXXXX")
[[ $scratch == /tmp/runs-"$jobid".???????????? ]] || exit 46
# This is the sole upstream package GET, before any child service starts.
timeout -k 3s 80s /usr/bin/python3 -IB upstream.py "$scratch" || exit "$?"
sudo -n mkdir -m 755 "$stage/image" "$stage/image/locales"
for name in "${names[@]}"; do
  sudo -n tee "$stage/image/$name" < "$scratch/$name" >/dev/null
  sudo -n chmod 0444 "$stage/image/$name"
done
sudo -n chmod 0555 "$stage/image/chrome" "$stage/image/chrome_crashpad_handler"
rm -rf -- "$scratch" || exit 46
test ! -e "$scratch" || exit 46
scratch=''
sudo -n cp -- "$2" "$stage/node"
sudo -n cp -- supervise.py observe.mjs driver.mjs relay.mjs index.html runs.js pins.json "$stage/"
sudo -n chmod 0555 "$stage/node"
sudo -n chmod 0444 "$stage"/{supervise.py,observe.mjs,driver.mjs,relay.mjs,index.html,runs.js,pins.json}
# All credentials stay outside. Browser and fixture get separate users, empty homes
# and anonymous pipes. The transient service and its entire cgroup die together.
if ! out=$(sudo -n systemd-run --quiet --wait --pipe --collect --unit="$unit" --working-directory="$stage" \
 -p LimitCORE=0 -p RuntimeMaxSec=120s -p TimeoutStopSec=5s -p KillMode=control-group -p TasksMax=512 -p MemoryMax=4G \
 -p IPAddressDeny=any -p IPAddressAllow=127.0.0.1/32 \
 -p 'CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_SYS_CHROOT CAP_SETPCAP CAP_SETUID CAP_SETGID CAP_CHOWN CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_KILL' \
 -p PrivateNetwork=yes -p PrivateDevices=yes -p ProtectHome=yes -p ProtectSystem=strict \
 -p 'TemporaryFileSystem=/run /tmp /var/tmp' -p 'InaccessiblePaths=-/mnt -/media -/srv -/var/lib/cloud -/opt/runner' \
 -p NoNewPrivileges=yes -p ProtectControlGroups=yes -p ProtectKernelTunables=yes -p ProtectKernelModules=yes \
 -p 'RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK' -p SystemCallArchitectures=native -p 'SystemCallFilter=~setns' \
 /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/python3 -IB supervise.py </dev/null); then
  case "$out" in
    chrome-package-verify) exit 55 ;;
    chrome-package-inventory) exit 56 ;;
    chrome-package-permission) exit 57 ;;
    chrome-executable-baseline) exit 58 ;;
    chrome-executable-projection) exit 59 ;;
    chrome-executable-live) exit 60 ;;
    chrome-executable-final) exit 61 ;;
    chrome-package-final) exit 62 ;;
    sandbox) exit 43 ;;
    network) exit 44 ;;
    browser) exit 45 ;;
    cleanup) exit 46 ;;
    *) exit 42 ;;
  esac
fi
hash=${out%%$'\n'*}
[[ "$hash" =~ ^[0-9a-f]{64}$ ]] || exit 42
[[ "${out#*$'\n'}" == 'PASS sandbox loopback controls=23 loaders=4 reloads=3 reads=6 command=1 mirror=hidden withdrawal=hidden drained=1' ]] || exit 42
printf '%s\n' "$hash"
