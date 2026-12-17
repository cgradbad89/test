#!/bin/bash
set -euo pipefail
umask 077
[[ $1 =~ ^[1-9][0-9]{0,19}$ && $# == 1 ]] || exit 42
unit="runs-$1.service"
stage="/runs-$1"
scratch="$stage/incoming"
diag='^p(0[0-9][0-9]|1[0-4][0-9]|15[0-4])-(stat|owner|device|symlink|writable|directory|traverse|regular|mode|ancestor|unstable|changed|size|digest|dependency|inventory|projection|elf|create|copy|cleanup|config)$'
fail(){
  [[ $1 =~ $diag ]] || exit 42
  printf '%s\n' "$1"
  exit 67
}
# The host root must be protected before creation. Never chmod a shared path.
[[ $(stat -c %u /) == 0 ]] || fail p000-owner
mode=$(stat -c %a /) || fail p000-stat
[[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0022)==0 )) || fail p000-writable
[[ ! -e $stage && ! -L $stage ]] || fail p001-create
sudo -n mkdir -m 755 -- "$stage" || fail p001-create
names=(image/chrome image/chrome_crashpad_handler image/chrome_100_percent.pak image/chrome_200_percent.pak image/icudtl.dat image/resources.pak image/locales/en-US.pak image/v8_context_snapshot.bin image/libvk_swiftshader.so image/libvulkan.so.1 DejaVuSans-Bold.ttf DejaVuSans.ttf New_York node driver.mjs relay.mjs observe.mjs runs.js index.html pins.json supervise.py)
ids=(p014 p015 p016 p017 p018 p019 p020 p021 p022 p023 p024 p025 p026 p027 p028 p029 p030 p031 p032 p033 p142)
cleanup(){
  local status=$?
  trap - EXIT
  set +e
  sudo -n systemctl stop "$unit" >/dev/null 2>&1
  [[ ! -e /sys/fs/cgroup/system.slice/$unit ]] || exit 46
  # root-owned new stage, fixed children only. Never dereference untrusted scratch entries.
  if [[ -d $scratch ]]; then
    sudo -n rm -rf --one-file-system -- "$scratch" || exit 46
  fi
  for name in "${names[@]}"; do sudo -n rm -f -- "$stage/$name" || exit 46; done
  for sub in closed image/locales image; do
    if [[ -d $stage/$sub ]]; then sudo -n rmdir -- "$stage/$sub" || exit 46; fi
  done
  sudo -n rmdir -- "$stage" || exit 46
  [[ ! -e $stage && ! -L $stage ]] || exit 46
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
sudo -n mkdir -m 700 -- "$scratch" || fail p143-create
sudo -n chown "$(id -u)" "$scratch" || fail p143-owner
# Unprivileged temporary ingress only. Nothing in it runs.
timeout -k 3s 105s /usr/bin/python3 -IB upstream.py "$scratch" || exit "$?"
sudo -n mkdir -m 755 -- "$stage/image" || fail p002-create
sudo -n mkdir -m 755 -- "$stage/image/locales" || fail p003-create
sudo -n mkdir -m 700 -- "$stage/closed" || fail p004-create
hashes=(67a36160675313c0a36d1996f20f64702c9177162f926f6ae1811c3307d2d1fb 0c7356a882eaa7662c93912e1d102c414635a261ef8bff08247a6bef23644e11 4b670b265a577d8a383fd2d7b8af028cf348215a7ea32101918ea07a563acc51 387a7a03aef3c14a3ec6811ead08ddb907251f597824d2196d53334258e31a7d eccdb4c815b98d90dba72c85f156ca3ced5a2625923655f50d8702217951d15c eec703224cb77d970a5d69f86d6ae3de9c484cb894aa7aca81b657aeed590798 8f627ed941b41ba35a09348e5c9aa3b3cde117fd5dba7bd7a6651e6fabc53db0 e14ddd874ac90b2d33fbddf96152099152b9a29e85971db0dbe641c4863bcc61 8fb53782c6c8438f4a7b26c95da6834eda73def5865aa25adf178ecd70de41a8 149b250b122d497c33cf314c8e9fba1f66fb5e42cc930a79be214425b0184af0 5c1247acef7f2b8522a31742c76d6adcb5569bacc0be7ceaa4dc39dd252ce895 ae7b7855e115a5966d8b1b3f80f254ccc117ec86f9965e202ee2940453837280 e9ed07d7bee0c76a9d442d091ef1f01668fee7c4f26014c0a868b19fe6c18a95 72e21d4997cdf1d1b4046a02d2d8556a5efae6d1d734d077674bc6b1e83a117e da1669f54271c0a7ef3010407a334b552d6ba63b0b09b09f2664dfb3ef9ca51a b14681995edcc4cecb346e51a2b0fc68dd66ed5ba07cd1d2db961b4871ca468f 764c56ddd77d3602072120c0cf048eef4b47a499dbd9527b11aaab56322be53e c10a8106b85bae5fe53a4cc81d339922d6cfb29cf21c798dea84cc730db90c45 7661032ac9ee58badddc954c901f55d8ec1ad6fef2dd9a2ef07bb1a9ccbc033a eec4eb28c8e65e9694cc6ae23a86e5ad3d9c5cf6d3e0811f4c6613bef0dfbb0e 4ccf0ee9f73df13d3729b426c2ffcb191babe1da9c87bf02c42a9ce82b7104b1)
for i in "${!names[@]}"; do
  name=${names[i]}
  code=${ids[i]}
  case "$name" in
    image/*) src="$scratch/${name#image/}" ;;
    New_York|DejaVuSans.ttf|DejaVuSans-Bold.ttf|node) src="$scratch/$name" ;;
    *) src="$name" ;;
  esac
  [[ -f "$src" && ! -L "$src" ]] || fail "$code-regular"
  printf '%s  %s\n' "${hashes[i]}" "$src" | sha256sum --check --status - || fail "$code-digest"
  # stdin is opened without privilege. No script or staged binary is trusted on copy.
  sudo -n tee "$stage/$name" < "$src" >/dev/null || fail "$code-copy"
  mode=0444
  case "$name" in node|image/chrome|image/chrome_crashpad_handler) mode=0555 ;; esac
  sudo -n chmod "$mode" "$stage/$name" || fail "$code-mode"
  printf '%s  %s\n' "${hashes[i]}" "$stage/$name" | sha256sum --check --status - || fail "$code-digest"
done
sudo -n rm -rf --one-file-system -- "$scratch" || fail p143-cleanup
[[ ! -e $scratch && ! -L $scratch ]] || fail p143-cleanup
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
  if [[ $out =~ $diag ]]; then fail "$out"; fi
  checkpoint='^((os-platform|os-cgroup|os-private-net|os-apparmor|os-firewall|os-policy|os-families|os-canary-bind|os-canary|os-pipes|mount-namespace|mount-root|mount-tree|mount-devices|mount-code|mount-loader|mount-nss|mount-elf|mount-data|mount-tmp|mount-shm|mount-proc|mount-seal|mount-inventory|blank-transfer|blank-digest|sealed-digest|live-digest|live-complete|live-shutdown)|(chrome|observer)-(fork|setup|fds|namespace|pivot|detach|root|caps|uid|proc|exec|early-exit|image)|((observer-init|blank-version|blank-devtools|blank-authorize|fixture-inputs|fixture-bind-permit|fixture-bind|sealed-checkpoint|live-checkpoint|sealed-authorize|live-authorize)|(blank|inputs|sealed|live)-(policy|tree|parents|images|apparmor|pids|uid|flags|mount|renderer-image|renderer-user|renderer-pid|renderer-net|renderer-map|net|threads|caps|renderer-seccomp|renderer-count|stable|listener))(-(chrome|observer|both)-exit)?)$'
  if [[ $out =~ $checkpoint ]]; then printf '%s\n' "$out"; exit 68; fi
  case "$out" in
    chrome-package-inventory) exit 56 ;;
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
[[ "${out#*$'\n'}" == 'PASS sandbox loopback controls=25 loaders=4 reloads=3 reads=6 command=1 mirror=hidden withdrawal=hidden drained=1' ]] || exit 42
printf '%s\n' "$hash"
