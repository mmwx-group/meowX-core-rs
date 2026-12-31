#!/bin/sh
# Explicit actions only. Default check does not write the live config or restart anything.
set -eu
action=${1:-check}
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
bin=${MEOWX_BIN:-/usr/local/bin/meowx-core}
home=${MEOWX_HOME:-/etc/meowx}
config=${MEOWX_CONFIG:-"$home/config.yaml"}
unit=${MEOWX_UNIT:-meowx-core.service}
backup="$bin.before-rust"
die() { echo "$*" >&2; exit 1; }
check_candidate() {
    (cd "$dir" && sha256sum -c SHA256SUMS)
    "$dir/meowx-core" -v
    "$dir/meowx-core" -t -d "$home" -f "$config"
}
case "$action" in
    check) check_candidate; exit 0 ;;
    replace) check_candidate ;;
    rollback) test -x "$backup" || die "Missing backup $backup" ;;
    *) die "Usage: $0 [check|replace|rollback]" ;;
esac
[ "$(id -u)" = 0 ] || die "Replacing a system service requires root"
case "$bin" in /*) ;; *) die "MEOWX_BIN must be absolute" ;; esac
[ -f "$bin" ] && [ -x "$bin" ] && [ ! -L "$bin" ] || die "Set MEOWX_BIN to the real executable"
[ ! "$dir/meowx-core" -ef "$bin" ] || die "Extract the test package outside the live installation"
command -v systemctl >/dev/null || die "systemd required for this helper"
running() {
    systemctl is-active --quiet "$unit" || return 1
    pid=$(systemctl show -p MainPID --value "$unit") || return 1
    [ "$pid" -gt 1 ] && [ "/proc/$pid/exe" -ef "$bin" ]
}
tempdir=$(mktemp -d "$bin.stage.XXXXXXXX")
stage="$tempdir/core"
trap 'rm -f "$stage"
      rmdir "$tempdir"' EXIT
swap() {
    ln "$1" "$stage"
    mv -f -- "$stage" "$bin"
}
restart() {
    systemctl restart "$unit" || return 1
    sleep 3
    running || return 1
    old=$pid
    sleep 3
    running && [ "$pid" = "$old" ]
}
if [ "$action" = rollback ]; then
    swap "$backup"
    systemctl reset-failed "$unit" || true
    restart || die "Restored the old file. Check systemctl status $unit"
    echo "Restored $bin"
    exit 0
fi
running || die "MEOWX_BIN must match the current MainPID of MEOWX_UNIT"
[ ! -e "$backup" ] && [ ! -L "$backup" ] || die "Keep or archive $backup before another replacement"
cp "$dir/meowx-core" "$stage"
chown "$(stat -c '%u:%g' "$bin")" "$stage"
chmod 0755 "$stage"
if command -v getcap >/dev/null; then
    caps=$(getcap "$bin" | cut -d ' ' -f2-)
    if [ -n "$caps" ]; then
        setcap "$caps" "$stage"
    fi
fi
cmp "$stage" "$dir/meowx-core"
ln "$bin" "$backup"
mv -f -- "$stage" "$bin"
if ! restart; then
    echo "Service did not stabilize. Restoring original file." >&2
    swap "$backup"
    systemctl reset-failed "$unit" || true
    restart || die "Restored the original file. Check systemctl status $unit"
    exit 1
fi
echo "Service process is running. Check DNS and a LAN client before removing $backup."
