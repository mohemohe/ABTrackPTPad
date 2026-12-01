#!/bin/sh
# Install the Linux sender on Raspberry Pi OS or Debian.
set -eu
umask 077
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
usage() {
    echo "Usage: sudo $0 --host MAC_HOST [--port PORT] [--key-file FILE]" >&2
    echo "An existing key is kept unless an explicit key file is supplied." >&2
}
host=''
port=41953
key_file=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --host|--port|--key-file)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            case "$1" in
                --host) host=$2 ;;
                --port) port=$2 ;;
                --key-file) key_file=$2 ;;
            esac
            shift 2 ;;
        *) usage; exit 2 ;;
    esac
done
[ -n "$host" ] || { usage; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "Run the installer with sudo." >&2; exit 1; }

# Raspberry Pi OS / Debian normally already have systemd, udev and Python.
for tool in python3 busctl udevadm systemctl; do
    command -v "$tool" >/dev/null || { echo "Install python3, systemd and udev first." >&2; exit 1; }
done
for file in sender.py abtrack-pair abtrackptpad-proxy.service 70-abtrackptpad.rules; do
    [ -f "$here/$file" ] || { echo "Missing installer component: $file" >&2; exit 1; }
done

# Validate credentials and destination before writing system configuration.
python3 - "$host" "$port" "$key_file" <<'PY'
import re
import sys
from pathlib import Path
host, port, key = sys.argv[1:]
if not re.fullmatch(r"[A-Za-z0-9._-]+", host) or not port.isascii() or not port.isdecimal() or not 0 < int(port) < 65536:
    raise SystemExit("Invalid destination. Use an IPv4 address or hostname and port 1-65535.")
source = Path(key or "/etc/abtrackptpad/proxy.key")
if key or source.exists():
    if not re.fullmatch(rb"[0-9A-Fa-f]{64}", source.read_bytes().strip()):
        raise SystemExit("Key file must contain 64 hexadecimal digits")
PY

if ! command -v bluetoothctl >/dev/null || ! /usr/bin/python3 -c 'import dbus, gi' 2>/dev/null; then
    apt-get install -y bluez python3-dbus python3-gi
fi
case "$host" in
    *.local|*.local.)
        if ! dpkg-query -W -f='${Status}' libnss-mdns 2>/dev/null | grep -q 'install ok installed'; then
            apt-get install -y libnss-mdns avahi-daemon
        fi ;;
esac
getent group abtrackptpad >/dev/null || groupadd --system abtrackptpad
if ! id abtrackptpad >/dev/null 2>&1; then
    useradd --system --gid abtrackptpad --home-dir /nonexistent --no-create-home \
        --shell /usr/sbin/nologin abtrackptpad
fi
install -d -m 0750 -o root -g abtrackptpad /etc/abtrackptpad /var/lib/abtrackptpad
install -d -m 0755 /usr/local/lib/abtrackptpad
[ -d /usr/local/bin ] || install -d -m 0755 /usr/local/bin
install -m 0644 "$here/sender.py" /usr/local/lib/abtrackptpad/sender.py
install -m 0755 "$here/abtrack-pair" /usr/local/bin/abtrack-pair
install -m 0644 "$here/70-abtrackptpad.rules" /etc/udev/rules.d/70-abtrackptpad.rules
install -m 0644 "$here/abtrackptpad-proxy.service" /etc/systemd/system/abtrackptpad-proxy.service

stage=$(mktemp -d /etc/abtrackptpad/.install.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
if [ -n "$key_file" ]; then
    install -m 0640 -g abtrackptpad "$key_file" "$stage/key"
    mv -f "$stage/key" /etc/abtrackptpad/proxy.key
elif [ ! -e /etc/abtrackptpad/proxy.key ]; then
    python3 -c 'import secrets; print(secrets.token_hex(32))' > "$stage/key"
    chgrp abtrackptpad "$stage/key"
    chmod 0640 "$stage/key"
    # Preserve the winner if two first-time installers run simultaneously.
    ln "$stage/key" /etc/abtrackptpad/proxy.key || [ -f /etc/abtrackptpad/proxy.key ]
fi
chown root:abtrackptpad /etc/abtrackptpad/proxy.key
chmod 0640 /etc/abtrackptpad/proxy.key
printf '[proxy]\nhost = %s\nport = %s\n' "$host" "$port" > "$stage/conf"
chgrp abtrackptpad "$stage/conf"
chmod 0640 "$stage/conf"
mv -f "$stage/conf" /etc/abtrackptpad/proxy.conf

udevadm control --reload
for node in /sys/class/hidraw/hidraw*; do
    if [ -f "$node/device/uevent" ] && grep -qix 'HID_ID=0005:0000248A:00008208' "$node/device/uevent"; then
        udevadm trigger --action=change "$node"
    fi
done
systemctl daemon-reload
systemctl enable --now bluetooth.service
systemctl enable abtrackptpad-proxy.service
systemctl restart abtrackptpad-proxy.service
echo "Installed. Use sudo abtrack-pair --help to manage the pad. The Mac needs the key in /etc/abtrackptpad/proxy.key."
