#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
SELF="$DIR/$(basename "$0")"
cd "$DIR"

if [ ! -x "$DIR/alfredspoof" ]; then
    chmod +x "$DIR/alfredspoof"
fi

# If double-clicked from a file manager (no TTY), re-launch inside a terminal window
# so the sudo prompt, startup banner, and live spoof logs are visible.
if [ ! -t 0 ] || [ ! -t 1 ]; then
    if [ -z "${ALFREDSPOOF_IN_TERM:-}" ]; then
        export ALFREDSPOOF_IN_TERM=1
        WRAP='ALFREDSPOOF_IN_TERM=1 "$1"; rc=$?; if [ "$rc" -ne 0 ]; then printf "\n[alfredspoof] exited with code %s. Press Enter to close..." "$rc"; read -r _; fi'
        if command -v konsole >/dev/null 2>&1; then
            exec konsole -e sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v kitty >/dev/null 2>&1; then
            exec kitty -- sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v alacritty >/dev/null 2>&1; then
            exec alacritty -e sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v gnome-terminal >/dev/null 2>&1; then
            exec gnome-terminal -- sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v xfce4-terminal >/dev/null 2>&1; then
            exec xfce4-terminal -x sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v foot >/dev/null 2>&1; then
            exec foot -- sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v wezterm >/dev/null 2>&1; then
            exec wezterm start -- sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v tilix >/dev/null 2>&1; then
            exec tilix -e sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v terminator >/dev/null 2>&1; then
            exec terminator -x sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v lxterminal >/dev/null 2>&1; then
            exec lxterminal -e sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v mate-terminal >/dev/null 2>&1; then
            exec mate-terminal -x sh -c "$WRAP" alfredspoof "$SELF"
        elif command -v xterm >/dev/null 2>&1; then
            exec xterm -e sh -c "$WRAP" alfredspoof "$SELF"
        fi
    fi
fi

if ! command -v nft >/dev/null 2>&1; then
    echo "error: nftables (nft) is not installed."
    echo "  Debian/Ubuntu : sudo apt install nftables"
    echo "  Fedora/RHEL   : sudo dnf install nftables"
    echo "  openSUSE      : sudo zypper install nftables"
    echo "  Alpine        : sudo apk add nftables"
    exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
    exec "$DIR/alfredspoof" "$@"
elif command -v sudo >/dev/null 2>&1 && [ -t 0 ]; then
    sudo "$DIR/alfredspoof" "$@"
    rc=$?
    exit "$rc"
elif command -v pkexec >/dev/null 2>&1; then
    exec pkexec "$DIR/alfredspoof" "$@"
else
    echo "error: need root privileges (install sudo or polkit)."
    exit 1
fi
