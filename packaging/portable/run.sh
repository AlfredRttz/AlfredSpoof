#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

if ! command -v nft >/dev/null 2>&1; then
    echo "error: nftables (nft) is not installed."
    echo "On Arch Linux: sudo pacman -S nftables"
    exit 1
fi

if [ ! -x "$DIR/alfredspoof" ]; then
    chmod +x "$DIR/alfredspoof"
fi

if [ "$(id -u)" -eq 0 ]; then
    exec "$DIR/alfredspoof" "$@"
else
    exec sudo "$DIR/alfredspoof" "$@"
fi
