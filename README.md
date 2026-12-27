# AlfredSpoof

Zero-dependency **Linux** (Arch-first) C11 **SNI Spoofing** daemon using pure Linux **Netlink `NFQUEUE`** + raw IPv4/IPv6 packet injection — **no `libnetfilter_queue`, no `libpcap`, no `libnfnetlink`, and no Windows bloat**.

## Features

- **System-wide & transparent:** Works for browsers, curl, git, Telegram, Xray/sing-box/Throne without configuring any proxy.
- **Isolated `nftables` table (`inet alfredspoof`):**
  - Never modifies your existing firewall rules.
  - Uses `queue num 220 bypass` + `NFQA_CFG_F_FAIL_OPEN` so traffic never drops if the daemon stops or crashes.
  - Anti-loop `SO_MARK` (`0x51500f`) rule + skips private/loopback/multicast subnets.
  - Automatically cleaned up on `SIGINT`/`SIGTERM` or `--cleanup`.
- **Multiple real Linux evasion tricks (`--tricks`):**
  - `badts` (RFC 7323 PAWS): exact `seq`, shifted-back TCP timestamp (`TSval - 600000`). Dropped by modern Linux/CDN servers while DPI reads the fake SNI at the exact stream sequence.
  - `ttl`: exact `seq` with low `IP_TTL` / `IPV6_HOPLIMIT` (default `6`). Expires after the DPI box and before the destination server.
  - `badseq`: out-of-window fake `ClientHello` (`seq - 10000`).
  - `badack`: exact `seq` with shifted `ACK` (`ack - 66000`).
  - `badsum`: exact `seq` with inverted TCP checksum (opt-in; some NATs drop it).
  - `badmd5`: bogus TCP MD5 signature option (opt-in only; only effective if the server rejects MD5 options).
  - `auto` (default): `badts` (when the flow has TCP timestamps) + `ttl` + `badseq`.
- **Realistic Chrome/BoringSSL TLS 1.3 decoy ClientHello:** GREASE, random 32B session ID, `supported_versions`, `supported_groups`, `ec_point_formats`, `signature_algorithms`, `psk_key_exchange_modes`, `ALPN (h2, http/1.1)`, optional exact-length RFC 7685 padding (`--match-len`).
- **IPv4 + IPv6** support, `30s` flow cache (spoofs once per TLS flow), `--only-sni` / `--exclude-sni` suffix filters.

## Arch Linux Quick Start

### Option 1: Install prebuilt package from GitHub Releases
```bash
sudo pacman -U alfredspoof-1.0.0-1-x86_64.pkg.tar.zst
sudo systemctl enable --now alfredspoof
```

### Option 2: Build with `PKGBUILD`
```bash
cd packaging/arch
makepkg -si
sudo systemctl enable --now alfredspoof
```

### Option 3: Manual run (foreground)
```bash
make && sudo ./alfredspoof --nft --verbose
```

Edit `/etc/alfredspoof/alfredspoof.conf` to customize `PORTS`, `TRICKS`, `TTL`, `SNI`, `EXCLUDE_SNI`, or `ONLY_SNI`, then:
```bash
sudo systemctl restart alfredspoof
journalctl -u alfredspoof -f
```

To print the exact `nftables` ruleset without installing it:
```bash
./alfredspoof --print-nft
```

To remove the `nftables` table manually:
```bash
sudo alfredspoof --cleanup
```

## License

MIT
