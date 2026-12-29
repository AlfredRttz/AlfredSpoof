# AlfredSpoof

Zero-dependency **Linux** (Arch-first) C11 **SNI Spoofing** daemon & **local TCP relay bridge** using pure Linux **Netlink `NFQUEUE`** + raw IPv4/IPv6 packet injection — **no `libnetfilter_queue`, no `libpcap`, no `libnfnetlink`, no Python, no WinDivert, and no Windows bloat**.

## Two Modes in One Tiny Binary

### Mode 1: Local TCP Relay Bridge (`--mode relay`, `alfredspoof-relay.service`)
Linux/Arch-native equivalent of the classic handshake-timed `wrong_seq` TCP relay bridge (like `patterniha/SNI-Spoofing`):
1. Listens on `LISTEN_HOST:LISTEN_PORT` (default `127.0.0.1:40443`) and connects to `CONNECT_IP:CONNECT_PORT` (IPv4/IPv6 or hostname, marked with `SO_MARK 0x51500e`).
2. Tracks the TCP 3-way handshake (`SYN` → `SYN-ACK` → `ACK`) via isolated `inet alfredspoof_relay` `nftables` rules (`meta length <= 128` — bulk data never enters `NFQUEUE`!).
3. Waits `DELAY_MS` (default `1 ms`) after the final `ACK` — **before any real client data leaves the machine** — and injects a realistic **Chrome 131+ TLS 1.3 `ClientHello`** (`DECOY_PROFILE=chrome|pq|compact`, `FAKE_SNI` single host or comma-separated rotation pool, GREASE, `X25519MLKEM768` / `X25519` `key_share`, ALPN, ALPS, brotli cert compression, RFC 7685 padding) with **`preseq`** (`seq = syn_seq + 1 - len(fake_payload)`, exact left-edge overlap).
4. Waits for the server's duplicate `ACK` (`seq == syn_ack_seq + 1`, `ack == syn_seq + 1`), **`NF_DROP`s** it so your local kernel never sees it, and **only then** relays real client ↔ server traffic (`64 KiB` buffers, up to `512` concurrent connections)!
5. **Automatic VPN/TUN & `auto_redirect` bypass (`INTERFACE=auto`, `BYPASS_MARK=0x2024`):** binds both the outbound TCP socket and raw decoy injector to your real physical interface (`SO_BINDTODEVICE`), rewrites outbound `skb`/`ct` mark to `0x2024` **inline before `queue`** at `priority -160` (`mangle - 10`, strictly before `sing-box`/`Throne` `mangle`/`output_prematch`/`nat output`), AND attaches `NFQA_MARK=0x2024` on outbound `NF_ACCEPT` verdicts — so `tun-in` never re-captures `alfredspoof`!
6. Accepts both `KEY=VALUE` (`/etc/alfredspoof/relay.conf`) and flat `config.json` files (`LISTEN_HOST`, `LISTEN_PORT`, `CONNECT_IP`, `CONNECT_PORT`, `FAKE_SNI`, `INTERFACE`).

### Mode 2: System-wide Transparent NFQUEUE (`--mode nfq`, `alfredspoof.service`)
Works transparently without configuring a proxy:
- `TIMING=hello` (default): spoofs on real TLS `ClientHello` (supports `ONLY_SNI` / `EXCLUDE_SNI` / `MATCH_LEN`).
- `TIMING=handshake`: injects decoy `DELAY_MS` after the TCP 3-way handshake `ACK` for all connections to `PORTS`.
- `TIMING=both`: spoofs at handshake `ACK`, with `ClientHello` fallback if the handshake was missed.
- Uses isolated `inet alfredspoof` table with `queue num 220 bypass` + `NFQA_CFG_F_FAIL_OPEN` and `SO_MARK 0x51500f`.

## Evasion Tricks (`--tricks`)
- `preseq` (alias `wrong_seq`): exact left-edge overlap (`seq = orig_seq - fake_len`). Default in `relay` mode and part of `auto` in `nfq` mode.
- `badts` (RFC 7323 PAWS): exact `seq`, shifted-back TCP timestamp (`TSval - 600000`).
- `ttl`: exact `seq` with low `IP_TTL` / `IPV6_HOPLIMIT` (default `6`).
- `badseq`: out-of-window `seq + SEQ_OFFSET` (default `-10000`).
- `badack`: shifted `ACK` (`ack - 66000`).
- `badsum`: inverted TCP checksum (opt-in).
- `badmd5`: bogus TCP MD5 signature option (opt-in).
- `auto`: `preseq` in `relay` mode; `preseq` + `badts` (when TCP timestamps exist) + `ttl` in `nfq` mode.

## Arch Linux / Linux Quick Start

### Option A: Portable Folder (zero install — like `patterniha`'s bundle, ~70 KB)
Download `alfredspoof-portable-linux-x86_64.tar.gz` from GitHub Releases and extract:
```bash
tar -xzf alfredspoof-portable-linux-x86_64.tar.gz
cd alfredspoof-portable
nano config.json   # set CONNECT_IP, CONNECT_PORT, FAKE_SNI
./run.sh           # auto-loads ./config.json, enables nftables, cleans up on Ctrl+C
```
Then set your client (`Xray` / `sing-box` / `Throne` / `v2rayN`) server to `127.0.0.1:40443` while keeping your real domain/SNI inside the client config.

### Option B: Arch Package (`.pkg.tar.zst` + `systemd`)
```bash
sudo pacman -U alfredspoof-1.3.0-1-x86_64.pkg.tar.zst
```
*(Or build with `cd packaging/arch && makepkg -si`.)*

### Use Mode 1 (Relay Bridge — pair with Xray / sing-box / Throne / v2rayN)
```bash
sudo nano /etc/alfredspoof/relay.conf
sudo systemctl enable --now alfredspoof-relay
journalctl -u alfredspoof-relay -f
```
Then set your client outbound server to `127.0.0.1:40443` while keeping your real domain/SNI inside the client config.

Or run directly with a `patterniha`-style `config.json`:
```bash
sudo alfredspoof --config config.json --nft --verbose
```

Or run directly from CLI flags:
```bash
sudo alfredspoof --mode relay --listen 127.0.0.1:40443 --connect 188.114.98.0:443 --sni auth.vercel.com --nft --verbose
```

### Use Mode 2 (System-wide Transparent NFQUEUE)
```bash
sudo nano /etc/alfredspoof/alfredspoof.conf
sudo systemctl enable --now alfredspoof
```

### Useful Commands
```bash
./alfredspoof --print-nft                                   # inspect nfq rules
./alfredspoof --mode relay --connect 188.114.98.0:443 --print-nft
sudo alfredspoof --cleanup                                  # remove both nftables tables
```

## Build & Test
```bash
make test
make
```

## License
GPL-3.0
