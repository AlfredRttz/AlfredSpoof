Sni Spoofing Linux Portable v0.1.0 (Universal Linux)
=====================================================

Zero-dependency ~150 KB static C11 binary (no Python, no WinDivert).
- Auto-loads config.json from this folder.
- Auto-opens a terminal & prompts for sudo if double-clicked from a file manager.
- Auto-bypasses VPN/TUN interfaces (Throne, sing-box, Xray, v2rayN, Nekoray,
  Clash/Mihomo, WireGuard) by binding outbound sockets & raw decoys directly to
  your real physical interface (INTERFACE="auto"). No manual TUN exclude rules needed!
- Installs isolated nftables rules (table inet alfredspoof_relay with queue bypass)
  and cleans them up automatically on Ctrl+C.

Quick Start
-----------
1. Edit config.json (CONNECT_IP, CONNECT_PORT, FAKE_SNI).
2. Double-click run.sh (or alfredspoof), OR run ./run.sh in terminal.
   Prerequisites:
     Debian/Ubuntu : sudo apt install nftables
     Fedora/RHEL   : sudo dnf install nftables
     openSUSE      : sudo zypper install nftables
     Alpine        : sudo apk add nftables
3. In your client (Throne / Xray / sing-box / v2rayN / Nekoray / Clash):
   - Set server address to 127.0.0.1 and port to 40443.
   - Keep your real Cloudflare domain/SNI inside the client config.

Press Ctrl+C to stop and remove all temporary nftables rules automatically.

راهنمای سریع
------------
۱. فایل config.json را ویرایش کنید (CONNECT_IP، CONNECT_PORT، FAKE_SNI).
۲. روی run.sh یا alfredspoof دابل‌کلیک کنید (یا در ترمینال ./run.sh بزنید).
۳. در کلاینت (Throne / Xray / sing-box / v2rayN / Nekoray) آدرس سرور را 127.0.0.1
   و پورت را 40443 بگذارید (دامنه/SNI واقعی کانفیگ خودتان را تغییر ندهید).
با INTERFACE="auto" خودکار از روی TUN همه کلاینت‌ها عبور می‌کند و نیازی به رول دستی ندارد.
با Ctrl+C هم متوقف می‌شود و رول‌های nftables خودکار پاک می‌شوند.
