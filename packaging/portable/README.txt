AlfredSpoof Portable (Linux / Arch Linux)
==========================================

Zero-dependency ~145 KB static C11 binary (no Python, no WinDivert).
Auto-loads config.json from this folder, installs isolated nftables rules
(table inet alfredspoof_relay with queue bypass), and cleans up on Ctrl+C.

Quick Start
-----------
1. Edit config.json:
   - LISTEN_HOST / LISTEN_PORT : local port for your client (default 127.0.0.1:40443)
   - CONNECT_IP / CONNECT_PORT : clean Cloudflare IP (or host) and port (default 188.114.98.0:443)
   - FAKE_SNI                  : decoy SNI sent in the fake TLS 1.3 ClientHello
2. Run:
   ./run.sh
   (or: sudo ./alfredspoof)
   Prerequisite on Arch: sudo pacman -S nftables
3. In your client (Xray / sing-box / Throne / v2rayN):
   - Set server address to 127.0.0.1 and port to 40443.
   - Keep your real Cloudflare domain/SNI inside the client config.

Press Ctrl+C to stop and remove all temporary nftables rules automatically.

راهنمای سریع
------------
۱. فایل config.json را ویرایش کنید (CONNECT_IP، CONNECT_PORT، FAKE_SNI).
۲. اجرا کنید: ./run.sh
۳. در کلاینت (Xray / sing-box / Throne / v2rayN) آدرس را 127.0.0.1 و پورت را 40443 بگذارید
   (دامنه/SNI واقعی کانفیگ خودتان را تغییر ندهید).
با Ctrl+C هم برنامه متوقف می‌شود و رول‌های nftables خودکار پاک می‌شوند.
