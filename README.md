<p align="center">
  <img src="docs/screenshots/logo.png" alt="XHM logo" width="96" height="96">
</p>

<h1 align="center">XHM</h1>

<p align="center">
  <strong>Modern Linux &amp; Windows Proxy &amp; VPN Manager</strong><br>
  <em>مدیریت مدرن پروکسی و VPN برای لینوکس و ویندوز</em>
</p>

<p align="center">
  GUI · Terminal UI · System Proxy · Full-System TUN (<code>xhm-tun</code>)<br>
  VLESS · VMess · Trojan · Shadowsocks · SOCKS · SSH
</p>

<p align="center">
  <a href="#english">English</a> ·
  <a href="#فارسی">فارسی</a>
</p>

---

<p align="center">
  <img src="docs/screenshots/gui-dashboard.png" alt="XHM GUI dashboard" width="900">
</p>

<p align="center">
  <img src="docs/screenshots/cli-status.png" alt="XHM CLI status" width="640">
</p>

---

<a id="english"></a>
## English

### What is XHM?
XHM is a modern cross-platform (**Linux & Windows**) proxy client with a desktop GUI and CLI/TUI.  
Connect to your servers, toggle system proxy (GNOME on Linux / WinINet on Windows), or route **all system traffic** through built-in **TUN Mode** (`xhm-tun`) powered by `sing-box` (`wintun.dll` on Windows).

### Features
- **Cross-Platform:** Runs natively on **Linux** (Ubuntu/Debian/Fedora/Arch/openSUSE) and **Windows 10/11 (x64)**
- **Multi-protocol:** VLESS, VMess, Trojan, Shadowsocks, SOCKS, SSH (`ssh://`, `npvt-ssh://`)
- **Desktop GUI** (`xhm-gui`) and **CLI / Terminal UI** (`xhm`) — multilingual **English · فارسی (RTL) · Русский · 中文** web interface with country flag picker
- **Separated Server Tabs & Bulk Cleanup:** Dedicated **My Servers** vs **Community (Free)** tabs plus selective multi-delete (`Select Dead` / bulk delete)
- **System Proxy** (GNOME on Linux, automatic Internet Settings registry on Windows) with LAN / localhost bypasses
- **Full-system TUN Mode** (`xhm-tun`) — passwordless `cap_net_admin` on Linux, native `wintun.dll` on Windows
- **Multi-Hop Proxy Chain (Split / Full) + Auto-Failover & Clean Exit Scanner:** Keep your fast primary server while routing restricted services (Gemini, ChatGPT, Claude, or custom domains) through a 2nd-hop Exit Node (`dialerProxy` / `detour`), test Google Region (`Country version`), auto-scan your nodes for clean exits with automatic backup failover, and optionally import public community node lists with clear security notices
- **Live traffic** speeds + totals, **progressive live ping** (displays each server's latency immediately as tested), analytics, subscriptions, QR share

### Download & Install — Windows (x64)

**Option 1 — Portable ZIP (Zero setup, includes Python + Xray + sing-box + Wintun):**
1. Download `XHM-Windows-x64-Portable.zip` from [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest) and extract it anywhere.
2. Double-click **`Start-XHM.vbs`** to open the app (no console window).
3. *(Optional for TUN Mode)* Double-click **`Run-as-Admin-for-TUN.cmd`** once when you want full-system TUN routing.

**Option 2 — One-line PowerShell Installer (requires Python 3.8+):**
```powershell
irm https://raw.githubusercontent.com/Man30ur/xhm/main/install.ps1 | iex
```
Installs XHM to `%LOCALAPPDATA%\xhm`, downloads `xray.exe`, `sing-box.exe`, and `wintun.dll`, adds `xhm` / `xhm-gui` to `PATH`, and creates Start Menu + Desktop shortcuts.

### Download & Install — Linux
Ubuntu/Debian, Fedora, Arch, or openSUSE (`./install.sh` installs Python 3.8+, `curl`, `xray`, `sing-box`, … automatically, or download `XHM-Linux-x64.tar.gz` from [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest)).

**Option 1 — One-command install (no manual clone needed):**
```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Man30ur/xhm/main/install.sh)"
```

**Option 2 — Clone & install in one line:**
```bash
git clone https://github.com/Man30ur/xhm.git && ./xhm/install.sh
```

By default the installer:
- grants `cap_net_admin` to `sing-box` (passwordless TUN)
- installs a polkit rule for TUN DNS via `systemd-resolved`
- links `xhm` and `xhm-gui` into `/usr/local/bin` so commands work immediately

Optional flags:
```bash
./install.sh --no-grant-tun-cap   # skip passwordless TUN setup
./install.sh --no-deps            # copy app files only
./install.sh --user-only          # install to ~/.local only (no /usr/local/bin symlinks)
```

### Usage & Updates
```bash
xhm-gui           # Desktop GUI (shows an "Update" badge when a new Git commit is out)
xhm               # Terminal UI / interactive menu
xhm status
xhm tun on
xhm tun off
xhm chain status   # Inspect Multi-Hop Proxy Chain
xhm chain on       # Enable saved Proxy Chain
xhm chain off      # Disable Proxy Chain
xhm chain scan     # Auto-find clean 2nd-hop Exit Nodes for Google/Gemini
xhm chain failover # Switch to the best working backup exit node
xhm update --check
xhm update        # Pull latest clean Git updates & sync local files
```

### Notes
- Connect to a server in XHM **before** enabling TUN Mode.
- Your private configs (`custom_configs.json`, subscriptions, passwords) stay local and are gitignored.

---

<a id="فارسی"></a>
## فارسی

### XHM چیست؟
یک کلاینت مدرن پروکسی برای **لینوکس و ویندوز** با **رابط گرافیکی** و **CLI/ترمینال**.  
به سرورها وصل شو، System Proxy را روشن کن، یا کل ترافیک سیستم را با **حالت TUN** (`xhm-tun`) از مسیر پروکسی رد کن.

### امکانات
- **پشتیبانی از لینوکس و ویندوز ۱۰/۱۱ (۶۴ بیتی)** با یک مخزن و رابط کاربری یکسان
- پشتیبانی از **VLESS / VMess / Trojan / Shadowsocks / SOCKS / SSH**
- **GUI دسکتاپ چندزبانه با پرچم کشورها** (**فارسی راست‌به‌چپ · English · Русский · 中文**) (`xhm-gui`) و کنترل ترمینال (`xhm`)
- **تفکیک سرورهای شخصی و رایگان عمومی + حذف انتخابی و گروهی:** تب‌های جداگانه `My Servers` / `Community (Free)` و انتخاب گروهی برای پاک کردن سرورهای قطع‌شده یا اضافه
- پروکسی سیستم خودکار (GNOME در لینوکس و رجیستری ویندوز همراه با Bypass شبکه داخلی)
- **TUN سراسری** (`xhm-tun`) — بدون پسورد تکراری در لینوکس و با درایور `wintun.dll` در ویندوز
- **اتصال زنجیره‌ای دوپله‌ای (Proxy Chain) + اسکنر خروجی تمیز و Failover خودکار:** حفظ سرور اصلی پرسرعت و عبور دادن دامنه‌های خاص (مثل Gemini، ChatGPT، Claude یا دامنه‌های دلخواه) یا کل ترافیک از یک سرور دوم، همراه با تست منطقه گوگل، اسکن خودکار نودهای سالم، جایگزینی خودکار در صورت قطع شدن سرور دوم و دسترسی اختیاری به لیست‌های عمومی گیت‌هاب (با هشدار امنیتی شفاف)
- تشخیص خودکار نسخه جدید از گیت در رابط گرافیکی و CLI (`xhm update`)
- سرعت لحظه‌ای، **پینگ زنده و آنی** (نمایش فوری نتیجه پینگ هر سرور هم‌زمان با تست)، آنالیتیکس، سابسکریپشن، QR

### دانلود و نصب — ویندوز (x64)

**روش اول — نسخه پرتابل (بدون نیاز به نصب پایتون، آماده اجرا):**
۱. فایل `XHM-Windows-x64-Portable.zip` را از صفحه [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest) دانلود و اکسترکت کنید.  
۲. برای اجرا روی **`Start-XHM.vbs`** دابل‌کلیک کنید (بدون پنجره مشکی کنسول).  
۳. *(اختیاری برای حالت TUN)* اگر نیاز به TUN سراسری (`wintun.dll`) دارید، برنامه را با **`Run-as-Admin-for-TUN.cmd`** (دسترسی Administrator) اجرا کنید.

**روش دوم — نصب تک‌خطی با PowerShell (نیازمند پایتون ۳.۸+):**
```powershell
irm https://raw.githubusercontent.com/Man30ur/xhm/main/install.ps1 | iex
```

### دانلود و نصب — لینوکس

**روش اول — نصب تک‌دستوری (خودکار کلون و نصب می‌کند):**
```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Man30ur/xhm/main/install.sh)"
```

**روش دوم — کلون و نصب در یک خط:**
```bash
git clone https://github.com/Man30ur/xhm.git && ./xhm/install.sh
```

به‌صورت پیش‌فرض:
- دسترسی `cap_net_admin` به `sing-box` داده می‌شود
- قانون polkit برای DNS حالت TUN نصب می‌شود
- دستورهای `xhm` و `xhm-gui` در `/usr/local/bin` لینک می‌شوند تا بلافاصله در ترمینال قابل اجرا باشند

### استفاده و آپدیت
```bash
xhm-gui           # رابط گرافیکی (در صورت وجود آپدیت، نشانگر Update نمایش داده می‌شود)
xhm               # منوی ترمینال
xhm status
xhm tun on
xhm tun off
xhm chain status   # وضعیت اتصال زنجیره‌ای (Proxy Chain)
xhm chain scan     # پیدا کردن خودکار سرور دوم تمیز برای گوگل/جمینی
xhm chain failover # سوییچ فوری به سرور پشتیبان سالم بعدی
xhm update --check
xhm update        # دریافت و اعمال امن آخرین نسخه از گیت
```

### نکته
اول به یک سرور وصل شو، بعد TUN را روشن کن.  
فایل‌های شخصی کانفیگ داخل گیت نمی‌روند.

---

## License
Use freely for personal projects. Contributions welcome via Pull Request.
