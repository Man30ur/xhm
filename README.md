<p align="center">
  <img src="docs/screenshots/logo.png" alt="XHM logo" width="96" height="96">
</p>

<h1 align="center">XHM — Cross-Platform Proxy &amp; VPN Manager</h1>

<p align="center">
  <a href="https://github.com/Man30ur/xhm/releases/latest"><img src="https://img.shields.io/github/v/release/Man30ur/xhm?style=flat-square&color=2563eb" alt="Latest Release"></a>
  <a href="https://github.com/Man30ur/xhm/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Man30ur/xhm/ci.yml?branch=main&style=flat-square&label=CI%20(Linux%20%2B%20Windows)" alt="CI Status"></a>
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20x64-10b981?style=flat-square" alt="Platforms">
  <img src="https://img.shields.io/badge/Languages-EN%20%7C%20FA%20%7C%20RU%20%7C%20ZH-6366f1?style=flat-square" alt="Languages">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <strong>Modern Linux &amp; Windows Proxy &amp; VPN Manager</strong> · <strong>مدیریت مدرن پروکسی و VPN برای لینوکس و ویندوز</strong><br>
  <strong>Современный прокси и VPN-менеджер для Linux и Windows</strong> · <strong>支持 Linux 和 Windows 的现代代理与 VPN 管理器</strong>
</p>

<p align="center">
  Desktop GUI (<code>xhm-gui</code>) · Terminal UI / CLI (<code>xhm</code>) · System Proxy · Full-System TUN (<code>xhm-tun</code>)<br>
  Multi-Hop Proxy Chain (Split / Full · Auto / Direct / Chained) · Manual Routing Rules (Direct / Proxy) · Subscription Quota &amp; 1-Click Refresh<br>
  VLESS · VMess · Trojan · Shadowsocks · Hysteria2 · TUIC · WireGuard · SOCKS · HTTP · SSH
</p>

<p align="center">
  <a href="#english">🇺🇸 English</a> &nbsp;·&nbsp;
  <a href="#persian">🇮🇷 فارسی</a> &nbsp;·&nbsp;
  <a href="#russian">🇷🇺 Русский</a> &nbsp;·&nbsp;
  <a href="#chinese">🇨🇳 中文</a>
</p>

---

<p align="center">
  <img src="docs/screenshots/gui-dashboard.png" alt="XHM GUI dashboard" width="900">
</p>

<p align="center">
  <img src="docs/screenshots/proxy-chain.png" alt="XHM Multi-Hop Proxy Chain (Split Mode & Auto-Failover)" width="680">
</p>

<p align="center">
  <img src="docs/screenshots/cli-status.png" alt="XHM CLI status" width="640">
</p>

---

<a id="english"></a>
## 🇺🇸 English

### Overview
**XHM** is a lightweight, fast, cross-platform proxy and VPN manager built on **Xray-core** and **sing-box** for **Linux** and **Windows (x64)**.  
It gives you a clean standalone Desktop Web GUI (`xhm-gui`), a full CLI (`xhm`), automatic OS System Proxy integration, and true full-system **TUN Mode** (`xhm-tun`) — all without heavy Electron runtimes.

### Key Features
- **Cross-Platform (Linux & Windows 10/11 x64):** Shared codebase and feature set across Ubuntu/Debian, Fedora, Arch, openSUSE, and Windows.
- **Wide Protocol Support:** `VLESS` (Reality/TLS/WS/gRPC/SplitHTTP/HTTPUpgrade), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `WireGuard`, `SOCKS`, `HTTP`, and `SSH` (`ssh://`, `npvt-ssh://`).
- **4-Language UI with Country Flag Picker:** Switch live between **English (`EN`)**, **فارسی (`FA`, RTL)**, **Русский (`RU`)**, and **中文 (`ZH`)**.
- **Progressive Live Ping:** Click **Ping** once to test visible nodes concurrently and display each server's latency badge immediately as results arrive (click again to stop mid-scan).
- **Separated Server Library & Bulk Cleanup:** Dedicated **My Servers**, **Community (Free)**, and **All** tabs plus multi-select mode (`Select Dead` / bulk deletion).
- **Multi-Hop Proxy Chain (Split / Full) + Auto-Failover:** Keep your fastest primary server for normal traffic while routing geo-restricted sites (e.g., Google Gemini, ChatGPT, Claude, or custom domains) through a clean 2nd-hop Exit Node (`dialerProxy` / `detour`) with selectable **Auto (Smart) / Direct (Parallel) / Chained** exit dialing, a **Google Region / Clean Exit Scanner**, and **Auto-Failover** to backup nodes.
- **Manual Routing Rules (Direct / Proxy):** Disabled and empty by default (no automatic bypass); manually add domains, country suffixes (`.ir`, `.ru`, `.cn`), or IP/CIDR ranges and choose per-rule whether each destination bypasses the proxy (**Direct**) or routes through your active config (**Proxy**), applied across Xray, Sing-box, TUN, OS System Proxy (`ignore-hosts` / `ProxyOverride`), and `NO_PROXY`.
- **1-Click Subscription Refresh & Quota/Expiry Bars:** Instant toolbar **Refresh** button plus automatic `Subscription-Userinfo` & `Profile-Title` header parsing showing color-coded traffic usage and expiration countdown bars.
- **Built-in DNS Hosts Overrides:** Local domain mapping presets for quick routing customization.
- **Full-System TUN Mode (`xhm-tun`):** Passwordless `cap_net_admin` + `systemd-resolved` integration on Linux; native `wintun.dll` support on Windows.
- **LAN Sharing, Analytics & QR Share:** Expose local SOCKS/HTTP ports safely to LAN devices, inspect hourly/monthly traffic usage in SQLite, copy terminal proxy env scripts (`.sh` / `.ps1`), and share configs via QR code.

### Architecture & Default Ports

| Component | Default Endpoint / Interface | Purpose |
|---|---|---|
| Local Web GUI & API | `http://127.0.0.1:18501` | Localhost-only management server & UI |
| SOCKS5 Inbound | `127.0.0.1:10850` (`0.0.0.0` with LAN Sharing) | Local SOCKS5 proxy for apps & terminals |
| HTTP Inbound | `127.0.0.1:10851` (`0.0.0.0` with LAN Sharing) | Local HTTP/HTTPS proxy & OS System Proxy |
| Full-System TUN | `xhm-tun` (`sing-box`) | System-wide packet tunneling with `auto_route` |

### Download & Install — Windows (x64)

**Option 1 — Portable ZIP (Recommended, Zero Setup):**
> Includes embedded Python 3.12, `xray.exe`, `sing-box.exe`, and `wintun.dll` — no Python installation required.

1. Download **`XHM-Windows-x64-Portable.zip`** from [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest) and extract it to any folder.
2. Double-click **`Start-XHM.vbs`** to launch the desktop app silently (no console window).
3. *(Optional for TUN Mode)* Double-click **`Run-as-Admin-for-TUN.cmd`** and accept the UAC prompt when you need system-wide TUN routing.

**Option 2 — One-Line PowerShell Installer (requires Python 3.8+):**
```powershell
irm https://raw.githubusercontent.com/Man30ur/xhm/main/install.ps1 | iex
```
Installs XHM to `%LOCALAPPDATA%\xhm`, downloads `xray.exe`, `sing-box.exe`, and `wintun.dll`, adds `xhm` and `xhm-gui` to User `PATH`, and creates Start Menu + Desktop shortcuts.

### Download & Install — Linux

Supported distros: **Ubuntu/Debian**, **Fedora**, **Arch**, and **openSUSE** (or download **`XHM-Linux-x64.tar.gz`** from [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest)).

**Option 1 — One-Command Installer:**
```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Man30ur/xhm/main/install.sh)"
```

**Option 2 — Clone & Install:**
```bash
git clone https://github.com/Man30ur/xhm.git && ./xhm/install.sh
```

Installer options:
```bash
./install.sh --no-grant-tun-cap   # Skip passwordless cap_net_admin setup
./install.sh --no-deps            # Copy XHM files only (keep existing binaries)
./install.sh --user-only          # Install to ~/.local without /usr/local/bin symlinks
```

### Multi-Hop Proxy Chain (Split Mode & Auto-Failover)
1. Connect to your fastest primary server (e.g., SSH, VLESS, or Trojan).
2. Open **Proxy Chain** in the sidebar and choose **Split Mode (Recommended)** so only selected domains (Gemini, ChatGPT, Claude, etc.) traverse the 2nd hop.
3. Click **Auto-Find Clean Exit** to probe your saved/community nodes through your primary tunnel for clean Google regions (`Country version`), or pick an exit node manually.
4. Enable **Auto-Failover** to let XHM automatically switch to the next working backup exit node if the current 2nd hop goes down.

### CLI & Update Reference
```bash
xhm-gui            # Launch Desktop GUI (shows "Update" badge when new commits exist)
xhm                # Launch interactive Terminal UI (Linux) / CLI help (Windows)
xhm status         # Show connection state, ports, uptime, and live traffic
xhm list           # List all saved & subscription servers
xhm on <server>    # Connect by server name/tag/IP
xhm off            # Disconnect active proxy
xhm tun on         # Enable Full-System TUN Mode
xhm tun off        # Disable Full-System TUN Mode
xhm chain status   # Inspect Multi-Hop Proxy Chain state
xhm chain on       # Enable saved Proxy Chain
xhm chain off      # Disable Proxy Chain
xhm chain test     # Test active 2nd-hop Exit Node & Google region
xhm chain scan     # Auto-scan nodes for clean 2nd-hop Exit Nodes
xhm chain failover # Switch immediately to the best backup exit node
xhm update --check # Check GitHub for newer revisions
xhm update         # Safely pull clean Git updates & sync local files
```

### Security & Usage Notes
- Always connect to a server **before** enabling TUN Mode.
- Private configs (`custom_configs.json`, `subscriptions.json`, credentials, traffic DB) are stored strictly locally and ignored by Git.
- Public **Community Sources** are operated by third parties; XHM explicitly recommends using them only in **Split Proxy Chain** for restricted AI/web services rather than banking or sensitive accounts.

---

<a id="persian"></a>
<div dir="rtl" align="right">

<h2 dir="rtl" align="right">🇮🇷 فارسی</h2>

<h3 dir="rtl" align="right">معرفی پروژه</h3>

برنامه **XHM** یک کلاینت و مدیر پروکسی و VPN سریع، سبک و کراس‌پلتفرم بر پایه هسته‌های **Xray-core** و **sing-box** برای **لینوکس** و **ویندوز (۶۴ بیتی)** است.  
این برنامه شامل رابط گرافیکی دسکتاپ مستقل (`xhm-gui`)، رابط خط فرمان (`xhm`)، اتصال خودکار به **System Proxy** سیستم‌عامل و حالت کامل **TUN** (`xhm-tun`) بدون نیاز به ابزارهای سنگین مبتنی بر Electron است.

<h3 dir="rtl" align="right">امکانات کلیدی</h3>

- **کراس‌پلتفرم واقعی (لینوکس و ویندوز ۱۰/۱۱ x64):** یک کدبیس یکپارچه با قابلیت‌های یکسان روی اوبونتو/دبیان، فدورا، آرچ، اوپن‌سوزه و ویندوز.
- **پشتیبانی گسترده از پروتکل‌ها:** انواع کانفیگ‌های `VLESS` (با Reality/TLS/WS/gRPC/SplitHTTP/HTTPUpgrade)، `VMess`، `Trojan`، `Shadowsocks`، `Hysteria2`، `TUIC`، `WireGuard`، `SOCKS`، `HTTP` و `SSH` (`ssh://` و `npvt-ssh://`).
- **رابط کاربری ۴ زبانه با پرچم کشورها:** تغییر آنی بین **English (`EN`)**، **فارسی (`FA` با چیدمان راست‌به‌چپ RTL)**، **Русский (`RU`)** و **中文 (`ZH`)**.
- **پینگ زنده و لحظه‌ای (Progressive Ping):** با زدن دکمه پینگ، سرورهای لیست به‌صورت موازی تست شده و نتیجه هر سرور همان لحظه روی کارت نمایش داده می‌شود (با امکان توقف در میان اسکن).
- **تفکیک سرورهای شخصی و رایگان عمومی + حذف گروهی:** تب‌های مجزای **سرورهای من (`My Servers`)**، **رایگان عمومی (`Community`)** و **همه (`All`)** به‌همراه انتخاب چندتایی و حذف سریع سرورهای قطع‌شده (`Select Dead`).
- **بروزرسانی یک‌کلیکی سابسکریپشن + نوار حجم و انقضا:** دکمه **رفرش (`Refresh`)** در نوار بالایی همراه با خواندن خودکار هدرهای استاندارد `Subscription-Userinfo` و `Profile-Title` برای نمایش میزان حجم مصرفی، حجم باقی‌مانده و روزهای مانده تا انقضای سابسکریپشن.
- **قوانین دستی مسیریابی (مستقیم / عبور از کانفیگ):** در حالت پیش‌فرض کاملاً **خاموش و خالی** است (هیچ سایتی خودکار بای‌پس نمی‌شود)؛ خود کاربر می‌تواند به‌صورت دستی دامنه، پسوند کشوری (`.ir`، `.ru`، `.cn`) یا IP/CIDR اضافه کند و برای هر سطر مشخص نماید که **مستقیم (بدون پروکسی)** باز شود یا **از کانفیگ (پروکسی)** عبور کند. این قوانین هم‌زمان در **Xray**، **Sing-box**، **TUN**، پروکسی سیستم و `NO_PROXY` اعمال می‌شوند.
- **پروکسی زنجیره‌ای دوپله‌ای (Proxy Chain) + Failover خودکار:** سرور اصلی پرسرعت شما حفظ می‌شود و فقط سایت‌های محدودشده (مثل Gemini، ChatGPT، Claude یا دامنه‌های دلخواه) در حالت **Split** از سرور دوم تمیز رد می‌شوند؛ با قابلیت انتخاب مسیر اتصال سرور دوم (**Auto / Direct / Chained**)، **اسکنر خودکار خروجی تمیز گوگل** و **جایگزینی خودکار (Auto-Failover)**.
- **تنظیمات داخلی DNS Hosts:** نگاشت سریع دامنه‌ها بدون نیاز به دستکاری دستی فایل‌های سیستم.
- **حالت TUN سراسری (`xhm-tun`):** بدون نیاز به وارد کردن پسورد تکراری روی لینوکس (`cap_net_admin` + `systemd-resolved`) و با درایور بومی `wintun.dll` در ویندوز.
- **اشتراک شبکه محلی (LAN)، آمار مصرف و QR:** اشتراک‌گذاری امن پورت‌ها برای موبایل و دستگاه‌های شبکه، ثبت ساعتی/ماهانه مصرف ترافیک در SQLite، کپی دستور پروکسی ترمینال (`.sh` / `.ps1`) و اشتراک‌گذاری با کد QR.

<h3 dir="rtl" align="right">معماری و پورت‌های پیش‌فرض</h3>

| بخش | آدرس / رابط پیش‌فرض | کاربرد |
|---:|---:|---:|
| رابط وب و API محلی | `http://127.0.0.1:18501` | سرور مدیریت محلی (فقط روی localhost) |
| ورودی SOCKS5 | `127.0.0.1:10850` (در LAN Sharing روی `0.0.0.0`) | پروکسی SOCKS5 برای برنامه‌ها و ترمینال |
| ورودی HTTP | `127.0.0.1:10851` (در LAN Sharing روی `0.0.0.0`) | پروکسی HTTP/HTTPS و System Proxy سیستم‌عامل |
| رابط TUN سراسری | `xhm-tun` (`sing-box`) | تانل تمام ترافیک سیستم با `auto_route` |

<h3 dir="rtl" align="right">دانلود و نصب — ویندوز (x64)</h3>

**روش اول — نسخه پرتابل (پیشنهادی، بدون نیاز به نصب هیچ پیش‌نیازی):**

> شامل پایتون آماده (`Python 3.12 Embeddable`)، هسته‌های `xray.exe` و `sing-box.exe` و درایور `wintun.dll` برای اجرای مستقیم است.

1. فایل **`XHM-Windows-x64-Portable.zip`** را از صفحه [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest) دانلود و در پوشه‌ای اکسترکت کنید.
2. برای اجرای برنامه روی **`Start-XHM.vbs`** دابل‌کلیک کنید (بدون نمایش پنجره مشکی کنسول).
3. &rlm;*(اختیاری برای حالت TUN)* زمانی که به TUN سراسری نیاز دارید، **`Run-as-Admin-for-TUN.cmd`** را با دسترسی Administrator اجرا کنید.

**روش دوم — نصب تک‌خطی با PowerShell (نیازمند پایتون ۳.۸+):**

</div>

```powershell
irm https://raw.githubusercontent.com/Man30ur/xhm/main/install.ps1 | iex
```

<div dir="rtl" align="right">

این دستور XHM را در `%LOCALAPPDATA%\xhm` نصب کرده، هسته‌های `xray.exe`، `sing-box.exe` و `wintun.dll` را دانلود می‌کند، دستورات `xhm` و `xhm-gui` را به `PATH` اضافه کرده و میانبر دسکتاپ و استارت‌منو می‌سازد.

<h3 dir="rtl" align="right">دانلود و نصب — لینوکس</h3>

پشتیبانی از **Ubuntu/Debian**، **Fedora**، **Arch** و **openSUSE** (یا دانلود آرشیو **`XHM-Linux-x64.tar.gz`** از [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest)).

**روش اول — نصب تک‌دستوری:**

</div>

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Man30ur/xhm/main/install.sh)"
```

<div dir="rtl" align="right">

**روش دوم — کلون مخزن و نصب:**

</div>

```bash
git clone https://github.com/Man30ur/xhm.git && ./xhm/install.sh
```

<div dir="rtl" align="right">

پرچم‌های اختیاری نصب‌کننده لینوکس:

</div>

```bash
./install.sh --no-grant-tun-cap   # عدم تنظیم دسترسی cap_net_admin برای TUN بدون پسورد
./install.sh --no-deps            # کپی فایل‌های برنامه بدون دانلود مجدد وابستگی‌ها
./install.sh --user-only          # نصب فقط در ~/.local بدون تغییر /usr/local/bin
```

<div dir="rtl" align="right">

<h3 dir="rtl" align="right">راهنمای سریع پروکسی زنجیره‌ای (Split Mode و Auto-Failover)</h3>

1. ابتدا به سریع‌ترین سرور اصلی خود وصل شوید (مثلاً SSH یا VLESS پرسرعت).
2. از منوی کناری بخش **پروکسی زنجیره‌ای (`Proxy Chain`)** را باز کرده و حالت **تفکیکی (`Split Mode`)** را انتخاب کنید تا فقط سایت‌های لیست‌شده (Gemini، ChatGPT، Claude و...) از سرور دوم عبور کنند.
3. دکمه **پیدا کردن خروجی تمیز (`Auto-Find Clean Exit`)** را بزنید تا سرورهای شما از پشت تانل اصلی برای تشخیص منطقه گوگل (`Country version`) بررسی شوند (در حالت پیش‌فرض `Auto (Smart)` مسیر اتصال سرور دوم خودکار تنظیم می‌شود).
4. گزینه **جایگزینی خودکار (`Auto-Failover`)** را روشن بگذارید تا اگر سرور دوم قطع شد، برنامه خودکار سراغ نود پشتیبان سالم بعدی برود.

<h3 dir="rtl" align="right">مرجع دستورات ترمینال (CLI)</h3>

</div>

```bash
xhm-gui            # اجرای رابط گرافیکی دسکتاپ
xhm                # منوی تعاملی ترمینال (در لینوکس) / راهنمای CLI (در ویندوز)
xhm status         # نمایش وضعیت اتصال، پورت‌ها، مدت اتصال و ترافیک لحظه‌ای
xhm list           # لیست تمام سرورهای ذخیره‌شده
xhm on <server>    # اتصال سریع با نام یا آدرس سرور
xhm off            # قطع اتصال فعال
xhm tun on         # روشن کردن TUN سراسری
xhm tun off        # خاموش کردن TUN سراسری
xhm chain status   # مشاهده وضعیت پروکسی زنجیره‌ای
xhm chain on       # فعال‌سازی پروکسی زنجیره‌ای
xhm chain off      # غیرفعال‌سازی پروکسی زنجیره‌ای
xhm chain test     # تست نود خروجی دوم و منطقه گوگل
xhm chain scan     # اسکن خودکار نودهای سالم برای خروج تمیز گوگل/جمینی
xhm chain failover # سوییچ فوری به بهترین سرور پشتیبان دوم
xhm update --check # بررسی وجود نسخه جدید در گیت‌هاب
xhm update         # دریافت امن آپدیت از گیت و همگام‌سازی فایل‌ها
```

<div dir="rtl" align="right">

<h3 dir="rtl" align="right">نکات امنیتی و کاربردی</h3>

- همیشه **قبل از روشن کردن حالت TUN** به یک سرور متصل شوید.
- تمام کانفیگ‌های شخصی، سابسکریپشن‌ها، رمزها و تاریخچه ترافیک فقط روی سیستم شما ذخیره می‌شوند و وارد گیت نمی‌شوند.
- منابع رایگان عمومی متعلق به اشخاص ثالث هستند؛ اکیداً توصیه می‌شود فقط برای دامنه‌های فیلترشده (مثل هوش مصنوعی) در حالت **Split** از آن‌ها استفاده کرده و هرگز وارد حساب‌های بانکی نشوید.

</div>

---

<a id="russian"></a>
## 🇷🇺 Русский

### О проекте
**XHM** — это быстрый, лёгкий и кроссплатформенный прокси- и VPN-клиент на базе **Xray-core** и **sing-box** для **Linux** и **Windows (x64)**.  
Включает автономное графическое приложение (`xhm-gui`), удобный CLI (`xhm`), автоматическую настройку системного прокси ОС и полноценный системный **режим TUN** (`xhm-tun`) без тяжёлой среды Electron.

### Основные возможности
- **Кроссплатформенность (Linux и Windows 10/11 x64):** Единая кодовая база для Ubuntu/Debian, Fedora, Arch, openSUSE и Windows.
- **Поддержка протоколов:** `VLESS` (Reality/TLS/WS/gRPC/SplitHTTP/HTTPUpgrade), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `WireGuard`, `SOCKS`, `HTTP` и `SSH` (`ssh://`, `npvt-ssh://`).
- **4-язычный интерфейс с флагами стран:** Мгновенное переключение между **English (`EN`)**, **فارسی (`FA`, RTL)**, **Русский (`RU`)** и **中文 (`ZH`)**.
- **Живой прогрессивный пинг:** При нажатии **Пинг** серверы проверяются параллельно, а задержка на каждой карточке обновляется мгновенно по мере готовности (повторный клик останавливает сканирование).
- **Раздельные вкладки серверов и массовое удаление:** Вкладки **Мои серверы**, **Бесплатные (Общие)** и **Все**, а также режим массового выбора (`Выбрать недоступные` и групповое удаление).
- **Многоскачковая цепочка прокси (Split / Full) + Auto-Failover:** Сохраняйте быстрый основной сервер для обычного трафика и направляйте ограниченные сайты (Gemini, ChatGPT, Claude или свои домены) через чистый 2-й выходной узел (`dialerProxy` / `detour`) с выбором пути подключения (**Auto / Direct / Chained**), сканером региона Google и автоматическим переключением на резервный узел.
- **Ручные правила маршрутизации (Напрямую / Прокси):** По умолчанию выключены и пусты (автоматического обхода нет); вручную добавляйте домены, зоны (`.ir`, `.ru`, `.cn`) или IP/CIDR и задавайте для каждого правила режим **Напрямую (обход)** или **Через прокси** — работает одновременно в Xray, Sing-box, TUN, системном прокси и `NO_PROXY`.
- **Обновление подписок в 1 клик + лимиты и срок действия:** Кнопка быстрого обновления **Refresh** на панели и автоматический разбор заголовков `Subscription-Userinfo` и `Profile-Title` с индикаторами трафика и оставшихся дней.
- **Переопределение DNS Hosts:** Встроенные пресеты сопоставления доменов.
- **Полносистемный режим TUN (`xhm-tun`):** Работа без ввода пароля на Linux (`cap_net_admin` + `systemd-resolved`) и нативный драйвер `wintun.dll` на Windows.
- **Доступ по LAN, аналитика и QR:** Раздача локальных портов SOCKS/HTTP в локальную сеть, статистика трафика в SQLite, копирование команд терминала (`.sh` / `.ps1`) и экспорт через QR-код.

### Архитектура и порты по умолчанию

| Компонент | Локальный адрес / интерфейс | Назначение |
|---|---|---|
| Веб-интерфейс и API | `http://127.0.0.1:18501` | Локальный сервер управления (только localhost) |
| SOCKS5-прокси | `127.0.0.1:10850` (`0.0.0.0` при LAN) | Локальный SOCKS5-порт |
| HTTP-прокси | `127.0.0.1:10851` (`0.0.0.0` при LAN) | Локальный HTTP/HTTPS-порт и системный прокси |
| Интерфейс TUN | `xhm-tun` (`sing-box`) | Весь системный трафик через `auto_route` |

### Скачивание и установка — Windows (x64)

**Вариант 1 — Портативная сборка ZIP (рекомендуется, установка не требуется):**
> Включает встроенный Python 3.12, `xray.exe`, `sing-box.exe` и `wintun.dll`.

1. Скачайте **`XHM-Windows-x64-Portable.zip`** со страницы [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest) и распакуйте в любую папку.
2. Дважды кликните **`Start-XHM.vbs`** для запуска без окна консоли.
3. *(Опционально для режима TUN)* Запустите **`Run-as-Admin-for-TUN.cmd`** с правами администратора, если нужен полный системный TUN.

**Вариант 2 — Установка одной командой PowerShell (требуется Python 3.8+):**
```powershell
irm https://raw.githubusercontent.com/Man30ur/xhm/main/install.ps1 | iex
```
Устанавливает XHM в `%LOCALAPPDATA%\xhm`, загружает `xray.exe`, `sing-box.exe` и `wintun.dll`, добавляет `xhm` / `xhm-gui` в `PATH` и создаёт ярлыки в меню «Пуск» и на рабочем столе.

### Скачивание и установка — Linux

Поддерживаются **Ubuntu/Debian**, **Fedora**, **Arch** и **openSUSE** (либо архив **`XHM-Linux-x64.tar.gz`** в [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest)).

**Вариант 1 — Установка одной командой:**
```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Man30ur/xhm/main/install.sh)"
```

**Вариант 2 — Клонирование и установка:**
```bash
git clone https://github.com/Man30ur/xhm.git && ./xhm/install.sh
```

Флаги установщика:
```bash
./install.sh --no-grant-tun-cap   # Пропустить настройку cap_net_admin для TUN
./install.sh --no-deps            # Копировать только файлы XHM
./install.sh --user-only          # Установить только в ~/.local
```

### Команды CLI и обновления
```bash
xhm-gui            # Запуск графического интерфейса
xhm                # Интерактивное TUI-меню (Linux) / справка CLI (Windows)
xhm status         # Статус подключения, порты и трафик
xhm list           # Список серверов
xhm on <server>    # Подключиться к серверу по имени или IP
xhm off            # Отключить прокси
xhm tun on         # Включить системный режим TUN
xhm tun off        # Выключить системный режим TUN
xhm chain status   # Статус цепочки прокси (Proxy Chain)
xhm chain on       # Включить цепочку прокси
xhm chain off      # Выключить цепочку прокси
xhm chain test     # Проверить 2-й узел и регион Google
xhm chain scan     # Найти чистые выходные узлы для Google/Gemini
xhm chain failover # Переключиться на резервный выходной узел
xhm update --check # Проверить обновления на GitHub
xhm update         # Безопасно обновить из Git и синхронизировать файлы
```

### Примечания по безопасности
- Всегда подключайтесь к серверу **до** включения режима TUN.
- Ваши конфиги (`custom_configs.json`, подписки, пароли) хранятся только локально и не попадают в Git.
- Публичные списки сообщества поддерживаются третьими лицами — используйте их только в режиме **Split Proxy Chain** и избегайте входа в банковские сервисы через такие узлы.

---

<a id="chinese"></a>
## 🇨🇳 中文

### 项目简介
**XHM** 是一款基于 **Xray-core** 和 **sing-box** 构建的轻量级跨平台代理与 VPN 管理器，原生支持 **Linux** 和 **Windows (x64)**。  
项目提供独立的桌面图形界面（`xhm-gui`）、命令行与终端工具（`xhm`）、系统代理自动配置以及全局 **TUN 模式**（`xhm-tun`），无需臃肿的 Electron 运行时。

### 核心特性
- **跨平台支持（Linux 与 Windows 10/11 x64）：** 在 Ubuntu/Debian、Fedora、Arch、openSUSE 和 Windows 上拥有统一的功能体验。
- **全协议支持：** `VLESS`（Reality/TLS/WS/gRPC/SplitHTTP/HTTPUpgrade）、`VMess`、`Trojan`、`Shadowsocks`、`Hysteria2`、`TUIC`、`WireGuard`、`SOCKS`、`HTTP` 及 `SSH`（`ssh://`、`npvt-ssh://`）。
- **国旗图标四语界面：** 支持 **English (`EN`)**、**فارسی (`FA`, RTL)**、**Русский (`RU`)** 和 **中文 (`ZH`)** 即时切换。
- **实时渐进测速（Live Ping）：** 点击测速后并发测试当前列表节点，每个节点的延迟结果会**即时显示**在对应卡片上（再次点击可随时中止测速）。
- **节点分组与批量清理：** 独立区分 **我的节点 (`My Servers`)**、**免费公共节点 (`Community`)** 与 **全部** 标签页，支持多选、一键选中超时节点与批量删除。
- **链式代理（分流 / 全局双跳）与自动故障切换：** 保持高速主节点承载日常流量，仅将受限域名（如 Gemini、ChatGPT、Claude 或自定义域名）通过纯净的第二跳出口节点转发（`dialerProxy` / `detour`），支持 **自动 (Auto) / 直连分流 (Direct) / 链式穿透 (Chained)** 三种二跳连接路径，内置 **Google 地区清洁度扫描器**与 **Auto-Failover 自动故障切换**。
- **手动路由规则（直连 / 走代理）：** 默认关闭且为空（无自动绕过）；用户可手动添加域名、国家后缀（`.ir`、`.ru`、`.cn`）或 IP/CIDR，并为每条规则单独指定**直连绕过（Direct）**或**强制走代理（Proxy）**，规则同时生效于 Xray、Sing-box、TUN、系统代理与 `NO_PROXY`。
- **一键刷新订阅与流量/到期进度条：** 顶部工具栏一键 **刷新 (`Refresh`)**，自动解析 `Subscription-Userinfo` 与 `Profile-Title` 响应头，直观展示流量使用进度与到期倒计时。
- **内置 DNS Hosts 覆盖：** 支持常用域名解析映射预设。
- **全局 TUN 模式（`xhm-tun`）：** Linux 支持免密 `cap_net_admin` 与 `systemd-resolved`；Windows 原生集成 `wintun.dll`。
- **局域网共享、流量统计与二维码分享：** 支持局域网设备接入本地 SOCKS/HTTP 端口、SQLite 小时/月度流量统计、复制终端代理脚本（`.sh` / `.ps1`）及二维码分享配置。

### 架构与默认端口

| 组件 | 默认监听地址 / 接口 | 用途 |
|---|---|---|
| 本地 Web GUI 与 API | `http://127.0.0.1:18501` | 仅限本地回环访问的管理服务 |
| SOCKS5 入站 | `127.0.0.1:10850`（开启 LAN 时为 `0.0.0.0`） | 本地 SOCKS5 代理端口 |
| HTTP 入站 | `127.0.0.1:10851`（开启 LAN 时为 `0.0.0.0`） | 本地 HTTP/HTTPS 及系统代理端口 |
| 全局 TUN 网卡 | `xhm-tun`（`sing-box`） | 基于 `auto_route` 的全局流量接管 |

### 下载与安装 — Windows (x64)

**方式一：绿色便携版 ZIP（推荐，零依赖开箱即用）：**
> 已内置 Python 3.12 Embeddable、`xray.exe`、`sing-box.exe` 与 `wintun.dll`，无需预先安装 Python。

1. 前往 [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest) 下载 **`XHM-Windows-x64-Portable.zip`** 并解压到任意目录。
2. 双击 **`Start-XHM.vbs`** 即可无黑框静默启动桌面端。
3. *（如需开启 TUN 模式）* 右键或双击 **`Run-as-Admin-for-TUN.cmd`** 并确认管理员权限（UAC）提示。

**方式二：PowerShell 一键安装（需 Python 3.8+）：**
```powershell
irm https://raw.githubusercontent.com/Man30ur/xhm/main/install.ps1 | iex
```
自动安装至 `%LOCALAPPDATA%\xhm`，下载 `xray.exe`、`sing-box.exe` 和 `wintun.dll`，将 `xhm` / `xhm-gui` 添加至用户 `PATH`，并创建开始菜单与桌面快捷方式。

### 下载与安装 — Linux

支持 **Ubuntu/Debian**、**Fedora**、**Arch** 与 **openSUSE**（也可在 [**GitHub Releases**](https://github.com/Man30ur/xhm/releases/latest) 下载 **`XHM-Linux-x64.tar.gz`**）。

**方式一：一键脚本安装：**
```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Man30ur/xhm/main/install.sh)"
```

**方式二：克隆仓库安装：**
```bash
git clone https://github.com/Man30ur/xhm.git && ./xhm/install.sh
```

可选安装参数：
```bash
./install.sh --no-grant-tun-cap   # 跳过 TUN 免密权限配置
./install.sh --no-deps            # 仅复制 XHM 程序文件
./install.sh --user-only          # 仅安装到 ~/.local（不写入 /usr/local/bin）
```

### 常用命令行与更新命令
```bash
xhm-gui            # 启动桌面图形界面
xhm                # 启动终端交互菜单（Linux）/ CLI 帮助（Windows）
xhm status         # 查看当前连接状态、端口与实时流量
xhm list           # 列出已保存的所有服务器节点
xhm on <server>    # 按名称或地址连接指定节点
xhm off            # 断开当前代理连接
xhm tun on         # 开启全局 TUN 模式
xhm tun off        # 关闭全局 TUN 模式
xhm chain status   # 查看链式代理状态
xhm chain on       # 启用链式代理
xhm chain off      # 关闭链式代理
xhm chain test     # 测试第二跳出口与 Google 地区
xhm chain scan     # 自动扫描支持 Google/Gemini 的纯净第二跳节点
xhm chain failover # 立即切换至最佳可用备用出口节点
xhm update --check # 检查 GitHub 是否有新版本
xhm update         # 拉取最新 Git 更新并同步本地文件
```

### 安全与使用提示
- 请务必在**连接节点之后**再开启 TUN 模式。
- 个人配置文件（`custom_configs.json`、订阅、密码及流量数据库）仅保存在本地且已配置 `.gitignore`。
- 公共免费节点源由第三方维护，建议仅在**链式分流模式（Split）**中用于 AI 或受限站点，切勿在公共节点上登录网银或敏感账号。

---

## Contributing & License
Contributions, bug reports, and Pull Requests are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).  
Released under the [MIT License](LICENSE).
