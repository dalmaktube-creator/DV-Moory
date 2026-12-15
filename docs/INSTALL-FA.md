# نصب آسان Moory روی Ubuntu و Debian

## روش پیشنهادی

برای نصب روی یک سرور تازه با Ubuntu 22.04 یا 24.04 یا Debian 12 یا 13 فقط یک فرمان لازم است:

```bash
curl -fsSL https://raw.githubusercontent.com/dalmaktube-creator/DV-Moory/main/install.sh | sudo bash
```

نصاب رنگی وابستگی‌ها، کاربر محدود، Python، سرویس systemd، Caddy و ابزار مدیریتی را آماده می‌کند. پس از نصب، تمام مدیریت‌های روزمره از منوی زیر انجام می‌شوند:

```bash
sudo moory
```

## انتخاب روش اتصال GitHub

نصاب دو گزینه توضیح‌دار نمایش می‌دهد:

1. **Quick Mode:** با Fine-grained GitHub Token؛ مناسب استفاده شخصی و سریع.
2. **Hardened Mode:** با GitHub App و Tokenهای کوتاه‌مدت؛ مناسب Production و تیم‌ها.

Secretها هنگام ورود مخفی هستند و با دسترسی محدود روی سرور ذخیره می‌شوند.

## افزودن Repository بدون نوشتن دستور

در منوی `moory` گزینه **Add repository** را انتخاب کنید. Moory:

1. نام کوتاه، `owner/repository` و Branch مجاز را می‌پرسد.
2. Deploy Key اختصاصی تولید می‌کند.
3. فقط Public Key را برای قراردادن در GitHub نمایش می‌دهد.
4. پس از تأیید کاربر، SSH را آزمایش می‌کند.
5. Repository را Clone می‌کند.
6. Registry را به‌روزرسانی و MCP را Restart می‌کند.

کلید خصوصی هیچ‌گاه نمایش داده نمی‌شود.

## منوی مدیریت

منو شامل Status، افزودن/فهرست/حذف Repository، تنظیم GitHub، اطلاعات اتصال هوش‌های مصنوعی (Connection info)، Logها، Backup، Rotate Token، Restart و Update است.

## مراحل دستی اجتناب‌ناپذیر

- ساخت Fine-grained Token یا GitHub App در حساب GitHub
- انتخاب Repositoryهای مجاز
- افزودن Public Deploy Key به Repository
- اشاره DNS به VPS در حالت Domain اختصاصی
- افزودن آدرس MCP به هوش مصنوعی موردنظر و تایید اتصال با کد یک‌بارمصرف یا پس‌کی (گزینه ۱۶ منو)

Moory برای این مراحل توضیح، مقدار لازم و توقف برای تأیید را داخل Wizard نمایش می‌دهد.

## مسیرهای اصلی

- برنامه: `/srv/moory/app/server.py`
- محیط Python: `/srv/moory/venv`
- تنظیمات: `/srv/moory/config`
- Repositoryها: `/srv/moory/repos`
- Audit log: `/srv/moory/logs/audit.jsonl`
- SSH: `/srv/moory/.ssh`
- سورس قابل Update: `/opt/moory`


## پورت عمومی HTTPS

نصب تازه به‌صورت پیش‌فرض از **8443** برای HTTPS عمومی و از
**127.0.0.1:8787** برای سرویس داخلی MCP استفاده می‌کند. اگر 8443 اشغال بود،
می‌توانید **9443** را در نصاب انتخاب کنید. نصاب TCP و UDP پورت عمومی را
بررسی می‌کند؛ سرویس دیگر را متوقف نمی‌کند و در صورت تداخل ادامه نمی‌دهد.

آدرس اتصال: `https://YOUR_DOMAIN:8443/mcp`.
پذیرش پورت سفارشی توسط کلاینت MCP باید هنگام اتصال عملاً بررسی شود.

برای دریافت و تمدید خودکار گواهی، DNS باید به سرور اشاره کند و **TCP 80**
برای چالش ACME HTTP-01 از بیرون باز بماند. برای اتصال MCP نیز **TCP 8443**
یا پورت انتخابی را در فایروال سرور و فایروال ارائه‌دهنده باز کنید.
خود MCP به UDP نیاز ندارد. تنظیمات سراسری موجود Caddy و تونل‌های UDP 443
دست‌نخورده می‌مانند؛ نصاب HTTP/3 را در تنظیمات اشتراکی فعال نمی‌کند.

پورت عمومی در `MOORY_HTTPS_PORT` ذخیره می‌شود و منوی اتصال و health check
همان مقدار را استفاده می‌کنند. نصب‌های قبلی که این متغیر را ندارند، تا
تغییر صریح پورت همچنان 443 را استفاده می‌کنند.

تنظیم دستی با همان ابزار نصاب:

```bash
sudo moory-configure-caddy YOUR_DOMAIN 8787 8443
```

## نصب غیرتعاملی و pin نسخه

برای نصب خودکار (پیش‌نیاز انتقال به سرور جدید) نصاب حالت unattended دارد و هیچ سؤالی نمی‌پرسد؛ هر مقدار نامعتبر یا ناقص پیش از هر تغییری روی سیستم با خطای روشن متوقف می‌شود:

```bash
curl -fsSL https://raw.githubusercontent.com/dalmaktube-creator/DV-Moory/main/install.sh \
  | sudo bash -s -- --ref <کامیت-یا-برنچ-یا-تگ> --unattended --config /root/moory-answer.env
```

- `--ref` نسخه دقیق سورس را pin می‌کند؛ کامیت حل‌شده در `/etc/moory/install-manifest.json` و کلیدهای `MOORY_SOURCE_REF`/`MOORY_SOURCE_COMMIT` در `install.env` ثبت می‌شود تا سرور جدید دقیقاً همان نسخه سرور مبدأ را بگیرد، نه هرچه آن روز روی main است. آپدیت بعدی این مقادیر را به‌روز می‌کند.
- فایل پاسخ `KEY=VALUE` است، باید مالک root و مجوز `600` یا سخت‌گیرانه‌تر داشته باشد و فقط کلیدهای شناخته‌شده را می‌پذیرد: `MOORY_ROOT`، `MOORY_PORT`، `MOORY_DOMAIN` (یا `skip`)، `MOORY_HTTPS_PORT`، `MOORY_CONFIGURE_CADDY`، `MOORY_TOOL_PROFILE`، `MOORY_READ_ONLY`، `MOORY_LEGACY_TOKEN_DISABLED`، `MOORY_SOURCE_REF` و کلیدهای احراز هویت گیت‌هاب. اولویت مقادیر: فایل پاسخ، محیط، `install.env` موجود، پیش‌فرض.
- مقدار secret هرگز در فایل پاسخ، محیط یا خط فرمان پذیرفته نمی‌شود؛ فقط مسیر فایل secret با مجوز `600` داده می‌شود: `MOORY_GITHUB_AUTH_MODE=fine_grained_pat` با `MOORY_GITHUB_TOKEN_FILE`، یا `github_app` با `MOORY_GITHUB_APP_ID`، `MOORY_GITHUB_INSTALLATION_ID`، `MOORY_GITHUB_OWNER` و `MOORY_GITHUB_PRIVATE_KEY_FILE`. حالت `existing` احراز هویت فعلی را نگه می‌دارد (پیش‌فرض هنگام نصب مجدد) و `none` آن را رد می‌کند تا بعداً تنظیم شود.
- `MOORY_CONFIGURE_CADDY=0` تنظیم endpoint عمومی را رد می‌کند (مثلاً سرور مرحله‌ای پیش از تغییر DNS)؛ پیش‌فرض با دامنه روشن و بدون دامنه خاموش است.
- کلیدهای اضافه `install.env` (از جمله `MOORY_LEGACY_TOKEN_DISABLED` و پروفایل ابزار) هنگام نصب مجدد و تنظیم Caddy حفظ می‌شوند؛ خاموش‌کردن توکن legacy با بازنویسی تنظیمات برنمی‌گردد.

## بررسی سلامت محلی و عمومی

`healthcheck.sh` به‌صورت پیش‌فرض فقط محلی بررسی می‌کند: سرویس، شنونده و متادیتای OAuth روی `127.0.0.1`، رجیستری و audit؛ به توکن legacy، دامنه یا DNS نیاز ندارد و پیش از cutover یا بعد از خاموش‌کردن legacy هم کار می‌کند. حالت عمومی اختیاری است:

```bash
sudo /usr/local/lib/moory/healthcheck.sh --public
```

در حالت عمومی، رد درخواست بدون احراز و متادیتای OAuth همیشه بررسی می‌شوند؛ بررسی احرازشده MCP فقط تا وقتی توکن legacy فعال و موجود است اجرا می‌شود و بعد از خاموش‌کردنش رد می‌شود، نه اینکه خطا بدهد. آپدیت، سلامت محلی را همیشه و سلامت عمومی را وقتی endpoint تنظیم شده باشد گیت می‌کند (`MOORY_HEALTHCHECK_PUBLIC=0` برای سرور مرحله‌ای که DNS هنوز به آن اشاره نمی‌کند).
