# مهاجرت احراز هویت Moory (فاز A تا C)

## وضعیت

- فاز A: هویت واحد داخل Moory و توکن جدا برای هر ایجنت. توکن قدیمی مشترک
  موقتاً با هویت `legacy` پذیرفته می‌شود تا اتصال فعلی قطع نشود.
- فاز B: OAuth 2.1 داخل Moory روی همان دامنه و پورت برای ChatGPT و
  Claude connector، با ورود مالک با passkey. ChatGPT پیش‌فرض فقط خواندن است.
- فاز C: خاموش‌کردن توکن قدیمی؛ **فقط بعد از** آپدیت سرور با هماهنگی مالک،
  ثبت passkey، ساخت توکن per-agent برای Muse و اثبات زنده‌ی اتصال‌های تازه.

## ترتیب امن اجرا روی سرور (با حضور مالک)

1. آپدیت سرور از `main` با گزینه‌ی ۱۱ منوی `sudo moory` (در نسخه‌های
   تازه `sudo moory update` هم کار می‌کند) و بررسی سلامت؛ اتصال فعلی
   Muse با توکن قدیمی باید همچنان کار کند. آپدیت از نسخه‌ی قدیمی
   بدون دستور دستی اضافه انجام می‌شود: ماژول‌های احراز هویت از سورس
   خوانده می‌شوند و قانون قدیمی Caddy خودکار مهاجرت می‌کند.
2. ساخت توکن جدا برای Muse:
   `moory token create muse --scopes moory:read,moory:write --projects '*'`
   و اتصال Muse با توکن تازه؛ در audit باید `agent_id=muse` دیده شود.
3. ثبت passkey مالک:
   `moory oauth enroll-passkey` سپس بازکردن `/oauth/enroll` روی دامنه‌ی
   Moory و واردکردن کد یک‌بارمصرف (۱۵ دقیقه اعتبار).
4. اتصال ChatGPT custom connector به `https://<domain>/mcp` بدون توکن دستی؛
   ورود با passkey و تأیید فقط خواندن. ابزارها باید دیده شوند و ابزار
   نوشتن نباید در فهرست باشد.
5. اتصال Claude custom connector با OAuth و بررسی callback.
6. چند روز پایش با `moory oauth report`: استفاده از هویت `legacy` و
   تلاش‌های ناموفق. تا وقتی `legacy` استفاده می‌شود، خاموشش نکنید.
7. خاموش‌کردن توکن قدیمی: افزودن `MOORY_LEGACY_TOKEN_DISABLED=1` به
   `/etc/moory/install.env` و ری‌استارت سرویس Moory. توکن قدیمی دیگر
   پذیرفته نمی‌شود؛ توکن‌های per-agent و OAuth ادامه می‌دهند.
8. بازیابی محلی: روی خود سرور همیشه می‌شود توکن تازه ساخت
   (`moory token create ...`) یا کد ثبت passkey تازه گرفت؛ مالک بیرون
   قفل نمی‌شود.

## مدیریت روزمره

- فهرست توکن‌ها: `moory token list`
- ابطال یک ایجنت: `moory token revoke <token_id>`
- چرخش با هم‌پوشانی: `moory token rotate <token_id> --overlap-days 7`
- کلاینت‌های OAuth و تعداد passkey: `moory oauth list-clients`
- ابطال یک کلاینت OAuth: `moory oauth revoke-client <client_id>`
- گزارش استفاده‌ی legacy و ورودهای ناموفق: `moory oauth report`

چرخش یا ابطال یک ایجنت بقیه را قطع نمی‌کند.
