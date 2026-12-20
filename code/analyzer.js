/* LinkLens: deterministic URL inspection. No URL is ever opened by this module. */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.LinkLens = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  const shorteners = new Set(['bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','rb.gy','shorturl.at','ow.ly','buff.ly','rebrand.ly','goo.gl']);
  const multiSuffix = new Set(['co.uk','org.uk','ac.uk','com.au','net.au','com.br','com.tr','co.jp','co.in','com.cn','com.ir','co.ir','org.ir','ac.ir','gov.ir']);
  function isIPv4(host) { return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host); }
  function registrable(host) {
    const parts = host.toLowerCase().replace(/\.$/,'').split('.');
    if (parts.length < 2 || isIPv4(host) || host.includes(':')) return host;
    const suffix = parts.slice(-2).join('.');
    return parts.slice(multiSuffix.has(suffix) ? -3 : -2).join('.');
  }
  function inspect(raw) {
    const source = String(raw || '').trim();
    if (!source || source.length > 2048) return {error:'لینک را وارد کن (حداکثر ۲۰۴۸ نویسه).'};
    let url;
    try { url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(source) ? source : 'https://' + source); }
    catch { return {error:'ساختار لینک معتبر نیست.'}; }
    if (!['http:','https:'].includes(url.protocol)) return {error:'فقط لینک‌های http و https قابل بررسی هستند.'};
    const host = url.hostname.toLowerCase().replace(/\.$/,'');
    if (!host || /\s/.test(host)) return {error:'نام دامنه معتبر نیست.'};
    const findings = [];
    const add = (level,title,detail) => findings.push({level,title,detail});
    if (url.username || url.password) add('high','نام کاربری داخل لینک','بخش قبل از @ هویت سایت نیست؛ دامنهٔ واقعی پس از @ قرار دارد.');
    if (url.protocol === 'http:') add('medium','اتصال بدون HTTPS','این آدرس از HTTP استفاده می‌کند. اطلاعات حساس را در آن وارد نکن.');
    if (shorteners.has(host)) add('unknown','لینک کوتاه‌شده','مقصد اصلی از روی متن لینک معلوم نیست؛ تغییرمسیرها را بررسی کن.');
    if (host.startsWith('xn--') || host.split('.').some(x=>x.startsWith('xn--'))) add('medium','دامنهٔ بین‌المللی','نمایش Punycode می‌تواند شبیه نام برندها به نظر برسد. دامنه را با منبع رسمی مقایسه کن.');
    if (isIPv4(host) || host.includes(':')) add('medium','آدرس IP به‌جای دامنه','برای ورود یا پرداخت، آدرس IP را با احتیاط بیشتری بررسی کن.');
    if (host.split('.').length >= 5) add('low','زیر‌دامنه‌های زیاد','بخش مهم آدرس، دامنهٔ اصلی است؛ واژه‌های سمت چپ آن می‌توانند گمراه‌کننده باشند.');
    if (url.port && !['80','443'].includes(url.port)) add('low','درگاه غیرمعمول','آدرس از یک پورت غیررایج استفاده می‌کند.');
    const suspiciousWords = /(?:login|verify|secure|account|wallet|payment|bank|otp|password|تایید|پرداخت|بانک)/i;
    if (suspiciousWords.test(url.pathname+url.search) && (url.username || shorteners.has(host) || url.protocol==='http:')) add('medium','درخواست حساس در لینک','این لینک به ورود، پرداخت یا تأیید اشاره دارد؛ از مسیر رسمی سرویس وارد شو.');
    if (!findings.length) add('info','نشانهٔ آشکار پیدا نشد','این نتیجه به معنی امن بودن لینک نیست. آدرس و فرستنده را جداگانه بررسی کن.');
    return {input:source,normalized:url.href,host,domain:registrable(host),protocol:url.protocol.replace(':','').toUpperCase(),shortened:shorteners.has(host),findings};
  }
  return {inspect,registrable};
});
