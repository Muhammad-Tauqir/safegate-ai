/* Shared UI helpers: language, strings, DOM building (specs.md 8.18).
 * Everything that comes from a scan is inserted with textContent only (see el()):
 * snippets and file names are copied from hostile files. */
"use strict";

const STRINGS = {
  en: {
    title: "SafeGate AI", tagline: "Check a file, link or message before you open it.",
    tab_file: "File", tab_url: "Link", tab_text: "Message",
    drop: "Drop a file here or tap to choose", drop_hint: "PDF, Word, Excel, images and more · up to 10 MB",
    scan: "Scan", scanning: "Scanning… this can take up to 30 seconds",
    url_ph: "https://example.com/…", text_ph: "Paste the message you received",
    privacy: "Files are deleted within 1 hour. Only a fingerprint (hash) and the findings are kept.",
    err_413: "This file is too big. The limit is 10 MB.",
    err_415: "This file type is not supported.",
    err_429: "Too many scans. Please wait a minute and try again.",
    err_busy: "The scanner is busy. Please try again in a minute.",
    err_404_endpoint: "Link and message checks are coming soon.",
    err_network: "Could not reach SafeGate. Check your connection and try again.",
    err_generic: "Something went wrong. Please try again.",
    no_file: "Choose a file first.", empty_input: "Enter something to check first.",
    verdict_HIGH_RISK: "HIGH RISK", verdict_SUSPICIOUS: "SUSPICIOUS", verdict_NO_THREATS_FOUND: "NO THREATS FOUND",
    score: "Risk score", why: "Why", what_to_do: "What to do", evidence: "Evidence",
    checked: "What we checked", download: "Download cleaned copy", cleaned: "Cleaned copy",
    flatten_pdf: "Maximum safety: flatten PDF to images",
    removed: "Removed", rescan: "Re-check of the cleaned copy", no_download: "No cleaned copy",
    col_finding: "Finding", col_sev: "Severity", col_detail: "Detail", col_where: "Where",
    no_findings: "No findings.", file: "File", name_removed: "(file name removed)", type: "Real type", size: "Size", sha: "SHA-256",
    link: "Link", final_url: "Final address", domain: "Domain", redirects: "Redirects",
    message: "Message", length: "Length", urls_found: "Links found", chars: "characters",
    scanned_at: "Scanned", source_llm: "Explained by AI (the verdict comes from rules)",
    source_template: "Standard explanation (the verdict comes from rules)",
    scan_another: "Scan another", not_found: "This result has expired or does not exist. Results are kept for 60 minutes.",
    loading: "Loading…", times: "×",
    check_filetype: "Real file type", check_yara: "Known threat patterns", check_office: "Office macros and links",
    check_pdf: "PDF scripts and actions", check_hidden_text: "Hidden text", check_injection: "Instructions aimed at AI",
    check_link: "Link checks", check_message: "Scam patterns",
    sb_title: "Red Team Scoreboard", sb_run: "Run a round",
    sb_run_hint: "Runs benign Red Team samples through the scanner and learns rules from misses.",
    sb_samples: "Samples", sb_run_btn: "Run Round",
    sb_token_prompt: "Admin token for the Red Team round",
    sb_loading: "Loading scoreboard…", sb_starting: "Starting round…",
    sb_running: "Round running", sb_caught: "caught",
    sb_done: "Round done", sb_after_retest: "after learning", sb_rules_added: "rules added",
    sb_current: "Current", sb_detection: "Detection rate", sb_fp_rate: "False-positive rate",
    sb_rounds: "Rounds", sb_rules_learned: "Learned rules active",
    sb_round_running: "A round is running now.",
    sb_chart: "Detection rate per round", sb_misses: "Misses by technique",
    sb_rules: "Learned rules", sb_no_rounds: "No rounds yet.",
    sb_no_misses: "No misses recorded.", sb_no_rules: "No learned rules yet.",
    sb_col_name: "Name", sb_col_kind: "Kind", sb_col_technique: "From technique", sb_col_fp: "FP",
    sb_col_status: "Status", sb_col_learned: "Learned",
    sb_err_n: "Number of samples must be between 1 and 50.",
    sb_err_token: "Wrong or missing admin token.",
    sb_err_generic: "Could not complete the request. Please try again.",
  },
  ur: {
    title: "سیف گیٹ اے آئی", tagline: "کھولنے سے پہلے فائل، لنک یا پیغام چیک کریں۔",
    tab_file: "فائل", tab_url: "لنک", tab_text: "پیغام",
    drop: "فائل یہاں چھوڑیں یا منتخب کرنے کے لیے ٹیپ کریں", drop_hint: "پی ڈی ایف، ورڈ، ایکسل، تصاویر وغیرہ · زیادہ سے زیادہ 10 ایم بی",
    scan: "چیک کریں", scanning: "چیک ہو رہا ہے… اس میں 30 سیکنڈ تک لگ سکتے ہیں",
    url_ph: "https://example.com/…", text_ph: "موصول ہونے والا پیغام یہاں پیسٹ کریں",
    privacy: "فائلیں 1 گھنٹے میں ڈیلیٹ کر دی جاتی ہیں۔ صرف فنگر پرنٹ (ہیش) اور نتائج رکھے جاتے ہیں۔",
    err_413: "یہ فائل بہت بڑی ہے۔ حد 10 ایم بی ہے۔",
    err_415: "اس قسم کی فائل قابلِ قبول نہیں۔",
    err_429: "بہت زیادہ اسکین۔ ایک منٹ انتظار کر کے دوبارہ کوشش کریں۔",
    err_busy: "اسکینر مصروف ہے۔ ایک منٹ بعد دوبارہ کوشش کریں۔",
    err_404_endpoint: "لنک اور پیغام کی جانچ جلد آ رہی ہے۔",
    err_network: "سیف گیٹ سے رابطہ نہیں ہو سکا۔ کنکشن چیک کر کے دوبارہ کوشش کریں۔",
    err_generic: "کچھ غلط ہو گیا۔ دوبارہ کوشش کریں۔",
    no_file: "پہلے فائل منتخب کریں۔", empty_input: "پہلے چیک کرنے کے لیے کچھ لکھیں۔",
    verdict_HIGH_RISK: "زیادہ خطرہ", verdict_SUSPICIOUS: "مشکوک", verdict_NO_THREATS_FOUND: "کوئی خطرہ نہیں ملا",
    score: "خطرے کا اسکور", why: "وجوہات", what_to_do: "کیا کریں", evidence: "شواہد",
    checked: "ہم نے کیا چیک کیا", download: "صاف شدہ کاپی ڈاؤن لوڈ کریں", cleaned: "صاف شدہ کاپی",
    flatten_pdf: "زیادہ سے زیادہ تحفظ: پی ڈی ایف کو تصاویر میں بدلیں",
    removed: "ہٹایا گیا", rescan: "صاف شدہ کاپی کی دوبارہ جانچ", no_download: "صاف شدہ کاپی دستیاب نہیں",
    col_finding: "نتیجہ", col_sev: "شدت", col_detail: "تفصیل", col_where: "مقام",
    no_findings: "کوئی نتیجہ نہیں۔", file: "فائل", name_removed: "(فائل کا نام ہٹا دیا گیا)", type: "اصل قسم", size: "سائز", sha: "SHA-256",
    link: "لنک", final_url: "آخری پتہ", domain: "ڈومین", redirects: "ری ڈائریکٹس",
    message: "پیغام", length: "لمبائی", urls_found: "ملنے والے لنکس", chars: "حروف",
    scanned_at: "چیک کیا گیا", source_llm: "وضاحت اے آئی نے لکھی (فیصلہ قواعد کرتے ہیں)",
    source_template: "معیاری وضاحت (فیصلہ قواعد کرتے ہیں)",
    scan_another: "ایک اور چیک کریں", not_found: "یہ نتیجہ ختم ہو چکا ہے یا موجود نہیں۔ نتائج 60 منٹ تک رکھے جاتے ہیں۔",
    loading: "لوڈ ہو رہا ہے…", times: "×",
    check_filetype: "فائل کی اصل قسم", check_yara: "معلوم خطرناک پیٹرن", check_office: "آفس میکروز اور لنکس",
    check_pdf: "پی ڈی ایف اسکرپٹس اور ایکشنز", check_hidden_text: "چھپا ہوا متن", check_injection: "اے آئی کے لیے ہدایات",
    check_link: "لنک کی جانچ", check_message: "فراڈ کے پیٹرن",
    sb_title: "ریڈ ٹیم اسکور بورڈ", sb_run: "نیا راؤنڈ چلائیں",
    sb_run_hint: "بینائن ریڈ ٹیم نمونے اسکینر سے گزار کر غلط رہ جانے والوں سے اصول سیکھتا ہے۔",
    sb_samples: "نمونے", sb_run_btn: "راؤنڈ چلائیں",
    sb_token_prompt: "ریڈ ٹیم راؤنڈ کے لیے ایڈمن ٹوکن:",
    sb_loading: "اسکور بورڈ لوڈ ہو رہا ہے…", sb_starting: "راؤنڈ شروع ہو رہا ہے…",
    sb_running: "راؤنڈ جاری ہے", sb_caught: "پکڑے گئے",
    sb_done: "راؤنڈ مکمل", sb_after_retest: "سیکھنے کے بعد", sb_rules_added: "نئے اصول",
    sb_current: "موجودہ صورتحال", sb_detection: "شناخت کی شرح", sb_fp_rate: "غلط مثبت کی شرح",
    sb_rounds: "راؤنڈز", sb_rules_learned: "فعال سیکھے ہوئے اصول",
    sb_round_running: "راؤنڈ جاری ہے۔",
    sb_chart: "فی راؤنڈ شناخت کی شرح", sb_misses: "ٹیکنیک کے لحاظ سے چھوٹے ہوئے",
    sb_rules: "سیکھے ہوئے اصول", sb_no_rounds: "ابھی کوئی راؤنڈ نہیں۔",
    sb_no_misses: "کوئی غلطی درج نہیں۔", sb_no_rules: "ابھی کوئی سیکھا ہوا اصول نہیں۔",
    sb_col_name: "نام", sb_col_kind: "قسم", sb_col_technique: "ٹیکنیک", sb_col_fp: "غلط مثبت",
    sb_col_status: "حالت", sb_col_learned: "سیکھا گیا",
    sb_err_n: "نمونوں کی تعداد 1 سے 50 کے درمیان ہونی چاہیے۔",
    sb_err_token: "ایڈمن ٹوکن غلط ہے یا درج نہیں کیا گیا۔",
    sb_err_generic: "درخواست مکمل نہیں ہو سکی۔ دوبارہ کوشش کریں۔",
  },
};

function getLang() {
  const q = new URLSearchParams(location.search).get("lang");
  const saved = q || localStorage.getItem("sg_lang");
  return saved === "ur" ? "ur" : "en";
}

function t(key) {
  const lang = getLang();
  return (STRINGS[lang] && STRINGS[lang][key]) || STRINGS.en[key] || key;
}

/** Apply lang/dir and fill every [data-i18n] / [data-i18n-ph] element. */
function applyLang(lang) {
  localStorage.setItem("sg_lang", lang);
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ur" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
  const toggle = document.getElementById("lang-toggle");
  if (toggle) toggle.textContent = lang === "ur" ? "English" : "اردو";
}

function setupLangToggle(onChange) {
  const toggle = document.getElementById("lang-toggle");
  applyLang(getLang());
  if (toggle) toggle.addEventListener("click", () => {
    applyLang(getLang() === "ur" ? "en" : "ur");
    if (onChange) onChange();
  });
}

/** el("td", {class: "x"}, "text", childNode) – text is always textContent. */
function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v; else node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

/** Map an API error response to a friendly message. */
function errorMessage(status, body) {
  if (status === 413) return t("err_413");
  if (status === 415) return t("err_415");
  if (status === 429) return body && body.error === "busy" ? t("err_busy") : t("err_429");
  if (status === 404 || status === 405) return t("err_404_endpoint");
  return (body && body.message) || t("err_generic");
}

function formatSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
