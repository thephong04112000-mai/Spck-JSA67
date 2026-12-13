"use strict";

// Chrome's on-device Translator is preferred. Other browsers use MyMemory's
// documented, keyless GET API (5,000 characters/day for anonymous use).
// https://developer.chrome.com/docs/ai/translator-api
// https://mymemory.translated.net/doc/spec.php
const newsTranslation = (() => {
  const CACHE_KEY = "nhip_translations_en_vi_v1";
  const cache = new Map();
  let translator = null;
  let preparing = null;
  try {
    const saved = JSON.parse(localStorage.getItem(CACHE_KEY) || "[]");
    if (Array.isArray(saved)) for (const entry of saved.slice(-300)) {
      if (Array.isArray(entry) && entry.length === 2 && entry.every((value) => typeof value === "string" && value.trim())) cache.set(...entry);
    }
  } catch { /* Translation still works when storage is unavailable. */ }

  function remember(source, translated) {
    cache.set(source, translated);
    while (cache.size > 300) cache.delete(cache.keys().next().value);
    try { localStorage.setItem(CACHE_KEY, JSON.stringify([...cache])); }
    catch { /* Keep the in-memory cache if storage is full or disabled. */ }
    return translated;
  }

  function prepare(userInitiated = false) {
    if (translator || preparing || !globalThis.Translator) return preparing || Promise.resolve();
    preparing = (async () => {
      try {
        const options = { sourceLanguage: "en", targetLanguage: "vi" };
        // A download needs a user gesture. Call create immediately on clicks.
        if (userInitiated || await Translator.availability(options) === "available") translator = await Translator.create(options);
      } catch { /* Fall back when the language pack or browser API is unavailable. */ }
    })().finally(() => { preparing = null; });
    return preparing;
  }

  // MyMemory accepts at most 500 UTF-8 bytes, not 500 JavaScript characters.
  function chunks(text) {
    const result = [];
    let chunk = "";
    let bytes = 0;
    const encoder = new TextEncoder();
    for (const character of text) {
      const size = encoder.encode(character).length;
      if (bytes + size > 480) {
        const boundary = chunk.lastIndexOf(" ");
        const cut = boundary > 0 ? boundary + 1 : chunk.length;
        result.push(chunk.slice(0, cut));
        chunk = chunk.slice(cut);
        bytes = encoder.encode(chunk).length;
      }
      chunk += character;
      bytes += size;
    }
    if (chunk) result.push(chunk);
    return result;
  }

  async function request(text, signal) {
    const controller = new AbortController();
    const abort = () => controller.abort();
    if (signal?.aborted) abort();
    signal?.addEventListener("abort", abort, { once: true });
    const timer = setTimeout(abort, 12000);
    try {
      const params = new URLSearchParams({ q: text.trim(), langpair: "en|vi" });
      const response = await fetch(`https://api.mymemory.translated.net/get?${params}`, {
        signal: controller.signal, credentials: "omit", referrerPolicy: "no-referrer"
      });
      const data = await response.json();
      if (response.status === 429 || Number(data.responseStatus) === 429 || data.quotaFinished === true) {
        const error = new Error("Dịch vụ dịch miễn phí đã hết hạn mức hôm nay. Bạn có thể thử lại sau hoặc dùng Chrome trên máy tính để tải bộ dịch.");
        error.quota = true;
        throw error;
      }
      const translated = data.responseData?.translatedText;
      if (!response.ok || Number(data.responseStatus) !== 200 || typeof translated !== "string" || !translated.trim()) throw new Error("Invalid translation response");
      // Treat provider output as plain text; articleCard escapes it before HTML.
      return translated.trim();
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }
  }

  async function text(source, signal) {
    if (!source.trim()) return "";
    if (cache.has(source)) return cache.get(source);
    await preparing;
    signal?.throwIfAborted();
    let translated;
    if (translator) {
      try { translated = await translator.translate(source, { signal }); }
      catch (error) {
        if (signal?.aborted) throw error;
        translator = null;
      }
    }
    if (!translated) {
      const parts = [];
      for (const chunk of chunks(source).filter((part) => part.trim())) parts.push(await request(chunk, signal));
      translated = parts.join(" ");
    }
    signal?.throwIfAborted();
    if (typeof translated !== "string" || !translated.trim()) throw new Error("Empty translation");
    return remember(source, translated);
  }

  function cachedArticle(article) {
    const title = cache.get(article.title);
    const hasDescription = Boolean(article.description?.trim());
    const description = hasDescription ? cache.get(article.description) : "";
    return title && (description || !hasDescription) ? { title, description } : null;
  }

  async function article(entry, signal) {
    if (!entry.title?.trim()) throw new Error("Empty article title");
    await text(entry.title, signal);
    await text(entry.description || "", signal);
    return cachedArticle(entry);
  }

  return { prepare, article, cachedArticle, text, cachedText: (source) => cache.get(source) || "" };
})();
