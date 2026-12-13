/* Restore appearance before styles load; share controls between Admin and dialog. */
(() => {
  "use strict";
  const keys = { mode: "news_theme", color: "news_accent_color" };
  const defaultColor = "#244c3d";
  const root = document.documentElement;
  const systemPreference = window.matchMedia("(prefers-color-scheme: dark)");
  const validMode = (value) => ["light", "dark", "system"].includes(value);
  const normalizeColor = (value) => {
    const match = /^#?([\da-f]{6})$/i.exec(String(value || "").trim());
    return match ? `#${match[1].toLowerCase()}` : null;
  };
  let preference = "system";
  let color = defaultColor;
  let storageAvailable = true;
  try {
    const savedMode = localStorage.getItem(keys.mode);
    if (validMode(savedMode)) preference = savedMode;
    color = normalizeColor(localStorage.getItem(keys.color)) || defaultColor;
  } catch { storageAvailable = false; }

  function rgb(hex) { return [1, 3, 5].map((start) => parseInt(hex.slice(start, start + 2), 16)); }
  function mix(first, second, weight) {
    const a = rgb(first), b = rgb(second);
    return `#${a.map((value, index) => Math.round(value * (1 - weight) + b[index] * weight).toString(16).padStart(2, "0")).join("")}`;
  }
  function luminance(hex) {
    const channels = rgb(hex).map((value) => {
      const channel = value / 255;
      return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
    });
    return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  }
  function contrastText(background) {
    const value = luminance(background);
    return 1.05 / (value + 0.05) >= (value + 0.05) / 0.05 ? "#ffffff" : "#000000";
  }
  function strongColor(input) {
    // Darken very light selections until white text reaches at least 4.5:1.
    let result = input;
    while (1.05 / (luminance(result) + 0.05) < 4.7) result = mix(result, "#000000", 0.06);
    return result;
  }

  function palette(dark) {
    const strong = strongColor(color);
    const primary = dark ? mix(color, "#ffffff", 0.56) : strong;
    const button = dark ? mix(color, "#ffffff", 0.48) : strong;
    const canvas = dark ? mix(color, "#000000", 0.90) : mix(color, "#ffffff", 0.985);
    const surface = dark ? mix(mix(color, "#000000", 0.84), "#ffffff", 0.025) : "#ffffff";
    const border = dark ? mix(color, "#343b36", 0.68) : mix(color, "#ffffff", 0.78);
    return {
      "--appearance-base": color,
      "--appearance-strong": strong,
      "--appearance-primary": primary,
      "--appearance-hover": dark ? mix(color, "#ffffff", 0.72) : mix(strong, "#000000", 0.16),
      "--appearance-button": button,
      "--appearance-button-text": contrastText(button),
      "--appearance-soft": dark ? mix(color, "#000000", 0.68) : mix(color, "#ffffff", 0.92),
      "--appearance-soft-2": dark ? mix(color, "#000000", 0.58) : mix(color, "#ffffff", 0.84),
      "--appearance-hero": dark ? mix(color, "#000000", 0.78) : mix(color, "#ffffff", 0.90),
      "--appearance-band": dark ? mix(color, "#000000", 0.80) : strong,
      "--appearance-band-muted": mix(color, "#ffffff", 0.70),
      "--appearance-on-band-accent": mix(color, "#ffffff", 0.56),
      "--appearance-text": dark ? mix(color, "#ffffff", 0.70) : mix(strong, "#000000", 0.25),
      "--appearance-muted": dark ? mix(color, "#ffffff", 0.62) : strongColor(mix(strong, "#65715f", 0.55)),
      "--appearance-canvas": canvas,
      "--appearance-surface": surface,
      "--appearance-border": border
    };
  }

  function syncControls() {
    document.querySelectorAll('input[name="appearance-mode"]').forEach((input) => { input.checked = input.value === preference; });
    document.querySelectorAll("button[data-appearance-color]").forEach((button) => {
      const swatch = normalizeColor(button.dataset.appearanceColor);
      button.setAttribute("aria-pressed", String(swatch === color));
      button.style.setProperty("--swatch-text", contrastText(swatch || defaultColor));
    });
    const picker = document.getElementById("appearance-custom-color");
    const hex = document.getElementById("appearance-color-hex");
    if (picker) picker.value = color;
    if (hex && document.activeElement !== hex) hex.value = color.toUpperCase();
    const note = document.getElementById("appearance-mode-note");
    if (note) note.textContent = preference === "system" ? `Theo thiết bị · hiện đang dùng chế độ ${root.dataset.theme === "dark" ? "tối" : "sáng"}.` : `Đang sử dụng chế độ ${preference === "dark" ? "tối" : "sáng"}.`;
  }

  function applyAppearance() {
    const theme = preference === "system" ? (systemPreference.matches ? "dark" : "light") : preference;
    const dark = theme === "dark";
    const custom = color !== defaultColor;
    const colors = palette(dark);
    root.dataset.theme = theme;
    root.dataset.bsTheme = theme;
    root.dataset.customColor = String(custom);
    root.dataset.appearanceColor = color;
    root.style.colorScheme = theme;
    for (const [property, value] of Object.entries(colors)) root.style.setProperty(property, value);
    const overrides = {
      "--forest": colors["--appearance-strong"], "--blue": colors["--appearance-primary"],
      "--blue-soft": colors["--appearance-soft"], "--coral": dark ? colors["--appearance-primary"] : color,
      "--paper": colors["--appearance-canvas"], "--surface": colors["--appearance-surface"],
      "--line": colors["--appearance-border"], "--bs-body-bg": colors["--appearance-canvas"],
      "--bs-border-color": colors["--appearance-border"], "--bs-link-color": colors["--appearance-primary"],
      "--bs-link-hover-color": colors["--appearance-hover"]
    };
    for (const [property, value] of Object.entries(overrides)) {
      if (custom) root.style.setProperty(property, value); else root.style.removeProperty(property);
    }
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", custom ? (dark ? colors["--appearance-canvas"] : colors["--appearance-band"]) : (dark ? "#101a16" : defaultColor));
    syncControls();
  }

  function setStatus(message) {
    const status = document.getElementById("appearance-save-status");
    if (status) status.textContent = message;
  }
  function saveAppearance() {
    try {
      localStorage.setItem(keys.mode, preference);
      localStorage.setItem(keys.color, color);
      storageAvailable = true;
      setStatus("Đã lưu thay đổi.");
    } catch {
      storageAvailable = false;
      setStatus("Đã áp dụng cho lần mở này. Trình duyệt hiện không cho phép lưu cài đặt.");
    }
  }
  function clearColorError() {
    document.getElementById("appearance-color-error").hidden = true;
    document.getElementById("appearance-color-hex").removeAttribute("aria-invalid");
  }
  function chooseColor(value) {
    const normalized = normalizeColor(value);
    if (!normalized) return false;
    color = normalized;
    clearColorError();
    applyAppearance();
    saveAppearance();
    return true;
  }

  function mountControls(target = null) {
    const controls = document.getElementById("appearance-controls");
    const dialog = document.getElementById("appearance-dialog");
    if (!controls || !dialog) return;
    // Move the original controls so IDs, event listeners and preferences stay shared.
    if (target && dialog.open) dialog.close();
    const destination = target || dialog;
    if (controls.parentElement !== destination) destination.appendChild(controls);
    clearColorError();
    document.getElementById("appearance-color-hex").value = color.toUpperCase();
    syncControls();
    setStatus(storageAvailable ? "Lựa chọn được lưu trên trình duyệt này." : "Đã áp dụng cho lần mở này. Trình duyệt hiện không cho phép lưu cài đặt.");
  }

  window.NhipAppearance = Object.freeze({ mount: mountControls });

  applyAppearance();

  document.addEventListener("DOMContentLoaded", () => {
    const dialog = document.getElementById("appearance-dialog");
    const controls = document.getElementById("appearance-controls");
    const picker = document.getElementById("appearance-custom-color");
    const hex = document.getElementById("appearance-color-hex");
    syncControls();
    document.addEventListener("click", (event) => {
      if (!(event.target instanceof Element)) return;
      const opener = event.target.closest("[data-appearance-open]");
      const swatch = event.target.closest("button[data-appearance-color]");
      if (opener) {
        mountControls();
        clearColorError();
        hex.value = color.toUpperCase();
        syncControls();
        setStatus(storageAvailable ? "Lựa chọn được lưu trên trình duyệt này." : "Đã áp dụng cho lần mở này. Trình duyệt hiện không cho phép lưu cài đặt.");
        if (!dialog.open) dialog.showModal();
        document.body.classList.add("dialog-open");
        dialog.querySelector('input[name="appearance-mode"]:checked')?.focus({ preventScroll: true });
      } else if (event.target.closest("[data-appearance-close]")) {
        dialog.close();
      } else if (event.target.closest("[data-appearance-reset]")) {
        preference = "system";
        chooseColor(defaultColor);
        hex.value = color.toUpperCase();
      } else if (swatch) { chooseColor(swatch.dataset.appearanceColor); }
    });
    controls.addEventListener("change", (event) => {
      if (event.target.matches('input[name="appearance-mode"]') && validMode(event.target.value)) {
        preference = event.target.value;
        applyAppearance();
        saveAppearance();
      }
    });
    picker.addEventListener("input", () => { chooseColor(picker.value); });
    picker.addEventListener("change", () => { chooseColor(picker.value); });
    hex.addEventListener("input", () => { clearColorError(); if (normalizeColor(hex.value)) chooseColor(hex.value); });
    hex.addEventListener("change", () => {
      if (chooseColor(hex.value)) hex.value = color.toUpperCase();
      else { hex.setAttribute("aria-invalid", "true"); document.getElementById("appearance-color-error").hidden = false; }
    });
    dialog.addEventListener("close", () => {
      clearColorError();
      hex.value = color.toUpperCase();
      if (!document.querySelector("dialog[open]")) document.body.classList.remove("dialog-open");
    });
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog || !dialog.open) return;
      const rect = dialog.getBoundingClientRect();
      if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) dialog.close();
    });
  });

  systemPreference.addEventListener("change", () => { if (preference === "system") applyAppearance(); });
  window.addEventListener("storage", (event) => {
    if (![keys.mode, keys.color, null].includes(event.key)) return;
    if (event.key === keys.mode) preference = validMode(event.newValue) ? event.newValue : "system";
    if (event.key === keys.color) color = normalizeColor(event.newValue) || defaultColor;
    if (event.key === null) { preference = "system"; color = defaultColor; }
    applyAppearance();
    const adminPanel = document.getElementById("admin-tab-appearance");
    if (document.getElementById("appearance-dialog")?.open || (adminPanel && !adminPanel.hidden)) setStatus("Đã đồng bộ giao diện từ tab khác.");
  });
})();
