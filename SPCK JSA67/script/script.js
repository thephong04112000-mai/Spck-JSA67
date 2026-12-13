"use strict";

/* NHỊP. — Vanilla JavaScript, Bootstrap 5 and browser-local persistence.
 * Run from HTTPS or http://localhost so Web Crypto is available.
 * This is a frontend demonstration; real authorization requires a backend.
 */
const STORAGE = Object.freeze({ accounts: "admin_accounts", articles: "news_articles", apiKey: "newsapi_key", session: "admin_session", translation: "news_translation_enabled", users: "user_accounts", userSession: "user_session", readerCache: "news_reader_cache_v1" });
const CATEGORIES = Object.freeze({ general: "Tổng hợp", technology: "Công nghệ", business: "Kinh doanh", sports: "Thể thao", entertainment: "Giải trí" });
const API_CATEGORIES = Object.keys(CATEGORIES);
const ROLES = Object.freeze({ admin: { label: "Admin", description: "Toàn quyền quản lý bài viết, tài khoản và cấu hình API." }, editor: { label: "Editor", description: "Xem thư viện; đăng, sửa và xóa bài của mình." }, user: { label: "User", description: "Đọc báo; không truy cập trang quản trị." } });
const USERNAME_HINT = "Dùng 2–32 ký tự, ví dụ: An hoặc Minh Anh.";
const CACHE_TTL = 10 * 60 * 1000;
const FALLBACK_IMAGE = "data:image/svg+xml;charset=UTF-8," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="700" viewBox="0 0 1200 700"><rect width="1200" height="700" fill="#edf1f9"/><circle cx="950" cy="150" r="300" fill="#e2e9fa"/><circle cx="250" cy="650" r="280" fill="#e6ecf8"/><text x="600" y="360" font-family="Georgia,serif" font-size="100" font-weight="bold" text-anchor="middle" fill="#627ec2">nhịp.</text><text x="600" y="415" font-family="sans-serif" font-size="21" text-anchor="middle" fill="#91a0bc">Mỗi câu chuyện, một góc nhìn.</text></svg>');
const state = { articles: [], remoteArticles: [], accounts: [], user: null, category: "all", query: "", source: "all", sort: "newest", adminTab: "articles", cache: new Map(), controller: null, requestId: 0, loading: false, initialized: false, authReady: false, apiConnection: "saved", translationEnabled: false, translationBusy: false, translationError: "", translationController: null, translationContext: "" };
const $ = (selector) => document.querySelector(selector);
const reader = { article: null, language: "original", busy: false, error: "", controller: null, fontSize: "normal", returnScroll: 0, returnToCategory: false };
// Reader registration stays separate from staff accounts and permissions.
const members = { accounts: [], current: null, ready: false, error: "", notice: null, busy: false };
// Share an in-flight feed request between repeated route events.
let pendingNews = null;
let apiNotice = "";
let editingArticleId = null;
let toastTimeout;

/**
 * SHA-256 transforms UTF-8 password bytes into a one-way 256-bit digest.
 * Uint8Array exposes the digest bytes; each byte becomes two hexadecimal
 * characters, producing a fixed 64-character hash. Only this hash is stored
 * and compared at login; plaintext passwords are never persisted.
 * SHA-256 alone is an educational example, not a production password KDF:
 * a backend should use a salted, adaptive algorithm such as Argon2id.
 */
async function hashPassword(password) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Băm mật khẩu cần HTTPS hoặc localhost. Hãy mở dự án bằng Live Server trên localhost.");
  }
  const bytes = new TextEncoder().encode(password);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function escapeHTML(value = "") {
  return String(value).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
}

function icon(name, className = "") {
  return `<svg class="icon ${className}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}

function safeURL(value) {
  if (typeof value !== "string" || !value.trim()) return "";
  try {
    const url = new URL(value);
    return ["https:", "http:"].includes(url.protocol) ? url.href : "";
  } catch { return ""; }
}

function readJSON(key, fallback) {
  let raw;
  try { raw = localStorage.getItem(key); }
  catch { throw new Error("Trình duyệt đang chặn lưu trữ. Hãy cho phép LocalStorage để sử dụng trang web."); }
  if (raw === null) return fallback;
  try { return JSON.parse(raw); }
  catch { throw new Error(`Dữ liệu ${key} không hợp lệ. Hãy sao lưu và kiểm tra mục này trong bộ nhớ trình duyệt.`); }
}

function writeJSON(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); }
  catch { throw new Error("Không thể lưu dữ liệu. Bộ nhớ có thể đã đầy hoặc trình duyệt đang chặn LocalStorage."); }
}

function readAccounts() {
  const accounts = readJSON(STORAGE.accounts, []);
  if (!Array.isArray(accounts) || accounts.some((account) => !account || typeof account.username !== "string" || !/^[a-f0-9]{64}$/.test(account.passwordHash))) {
    throw new Error("Danh sách tài khoản không hợp lệ. Mật khẩu phải được lưu dưới dạng SHA-256.");
  }
  return accounts.map((account) => ({ ...account, role: roleFor(account) }));
}

function readUserAccounts() {
  const accounts = readJSON(STORAGE.users, []);
  if (!Array.isArray(accounts) || accounts.some((account) => !account || typeof account.id !== "string" || typeof account.username !== "string" || typeof account.fullName !== "string" || typeof account.email !== "string" || !/^[a-f0-9]{64}$/.test(account.passwordHash))) {
    throw new Error("Dữ liệu tài khoản bạn đọc không hợp lệ. Hãy kiểm tra user_accounts trong bộ nhớ trình duyệt; dữ liệu Admin được lưu riêng.");
  }
  return accounts;
}

// NFC treats composed/decomposed Vietnamese accents as the same name.
// Extra spaces and letter case do not create separate login identities.
function cleanUsername(value) { return String(value ?? "").normalize("NFC").trim().replace(/\s+/gu, " "); }
function usernameKey(value) { return cleanUsername(value).toLocaleLowerCase("vi"); }
function validUsername(value) { return /^[\p{L}\p{M}\p{N} ._-]{2,32}$/u.test(value) && /[\p{L}\p{N}]/u.test(value); }

function isRootAccount(account) { return usernameKey(account?.username) === "admin"; }
function roleFor(account) {
  if (isRootAccount(account)) return "admin";
  // Preserve existing staff access. Unrecognized stored roles fail closed.
  return account.role === undefined ? "admin" : Object.hasOwn(ROLES, account.role) ? account.role : "user";
}
function accountRef(account) { return account.id || account.username; }
function workspaceAccess(account = state.user) { return Boolean(account && ["admin", "editor"].includes(account.role)); }
function canManageArticle(article, account = state.user) {
  if (!article || article.source === "api" || !workspaceAccess(account)) return false;
  if (account.role === "admin") return true;
  if (article.authorRef) return article.authorRef === accountRef(account);
  return article.author === account.username;
}

function restoreUserSession() {
  members.current = null;
  try {
    const session = JSON.parse(sessionStorage.getItem(STORAGE.userSession) || "null");
    if (session && typeof session.accountId === "string" && typeof session.username === "string") {
      members.current = members.accounts.find((account) => account.id === session.accountId && account.username === session.username) || null;
    }
    if (!members.current) sessionStorage.removeItem(STORAGE.userSession);
  } catch {
    try { sessionStorage.removeItem(STORAGE.userSession); } catch { /* No active reader session. */ }
  }
}

function updateUserUI() {
  const user = members.current;
  $("#user-login-open").hidden = Boolean(user);
  $("#user-account-menu").hidden = !user;
  $("#user-account-menu").open = false;
  $("#user-menu-name").textContent = user?.username || "Bạn đọc";
  $("#user-menu-fullname").textContent = user?.fullName || "";
  $("#user-menu-email").textContent = user?.email || "";
  $("#user-menu-avatar").textContent = (user?.fullName || user?.username || "B").trim().slice(0, 1).toLocaleUpperCase("vi");
}

function clearUserAuthForms() {
  for (const form of [$("#user-login-form"), $("#user-register-form")]) {
    form.reset();
    form.querySelectorAll("input").forEach((input) => {
      input.classList.remove("is-invalid");
      input.removeAttribute("aria-invalid");
      if (input.autocomplete.includes("password")) input.type = "password";
    });
    form.querySelectorAll("[data-toggle-password]").forEach((button) => {
      button.setAttribute("aria-pressed", "false");
      button.setAttribute("aria-label", "Hiện mật khẩu");
    });
  }
  feedback("#user-login-feedback");
  feedback("#user-register-feedback");
}

function renderUserAuth(mode) {
  const registering = mode === "register";
  clearUserAuthForms();
  $("#user-auth-title").textContent = registering ? "Bắt đầu một nhịp mới." : "Chào mừng trở lại.";
  $("#user-auth-description").textContent = registering ? "Tạo tài khoản bạn đọc và cùng khám phá thế giới với NHỊP." : "Đăng nhập vào tài khoản bạn đọc của bạn.";
  $("#user-login-form").hidden = registering;
  $("#user-register-form").hidden = !registering;
  for (const tab of [$("#user-login-tab"), $("#user-register-tab")]) {
    const active = tab.id === (registering ? "user-register-tab" : "user-login-tab");
    tab.classList.toggle("active", active);
    if (active) tab.setAttribute("aria-current", "page"); else tab.removeAttribute("aria-current");
  }
  $("#user-login-submit").disabled = !members.ready || members.busy;
  $("#user-register-submit").disabled = !members.ready || members.busy;
  feedback("#user-auth-unavailable", members.error);
  if (!registering && members.notice) {
    $("#user-login-identity").value = members.notice.username;
    feedback("#user-login-feedback", members.notice.message, "success");
    members.notice = null;
  }
  document.title = `${registering ? "Đăng ký" : "Đăng nhập"} bạn đọc — NHỊP.`;
  $("#user-auth-title").focus({ preventScroll: true });
}

function userFieldError(selector, message) {
  const error = new Error(message);
  error.field = selector;
  return error;
}

function showUserFormError(form, selector, error) {
  feedback(selector, error.message || "Chưa thể hoàn tất thao tác. Vui lòng thử lại.");
  if (error.field) {
    const input = form.querySelector(error.field);
    if (input) { input.classList.add("is-invalid"); input.setAttribute("aria-invalid", "true"); input.focus(); }
  }
}

function setUserAuthBusy(busy) {
  members.busy = busy;
  $("#user-login-submit").disabled = busy || !members.ready;
  $("#user-register-submit").disabled = busy || !members.ready;
  $("#user-login-form").setAttribute("aria-busy", String(busy));
  $("#user-register-form").setAttribute("aria-busy", String(busy));
}

async function registerUser(event) {
  event.preventDefault();
  if (members.busy) return;
  const form = $("#user-register-form");
  feedback("#user-register-feedback");
  try {
    if (!members.ready) throw new Error(members.error || "Chức năng đăng ký chưa sẵn sàng.");
    const fullName = $("#user-register-name").value.trim();
    const username = cleanUsername($("#user-register-username").value);
    const email = $("#user-register-email").value.trim().toLowerCase();
    const password = $("#user-register-password").value;
    const confirmation = $("#user-register-confirm").value;
    if (fullName.length < 2 || fullName.length > 80) throw userFieldError("#user-register-name", "Vui lòng nhập họ và tên từ 2 đến 80 ký tự.");
    if (!validUsername(username)) throw userFieldError("#user-register-username", USERNAME_HINT);
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw userFieldError("#user-register-email", "Vui lòng nhập địa chỉ email hợp lệ.");
    if (password.trim().length < 6 || password.length > 128) throw userFieldError("#user-register-password", "Mật khẩu cần từ 6 đến 128 ký tự và không chỉ gồm khoảng trắng.");
    if (password !== confirmation) throw userFieldError("#user-register-confirm", "Mật khẩu nhập lại chưa khớp.");
    const checkDuplicates = (accounts) => {
      if (accounts.some((account) => usernameKey(account.username) === usernameKey(username))) throw userFieldError("#user-register-username", "Tên này đã có người dùng. Bạn chọn tên khác nhé.");
      if (accounts.some((account) => account.email.toLowerCase() === email)) throw userFieldError("#user-register-email", "Email này đã được đăng ký. Bạn có thể dùng email để đăng nhập.");
    };
    checkDuplicates(readUserAccounts());
    setUserAuthBusy(true);
    const passwordHash = await hashPassword(password);
    const accounts = readUserAccounts();
    checkDuplicates(accounts);
    accounts.push({ id: makeId("user"), username, fullName, email, passwordHash, createdAt: new Date().toISOString() });
    writeJSON(STORAGE.users, accounts);
    members.accounts = accounts;
    // Registration never creates an admin account or an admin session.
    clearUserAuthForms();
    members.notice = { username, message: "Đăng ký thành công! Hãy đăng nhập để bắt đầu." };
    location.hash = "account/login";
    toast("Tài khoản bạn đọc đã được tạo thành công.");
  } catch (error) { showUserFormError(form, "#user-register-feedback", error); }
  finally { setUserAuthBusy(false); }
}

async function loginUser(event) {
  event.preventDefault();
  if (members.busy) return;
  const form = $("#user-login-form");
  feedback("#user-login-feedback");
  try {
    if (!members.ready) throw new Error(members.error || "Chức năng đăng nhập chưa sẵn sàng.");
    const identity = $("#user-login-identity").value.trim().toLowerCase();
    const password = $("#user-login-password").value;
    if (!identity) throw userFieldError("#user-login-identity", "Vui lòng nhập tên đăng nhập hoặc email.");
    if (!password) throw userFieldError("#user-login-password", "Vui lòng nhập mật khẩu.");
    setUserAuthBusy(true);
    const passwordHash = await hashPassword(password);
    members.accounts = readUserAccounts();
    const account = members.accounts.find((entry) => (usernameKey(entry.username) === usernameKey(identity) || entry.email.toLowerCase() === identity) && entry.passwordHash === passwordHash);
    if (!account) throw new Error("Tên đăng nhập, email hoặc mật khẩu chưa chính xác.");
    try { sessionStorage.setItem(STORAGE.userSession, JSON.stringify({ accountId: account.id, username: account.username, loggedInAt: new Date().toISOString() })); }
    catch { throw new Error("Không thể lưu phiên bạn đọc. Hãy cho phép SessionStorage trong trình duyệt."); }
    members.current = account;
    clearUserAuthForms();
    updateUserUI();
    location.hash = "home";
    toast(`Chào mừng ${account.fullName} đến với NHỊP.!`);
  } catch (error) { showUserFormError(form, "#user-login-feedback", error); }
  finally { setUserAuthBusy(false); }
}

function logoutUser() {
  // Keep any separately authenticated staff session intact.
  try { sessionStorage.removeItem(STORAGE.userSession); }
  catch { toast("Không thể xóa phiên bạn đọc. Hãy cho phép SessionStorage rồi thử lại.", true); return; }
  members.current = null;
  members.notice = null;
  clearUserAuthForms();
  updateUserUI();
  location.hash = "home";
  toast("Bạn đã đăng xuất tài khoản bạn đọc.");
}

function readArticles() {
  const articles = readJSON(STORAGE.articles, []);
  if (!Array.isArray(articles) || articles.some((article) => !article || typeof article.id !== "string" || typeof article.title !== "string" || typeof article.content !== "string" || !Object.hasOwn(CATEGORIES, article.category))) {
    throw new Error("Danh sách bài viết không hợp lệ. Hãy kiểm tra dữ liệu news_articles trong LocalStorage.");
  }
  return articles;
}

function getAPIKey() {
  try { return localStorage.getItem(STORAGE.apiKey) || ""; }
  catch { throw new Error("Không thể đọc API Key từ bộ nhớ trình duyệt."); }
}

function normalize(value) {
  return String(value || "").toLocaleLowerCase("vi").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d");
}

function dateValue(date) {
  const value = Date.parse(date);
  return Number.isFinite(value) ? value : 0;
}

function formatDate(date) {
  return dateValue(date) ? new Intl.DateTimeFormat("vi-VN", { day: "2-digit", month: "2-digit", year: "numeric", timeZone: "Asia/Ho_Chi_Minh" }).format(new Date(date)) : "Chưa rõ ngày";
}

function readTime(content) { return Math.max(1, Math.ceil(String(content || "").trim().split(/\s+/).length / 230)); }
function makeId(prefix) { return `${prefix}-${globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(36).slice(2)}`}`; }

function seedArticles() {
  const now = Date.now();
  return [
    {
      id: "seed-ai", title: "AI đang thay đổi cách chúng ta làm việc như thế nào?", category: "technology",
      image: "https://images.unsplash.com/photo-1497366754035-f200968a6e72?auto=format&fit=crop&w=1400&q=85",
      description: "Từ những công việc thường nhật đến ý tưởng sáng tạo, trí tuệ nhân tạo đang mở ra một chương mới cho môi trường làm việc hiện đại.",
      content: "Trí tuệ nhân tạo không còn là một khái niệm xa vời. Trong môi trường làm việc, các công cụ hỗ trợ viết, tìm kiếm và tổ chức thông tin đang giúp con người dành nhiều thời gian hơn cho những công việc cần suy nghĩ sâu.\n\nTừ công cụ đến người cộng sự\n\nMột bản nháp được tạo nhanh hơn, một cuộc họp được tóm tắt rõ ràng hơn hay một ý tưởng được thử nghiệm sớm hơn: giá trị của công nghệ thường bắt đầu từ những thay đổi nhỏ trong thói quen hằng ngày. Điều quan trọng là biết đặt câu hỏi, cung cấp bối cảnh và đánh giá kết quả bằng hiểu biết của chính mình.\n\nNhững kỹ năng vẫn cần con người\n\nTư duy phản biện, khả năng thấu hiểu và trách nhiệm với quyết định vẫn giữ vai trò trung tâm. Người dùng cần kiểm tra thông tin, bảo vệ dữ liệu riêng tư và hiểu giới hạn của công cụ trước khi áp dụng vào công việc.\n\nBắt đầu từ một việc nhỏ\n\nThay vì thay đổi mọi quy trình cùng lúc, hãy chọn một công việc lặp lại, thử công cụ phù hợp và quan sát kết quả. Công nghệ có ý nghĩa khi giúp chúng ta làm việc rõ ràng hơn, sáng tạo hơn và có thêm thời gian cho những điều quan trọng.\n\nBài viết mẫu của tòa soạn NHỊP., được tạo để giới thiệu giao diện và chức năng đọc báo.",
      publishedAt: new Date(now).toISOString(), author: "Tòa soạn NHỊP.", source: "local", isSample: true
    },
    {
      id: "seed-green", title: "Không gian xanh: khi nhịp sống đô thị tìm lại sự cân bằng", category: "business",
      image: "https://images.unsplash.com/photo-1517248135467-4c7edcad34c4?auto=format&fit=crop&w=900&q=85",
      description: "Những quán cà phê, văn phòng và không gian cộng đồng đang mang thiên nhiên trở lại gần hơn với cuộc sống thành thị.",
      content: "Giữa những ngày bận rộn, một khoảng xanh nhỏ có thể thay đổi cảm nhận về không gian sống. Ánh sáng tự nhiên, vật liệu gần gũi và những góc cây yên tĩnh đang trở thành nguồn cảm hứng cho nhiều mô hình kinh doanh đô thị.\n\nTrải nghiệm trở thành điểm chạm\n\nMột quán cà phê không chỉ phục vụ đồ uống. Đó còn là nơi gặp gỡ, làm việc và tìm lại cảm hứng. Khi thiết kế quan tâm đến trải nghiệm của con người, từng chi tiết nhỏ đều góp phần tạo nên lý do để khách hàng quay lại.\n\nKinh doanh với tầm nhìn dài hạn\n\nKhông gian xanh cần được nuôi dưỡng bằng những lựa chọn thực tế: cây phù hợp với khí hậu, ánh sáng vừa đủ, khả năng thông gió và quy trình chăm sóc dễ duy trì. Đó là sự kết hợp giữa thiết kế, vận hành và cách một thương hiệu kể câu chuyện của mình.\n\nTìm sự cân bằng trong điều gần gũi\n\nKhông nhất thiết phải bắt đầu bằng một dự án lớn. Một góc đọc sách cạnh cửa sổ, vài chậu cây trên bàn hay một khoảng sân thoáng cũng có thể tạo nên sự khác biệt. Những thay đổi bền bỉ thường bắt đầu từ việc quan tâm hơn đến không gian mỗi ngày.\n\nBài viết mẫu của tòa soạn NHỊP., được tạo để giới thiệu giao diện và chức năng đọc báo.",
      publishedAt: new Date(now - 3600000).toISOString(), author: "Tòa soạn NHỊP.", source: "local", isSample: true
    }
  ];
}

function feedback(id, message = "", kind = "error") {
  const element = $(id);
  element.textContent = message;
  element.className = `form-feedback${kind === "error" ? "" : ` ${kind}`}`;
  element.hidden = !message;
}

function toast(message, error = false) {
  clearTimeout(toastTimeout);
  $("#toast-region").innerHTML = `<div class="app-toast${error ? " error" : ""}">${icon(error ? "close" : "check")}<span>${escapeHTML(message)}</span></div>`;
  toastTimeout = setTimeout(() => { $("#toast-region").replaceChildren(); }, 4500);
}

function globalError(message) {
  $("#global-alert").textContent = message;
  $("#global-alert").hidden = false;
}

function showDialog(id) {
  const dialog = $(id);
  if (!dialog.open) dialog.showModal();
  document.body.classList.add("dialog-open");
}

function closeDialog(id) {
  $(id).close();
  if (!document.querySelector("dialog[open]")) document.body.classList.remove("dialog-open");
}

function restoreSession() {
  try {
    const session = JSON.parse(sessionStorage.getItem(STORAGE.session) || "null");
    state.user = session && typeof session.username === "string" ? state.accounts.find((account) => account.username === session.username && (!session.accountId || account.id === session.accountId)) || null : null;
    if (!state.user) sessionStorage.removeItem(STORAGE.session);
  } catch { state.user = null; }
}

function requireWorkspace() {
  state.accounts = readAccounts();
  restoreSession();
  if (!state.authReady || !state.user) {
    updateAuthUI();
    location.hash = "home";
    throw new Error("Phiên đăng nhập đã kết thúc. Vui lòng đăng nhập lại.");
  }
  if (!workspaceAccess()) throw new Error("Tài khoản User chỉ có quyền đọc báo, không có quyền truy cập trang quản trị.");
  return state.user;
}

function requireAdmin() {
  const account = requireWorkspace();
  if (account.role !== "admin") throw new Error("Chỉ Admin mới được quản lý tài khoản, thay đổi vai trò và cấu hình API.");
  return account;
}

function updateAuthUI() {
  const signedIn = Boolean(state.user);
  $("#login-open").hidden = signedIn;
  $("#login-open").disabled = !state.authReady;
  $("#admin-open").hidden = !workspaceAccess();
  $("#admin-open span").textContent = state.user?.role === "editor" ? "Vào trang biên tập" : "Vào trang Admin";
  $("#reader-logout").hidden = !signedIn;
  if (signedIn) {
    $("#sidebar-username").textContent = state.user.username;
    $("#admin-avatar").textContent = state.user.username.slice(0, 1).toUpperCase();
    $("#sidebar-role").textContent = ROLES[state.user.role].label;
  }
  document.querySelectorAll('[data-admin-tab="accounts"], [data-admin-tab="api"]').forEach((button) => { button.hidden = state.user?.role !== "admin"; });
  if (state.user?.role !== "admin") $("#api-key").value = "";
}

function logout() {
  try { sessionStorage.removeItem(STORAGE.session); }
  catch { /* In-memory logout still takes effect if storage becomes unavailable. */ }
  state.user = null;
  $("#login-form").reset();
  $("#account-form").reset();
  $("#article-form").reset();
  $("#api-key").value = "";
  $("#accounts-table-body").replaceChildren();
  editingArticleId = null;
  document.querySelectorAll("dialog[open]").forEach((dialog) => dialog.close());
  document.body.classList.remove("dialog-open");
  updateAuthUI();
  location.hash = "home";
  route();
  toast("Bạn đã đăng xuất.");
}

function route() {
  if (!state.initialized) return;
  if (location.hash.startsWith("#article/")) {
    const path = location.hash.slice("#article/".length);
    const local = path.startsWith("local/");
    let article = null;
    let url = "";
    try {
      if (local) article = state.articles.find((entry) => entry.id === decodeURIComponent(path.slice("local/".length)) && entry.source !== "api");
      else {
        url = safeURL(decodeURIComponent(path));
        article = knownRemoteArticles().find((entry) => entry.url === url);
      }
    } catch { /* Show a readable missing-article page. */ }
    showArticlePage(article, { local, url });
    return;
  }
  const leavingArticlePage = !$("#news-article-view").hidden;
  $("#news-article-view").hidden = true;
  if (leavingArticlePage) { cancelReaderTranslation(); reader.article = null; }
  const wantsUserAuth = /^#account\/(login|register)$/.test(location.hash);
  if (wantsUserAuth) {
    if (members.current) {
      history.replaceState(null, "", "#home");
      route();
      return;
    }
    $("#reader-view").hidden = true;
    $("#admin-view").hidden = true;
    $("#user-auth-view").hidden = false;
    $(".skip-link").setAttribute("href", "#user-auth-main");
    $("#navbar-content").classList.remove("show");
    $("#menu-toggle").setAttribute("aria-expanded", "false");
    renderUserAuth(location.hash.split("/")[1]);
    window.scrollTo(0, 0);
    return;
  }
  if (!$("#user-auth-view").hidden) clearUserAuthForms();
  $("#user-auth-view").hidden = true;
  const wantsAdmin = location.hash.startsWith("#admin");
  $(".skip-link").setAttribute("href", wantsAdmin ? "#admin-main" : "#main-content");
  if (wantsAdmin) {
    try { requireWorkspace(); }
    catch {
      $("#reader-view").hidden = false;
      $("#admin-view").hidden = true;
      $(".skip-link").setAttribute("href", "#main-content");
      if (state.user) { history.replaceState(null, "", "#home"); toast("Tài khoản User chỉ có quyền đọc báo.", true); }
      else if (state.authReady) showLogin();
      return;
    }
  }
  $("#reader-view").hidden = wantsAdmin;
  $("#admin-view").hidden = !wantsAdmin;
  document.title = wantsAdmin ? "Quản trị — NHỊP. Editorial Studio" : "NHỊP. — Bắt nhịp thế giới";
  if (wantsAdmin) {
    let requested = location.hash.split("/")[1];
    if (["accounts", "api"].includes(requested) && state.user.role !== "admin") {
      requested = "articles";
      history.replaceState(null, "", "#admin/articles");
      toast("Editor chỉ được quản lý bài viết của mình và tùy chỉnh giao diện.", true);
    }
    selectAdminTab(["articles", "accounts", "api", "appearance"].includes(requested) ? requested : "articles");
    renderAdmin();
    if (state.adminTab === "articles") fetchNews().catch((error) => toast(error.message, true));
  } else {
    renderArticles();
    fetchNews().catch((error) => toast(error.message, true));
  }
  $("#navbar-content").classList.remove("show");
  $("#menu-toggle").setAttribute("aria-expanded", "false");
  if (leavingArticlePage && !wantsAdmin) {
    requestAnimationFrame(() => {
      if (reader.returnToCategory) $(".news-section").scrollIntoView({ block: "start" });
      else window.scrollTo(0, reader.returnScroll);
      reader.returnToCategory = false;
    });
  } else window.scrollTo(0, 0);
}

function showLogin() {
  if (!state.authReady) { toast("Chức năng đăng nhập chưa sẵn sàng. Hãy kiểm tra thông báo phía trên.", true); return; }
  $("#login-form").reset();
  feedback("#login-feedback");
  $("#login-password").type = "password";
  $("[data-toggle-password='login-password']").setAttribute("aria-pressed", "false");
  $("[data-toggle-password='login-password']").setAttribute("aria-label", "Hiện mật khẩu");
  showDialog("#login-dialog");
}

function articleText(article) {
  const translated = state.translationEnabled && article.source === "api" ? newsTranslation.cachedArticle(article) : null;
  return translated ? { title: newsText(translated.title), description: newsText(translated.description) } : article;
}

function translationCandidates() {
  return state.source === "local" ? [] : state.remoteArticles
    .filter((article) => state.category === "all" || article.category === state.category)
    .sort((a, b) => (state.sort === "oldest" ? 1 : -1) * (dateValue(a.publishedAt) - dateValue(b.publishedAt)));
}

function updateTranslationUI() {
  const button = $("#translate-news");
  button.textContent = state.translationEnabled ? "Xem bản gốc" : "Dịch sang tiếng Việt";
  button.setAttribute("aria-pressed", String(state.translationEnabled));
  button.disabled = !state.translationEnabled && !translationCandidates().length;
  $("#translation-note").hidden = !state.translationEnabled;
  $("#retry-translation").hidden = !state.translationError;
  const candidates = translationCandidates();
  const done = candidates.filter((article) => newsTranslation.cachedArticle(article)).length;
  const progress = state.translationBusy ? `Đang dịch sang tiếng Việt (${done}/${candidates.length})… Lần đầu có thể cần tải bộ dịch. ` : "";
  $("#translation-status").textContent = state.translationError
    ? `${state.translationError} Các tin chưa dịch vẫn hiển thị bản gốc.`
    : `${progress}Bản dịch tự động của tiêu đề và mô tả. “Đọc tiếp” mở trang đọc tin; bài đầy đủ có tại báo nguồn.`;
}

async function translateNews() {
  const context = `${state.translationEnabled}/${state.source}/${state.category}`;
  if (state.translationController && context !== state.translationContext) {
    state.translationController.abort();
    state.translationController = null;
    state.translationBusy = false;
    updateTranslationUI();
  }
  if (!state.translationEnabled || state.translationBusy || state.translationError || !translationCandidates().length) return;
  if (translationCandidates().every((article) => newsTranslation.cachedArticle(article))) return;
  const controller = new AbortController();
  state.translationController = controller;
  state.translationContext = context;
  state.translationBusy = true;
  updateTranslationUI();
  try {
    // Translate one card at a time, keeping news loading and reading responsive.
    let next;
    while (!controller.signal.aborted && (next = translationCandidates().find((article) => !newsTranslation.cachedArticle(article)))) {
      await newsTranslation.article(next, controller.signal);
      if (controller.signal.aborted) return;
      renderArticles();
    }
  } catch (error) {
    if (!controller.signal.aborted) state.translationError = error.quota ? error.message : "Chưa dịch được tin do kết nối hoặc bộ dịch chưa sẵn sàng. Hãy thử dịch lại.";
  } finally {
    if (state.translationController === controller) {
      state.translationController = null;
      state.translationBusy = false;
      updateTranslationUI();
    }
  }
}

function enableTranslation() {
  state.translationError = "";
  // Preserve the click's user activation for Chrome's initial model download.
  newsTranslation.prepare(true);
  state.translationEnabled = true;
  try { localStorage.setItem(STORAGE.translation, "true"); } catch { /* Optional preference. */ }
  renderArticles();
}

function filteredArticles() {
  const direction = state.sort === "oldest" ? 1 : -1;
  const matches = (article) => (state.category === "all" || article.category === state.category)
    && (!state.query || normalize(`${article.title} ${article.description} ${article.content || ""} ${articleText(article).title} ${articleText(article).description}`).includes(state.query));
  const byDate = (a, b) => direction * (dateValue(a.publishedAt) - dateValue(b.publishedAt));
  const local = state.source === "api" ? [] : state.articles.filter(matches).sort(byDate);
  const remote = state.source === "local" ? [] : state.remoteArticles.filter(matches).sort(byDate);
  // Preserve local editorial priority even when choosing oldest-first ordering.
  return [...local, ...remote];
}

function articleCard(article, index, total) {
  const isLocal = article.source !== "api";
  const id = escapeHTML(article.id);
  const displayed = articleText(article);
  const translated = displayed !== article;
  const title = escapeHTML(displayed.title);
  const image = escapeHTML(safeURL(article.image) || FALLBACK_IMAGE);
  const author = escapeHTML(article.author || "Tòa soạn NHỊP.");
  const featured = index === 0;
  const column = total === 1 ? "col-12 featured-col" : featured ? "col-12 col-lg-8 featured-col" : index === 1 ? "col-12 col-lg-4 secondary-col" : "col-12 col-md-6 col-lg-4";
  const href = escapeHTML(articleHref(article));
  const titleLink = `<a href="${href}" data-read-article="${id}">${title}</a>`;
  const readLink = `<a class="read-link" href="${href}" data-read-article="${id}" aria-label="Đọc tiếp: ${title}">Đọc tiếp ${icon("arrow")}</a>`;
  return `<div class="${column}"><article class="card news-card"><div class="card-image-wrap"><img src="${image}" alt="${title}" ${index < 2 ? 'fetchpriority="high"' : 'loading="lazy"'} referrerpolicy="no-referrer"><span class="card-image-tag">${icon(isLocal ? "file" : "globe")}${isLocal ? (article.isSample ? "Góc nhìn NHỊP. · Bài mẫu" : "Góc nhìn NHỊP.") : escapeHTML(article.sourceName || "NewsAPI")}</span></div><div class="card-body"><div class="card-category-row"><span class="badge category-badge category-${escapeHTML(article.category)}">${escapeHTML(CATEGORIES[article.category] || "Tổng hợp")}</span><span class="card-read-time">${icon("clock")}${isLocal ? `${readTime(article.content)} phút đọc` : translated ? "Tin quốc tế · Dịch tự động" : "Tin quốc tế"}</span></div><h3 class="card-title" lang="${isLocal || translated ? "vi" : "en"}">${titleLink}</h3><p class="card-description" lang="${isLocal || translated ? "vi" : "en"}">${escapeHTML(displayed.description || "Khám phá câu chuyện đầy đủ từ nguồn tin.")}</p><div class="card-footer-row"><div class="card-byline"><span class="author-dot" aria-hidden="true">${isLocal ? "n" : "↗"}</span><div class="byline-text"><strong>${author}</strong><time datetime="${escapeHTML(article.publishedAt || "")}">${formatDate(article.publishedAt)}</time></div></div>${readLink}</div></div></article></div>`;
}

function renderArticles() {
  const articles = filteredArticles();
  $("#articles-grid").innerHTML = articles.map((article, index) => articleCard(article, index, articles.length)).join("");
  $("#article-count").textContent = String(articles.length);
  $("#news-heading").textContent = state.category === "all" ? "Dòng tin mới nhất" : `Nhịp ${CATEGORIES[state.category].toLocaleLowerCase("vi")}`;
  $("#feed-description").textContent = state.query ? `Kết quả tìm kiếm cho “${$("#article-search").value.trim()}”` : "Chọn lọc mỗi ngày, dành cho bạn.";
  $("#empty-state").hidden = articles.length > 0 || state.loading;
  $("#empty-description").textContent = state.source === "api" && !state.remoteArticles.length ? "Nguồn NewsAPI hiện chưa có tin. Hãy thử nguồn khác hoặc quay lại sau." : "Hãy thử từ khóa khác hoặc khám phá một danh mục mới.";
  $("#feed-end").hidden = articles.length === 0;
  document.querySelectorAll(".category-nav [data-category]").forEach((button) => {
    const active = button.dataset.category === state.category;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  updateTranslationUI();
  queueMicrotask(translateNews);
}

function newsText(value, multiline = false) {
  let text = String(value ?? "");
  const ignored = new Set(["script", "style", "iframe", "object", "embed", "noscript", "svg", "math", "template"]);
  const blocks = new Set(["p", "div", "section", "article", "header", "footer", "blockquote", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "dl", "dt", "dd", "pre", "tr", "hr"]);
  function read(node) {
    if (node.nodeType === Node.TEXT_NODE) return node.textContent;
    if (node.nodeType !== Node.ELEMENT_NODE && node.nodeType !== Node.DOCUMENT_FRAGMENT_NODE) return "";
    const tag = node.localName;
    if (ignored.has(tag)) return "";
    if (tag === "br") return "\n";
    const content = Array.from(node.childNodes, read).join("");
    if (tag === "li") return content.trim() ? `\n• ${content.trim()}\n` : "";
    if (tag === "td" || tag === "th") return `${content}\t`;
    return blocks.has(tag) ? `\n${content}\n` : content;
  }
  // Template contents stay inert: source markup is never inserted into the page.
  // Additional passes handle encoded tags/entities from feeds and old translations.
  for (let pass = 0; pass < 3 && /[<&]/.test(text); pass++) {
    const template = document.createElement("template");
    template.innerHTML = text;
    const plain = read(template.content);
    if (plain === text) break;
    text = plain;
  }
  text = text.replace(/\r\n?/g, "\n").replace(/\u00a0/g, " ").replace(/[\t\f\v ]+/g, " ");
  return (multiline ? text.replace(/ *\n */g, "\n").replace(/\n{3,}/g, "\n\n") : text.replace(/\s+/g, " ")).trim();
}

function newsExcerpt(value) {
  return newsText(value, true).replace(/\s*\[\+\d+\s+chars?\]\s*$/i, "").replace(/^\[Removed\]$/i, "").trim();
}

function articleHref(article) {
  if (article?.source !== "api" && article?.id) return `#article/local/${encodeURIComponent(article.id)}`;
  const url = safeURL(article?.url);
  return url ? `#article/${encodeURIComponent(url)}` : "#home";
}

function normalizedRemoteSnapshot(article) {
  if (!article || article.source !== "api" || !safeURL(article.url) || !newsText(article.title)) return null;
  const category = Object.hasOwn(CATEGORIES, article.category) ? article.category : "general";
  const url = safeURL(article.url);
  if (url.length > 8192) return null;
  return {
    id: `api-${category}-${url}`, source: "api", category, url,
    title: newsText(article.title).slice(0, 600), description: newsText(article.description).slice(0, 2500),
    content: newsExcerpt(article.content).slice(0, 6000), image: safeURL(article.image).slice(0, 2048),
    sourceName: newsText(article.sourceName || "NewsAPI").slice(0, 160),
    author: newsText(article.author || "").slice(0, 240), publishedAt: String(article.publishedAt || "").slice(0, 64)
  };
}

function readRemoteSnapshots() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE.readerCache) || "[]");
    return Array.isArray(saved) ? saved.slice(0, 80).map(normalizedRemoteSnapshot).filter(Boolean) : [];
  } catch { return []; }
}

function rememberRemoteArticles(articles) {
  try {
    const current = reader.article?.source === "api" ? [reader.article] : [];
    const unique = new Map();
    for (const candidate of [...current, ...articles, ...readRemoteSnapshots()]) {
      const article = normalizedRemoteSnapshot(candidate);
      if (article && !unique.has(article.url)) unique.set(article.url, article);
    }
    // Cache article metadata only, never the API key or credentials. A bounded
    // cache lets reloads and new tabs restore previously received API stories.
    localStorage.setItem(STORAGE.readerCache, JSON.stringify([...unique.values()].slice(0, 80)));
  } catch { /* Reading remains available from memory if browser storage is full. */ }
}

function knownRemoteArticles() {
  const unique = new Map();
  for (const article of [...state.remoteArticles, ...readRemoteSnapshots()]) if (!unique.has(article.url)) unique.set(article.url, article);
  return [...unique.values()];
}

function showArticlePage(article, { local = false, url = "" } = {}) {
  const continuing = !$("#news-article-view").hidden && reader.article?.source === "api" && article?.source === "api";
  cancelReaderTranslation();
  document.querySelectorAll("dialog[open]").forEach((dialog) => dialog.close());
  document.body.classList.remove("dialog-open");
  $("#reader-view").hidden = true;
  $("#admin-view").hidden = true;
  $("#user-auth-view").hidden = true;
  $("#news-article-view").hidden = false;
  $(".skip-link").setAttribute("href", "#news-article-main");
  const origin = $("#newspaper-origin-link");
  origin.hidden = local || !url;
  if (!local && url) origin.href = url; else origin.removeAttribute("href");
  if (!article) {
    reader.article = null;
    document.title = "Bài viết chưa sẵn sàng — NHỊP.";
    document.querySelectorAll(".newspaper-nav [aria-current]").forEach((link) => link.removeAttribute("aria-current"));
    $("#news-article-content").innerHTML = `<section class="newspaper-missing"><p class="newspaper-kicker">NHỊP. · ${local ? "GÓC NHÌN TỪ TÒA SOẠN" : "TIN QUỐC TẾ"}</p><h1 id="news-article-title" tabindex="-1">Bài viết chưa sẵn sàng.</h1><p>${local ? "Bài viết không còn tồn tại hoặc chưa được lưu trên trình duyệt này. Bạn có thể khám phá các bài viết khác trên trang chủ." : `Thông tin của bài viết chưa có trong bộ nhớ trình duyệt này. Bạn có thể chọn một tin trên trang chủ${url ? " hoặc mở Báo gốc ở đầu trang" : ""}.`}</p><a class="btn btn-primary" href="#home">Về trang tin</a></section>`;
  } else {
    reader.article = article;
    if (!continuing) reader.language = !local && state.translationEnabled ? "vi" : "original";
    reader.error = "";
    if (!local) rememberRemoteArticles([article]);
    renderArticlePage();
    if (!local && reader.language === "vi") translateReader();
  }
  window.scrollTo(0, 0);
  requestAnimationFrame(() => $("#news-article-title")?.focus({ preventScroll: true }));
}

function cancelReaderTranslation() {
  reader.controller?.abort();
  reader.controller = null;
  reader.busy = false;
}

function renderArticlePage() {
  const article = reader.article;
  if (!article || $("#news-article-view").hidden) return;
  const isLocal = article.source !== "api";
  const translated = !isLocal && reader.language === "vi" ? newsTranslation.cachedArticle(article) : null;
  const displayed = translated ? { title: newsText(translated.title), description: newsText(translated.description) } : article;
  const excerpt = isLocal ? "" : newsExcerpt(article.content);
  const translatedExcerpt = !isLocal && reader.language === "vi" ? newsExcerpt(newsTranslation.cachedText(excerpt)) : "";
  const source = isLocal ? article.author || "Tòa soạn NHỊP." : article.sourceName || "NewsAPI";
  const url = isLocal ? "" : safeURL(article.url);
  const language = isLocal || translated ? "vi" : "en";
  const related = (isLocal ? state.articles.filter((entry) => entry.source !== "api" && entry.id !== article.id) : knownRemoteArticles().filter((entry) => entry.url !== article.url))
    .sort((a, b) => Number(b.category === article.category) - Number(a.category === article.category) || dateValue(b.publishedAt) - dateValue(a.publishedAt)).slice(0, 3);
  const description = displayed.description || (isLocal ? "" : "Báo nguồn chưa cung cấp phần mô tả cho tin này.");
  const published = dateValue(article.publishedAt) ? new Intl.DateTimeFormat("vi-VN", { dateStyle: "long", timeStyle: "short", timeZone: "Asia/Ho_Chi_Minh" }).format(new Date(article.publishedAt)) : "Chưa rõ ngày đăng";
  // Editorial posts are plain text: retain the complete content and escape any
  // markup. API excerpts keep their existing sanitization and length markers.
  const bodyText = isLocal ? article.content.replace(/\r\n?/g, "\n") : translatedExcerpt || excerpt;
  const paragraphs = bodyText && (isLocal || bodyText !== article.description) ? bodyText.split(/\n[ \t]*\n/).filter((paragraph) => paragraph.trim()).map((paragraph) => `<p>${escapeHTML(paragraph).replace(/\n/g, "<br>")}</p>`).join("") : "";
  $("#news-article-view").dataset.textSize = reader.fontSize;
  document.title = `${displayed.title} — NHỊP.`;
  document.querySelectorAll(".newspaper-nav [data-category]").forEach((link) => {
    const active = link.dataset.category === (article.category === "general" ? "all" : article.category);
    if (active) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  });
  $("#news-article-content").innerHTML = `
    <article class="newspaper-story">
      <header class="newspaper-story-header newspaper-column">
        <p class="newspaper-kicker">${icon(isLocal ? "file" : "globe")} ${escapeHTML(CATEGORIES[article.category] || "Tổng hợp")} <span>${isLocal ? "GÓC NHÌN TỪ TÒA SOẠN" : "TIN QUỐC TẾ"}</span></p>
        <h1 id="news-article-title" tabindex="-1" lang="${language}">${escapeHTML(displayed.title)}</h1>
        ${description ? `<p class="newspaper-deck" lang="${displayed.description ? language : "vi"}">${escapeHTML(description)}</p>` : ""}
        <div class="newspaper-byline"><strong>${isLocal ? "" : "Theo "}${escapeHTML(source)}</strong>${isLocal ? `<span>${readTime(article.content)} phút đọc</span>${article.isSample ? "<span>Bài viết mẫu</span>" : ""}` : article.author && article.author !== source ? `<span>${escapeHTML(article.author)}</span>` : ""}</div>
        <time class="newspaper-date" datetime="${escapeHTML(article.publishedAt)}">${escapeHTML(published)}</time>
        <div class="newspaper-actions">${isLocal ? "" : `<button type="button" class="newspaper-action" data-reader-translate aria-pressed="${reader.language === "vi"}">${icon("globe")}<span>${reader.language === "vi" ? "Xem bản gốc" : "Dịch tiếng Việt"}</span></button>`}<button type="button" class="newspaper-action" data-copy-article>${icon("copy")}<span>Sao chép liên kết</span></button><div class="newspaper-font-controls" role="group" aria-label="Cỡ chữ bài viết">${[["small", "nhỏ"], ["normal", "vừa"], ["large", "lớn"]].map(([size, label]) => `<button type="button" data-reader-size="${size}" aria-label="Cỡ chữ ${label}" aria-pressed="${reader.fontSize === size}">A</button>`).join("")}</div></div>
        <div class="newspaper-translation-status" role="status" ${reader.busy || reader.error ? "" : "hidden"}>${reader.busy ? "Đang dịch bài sang tiếng Việt…" : escapeHTML(reader.error)}${reader.error ? '<button type="button" class="translation-button" data-reader-retry>Thử dịch lại</button>' : ""}</div>
      </header>
      <figure class="newspaper-figure newspaper-column"><img src="${escapeHTML(safeURL(article.image) || FALLBACK_IMAGE)}" alt="${escapeHTML(displayed.title)}" referrerpolicy="no-referrer"><figcaption>${isLocal ? "Hình minh họa cho bài viết." : safeURL(article.image) ? `Hình ảnh từ nguồn tin ${escapeHTML(source)}.` : "Hình minh họa cho bản tin."}</figcaption></figure>
      <div class="newspaper-copy newspaper-column"><div class="newspaper-excerpt" lang="${isLocal || translatedExcerpt ? "vi" : "en"}">${paragraphs}</div>${isLocal ? '<p class="newspaper-end">NHỊP. — Bắt nhịp thế giới</p>' : `<p class="newspaper-source-note">Phần giới thiệu và trích đoạn được cung cấp qua NewsAPI.${url ? ` Nguồn: <a href="${escapeHTML(url)}" target="_blank" rel="noopener noreferrer">${escapeHTML(source)}</a>.` : ""}${translated || translatedExcerpt ? " Bản dịch tự động có thể chưa phản ánh đầy đủ sắc thái của bản gốc." : ""}</p>`}</div>
    </article>
    ${related.length ? `<section class="newspaper-related newspaper-column" aria-labelledby="newspaper-related-title"><h2 id="newspaper-related-title">Tiếp tục bắt nhịp</h2><div class="newspaper-related-grid">${related.map((entry) => `<a class="newspaper-related-card" href="${escapeHTML(articleHref(entry))}" data-read-article="${escapeHTML(entry.id)}"><span>${escapeHTML(CATEGORIES[entry.category])}</span><h3>${escapeHTML(articleText(entry).title)}</h3><small>${escapeHTML(isLocal ? entry.author || "Tòa soạn NHỊP." : entry.sourceName || "NewsAPI")}</small></a>`).join("")}</div></section>` : ""}`;
}

async function translateReader() {
  const article = reader.article;
  if (!article || article.source !== "api") return;
  newsTranslation.prepare(true);
  cancelReaderTranslation();
  const controller = new AbortController();
  reader.controller = controller;
  reader.language = "vi";
  reader.error = "";
  reader.busy = true;
  renderArticlePage();
  try {
    await newsTranslation.article(article, controller.signal);
    renderArticlePage();
    await newsTranslation.text(newsExcerpt(article.content), controller.signal);
  } catch (error) {
    if (!controller.signal.aborted) reader.error = error.quota ? error.message : "Chưa dịch được toàn bộ phần giới thiệu. Phần chưa dịch vẫn hiển thị bản gốc.";
  } finally {
    if (reader.controller === controller) {
      reader.controller = null;
      reader.busy = false;
      renderArticlePage();
      renderArticles();
    }
  }
}

async function copyArticleLink() {
  if (!reader.article) return;
  const url = new URL(articleHref(reader.article), location.href).href;
  try { await navigator.clipboard.writeText(url); toast("Đã sao chép liên kết bài viết."); }
  catch { toast("Chưa sao chép được liên kết. Bạn có thể sao chép địa chỉ trên thanh trình duyệt.", true); }
}

function openArticle(id, { preview = false } = {}) {
  const article = [...state.articles, ...state.remoteArticles, ...readRemoteSnapshots()].find((entry) => entry.id === id);
  if (!article) { toast("Bài viết này không còn tồn tại.", true); return; }
  if (!preview || article.source === "api") {
    if ($("#news-article-view").hidden) reader.returnScroll = window.scrollY;
    if (article.source === "api") {
      rememberRemoteArticles([article]);
      if (state.translationEnabled || reader.language === "vi") newsTranslation.prepare(true);
    }
    const href = articleHref(article);
    if (location.hash === href) route(); else location.hash = href;
    return;
  }
  // Admin previews stay in a dialog so the article list remains in place.
  $("#article-dialog").classList.remove("remote-article-dialog");
  $("#reader-section-label").textContent = "GÓC NHÌN TỪ TÒA SOẠN";
  $("#article-detail").innerHTML = `<div class="detail-header"><span class="category-badge category-${escapeHTML(article.category)}">${escapeHTML(CATEGORIES[article.category])}</span><h2 id="article-dialog-title">${escapeHTML(article.title)}</h2><div class="detail-meta"><span>${escapeHTML(article.author || "Tòa soạn NHỊP.")}</span><span>·</span><time datetime="${escapeHTML(article.publishedAt)}">${formatDate(article.publishedAt)}</time><span>·</span><span>${readTime(article.content)} phút đọc</span>${article.isSample ? "<span>· Bài viết mẫu</span>" : ""}</div></div><img class="detail-image" src="${escapeHTML(safeURL(article.image) || FALLBACK_IMAGE)}" alt="${escapeHTML(article.title)}" referrerpolicy="no-referrer"><div class="detail-content"><p class="detail-description">${escapeHTML(article.description)}</p><div class="detail-text"></div><div class="detail-end">NHỊP. — Bắt nhịp thế giới</div></div>`;
  $("#article-detail .detail-text").textContent = article.content;
  showDialog("#article-dialog");
  $("#article-dialog").scrollTop = 0;
}

function selectCategory(category, { scrollToNews = false, scrollToTop = false } = {}) {
  if (category !== "all" && !Object.hasOwn(CATEGORIES, category)) return;
  if (!$("#news-article-view").hidden) {
    reader.returnToCategory = !scrollToTop;
    if (scrollToTop) reader.returnScroll = 0;
  }
  state.category = category;
  renderArticles();
  fetchNews().catch((error) => toast(error.message, true));
  $("#navbar-content").classList.remove("show");
  $("#menu-toggle").setAttribute("aria-expanded", "false");
  if (scrollToTop) window.scrollTo({ top: 0, behavior: "instant" });
  else if (scrollToNews) $(".news-section").scrollIntoView({ behavior: "smooth", block: "start" });
}

function setLoading(loading) {
  state.loading = loading;
  $("#news-loading").hidden = !loading;
  $("#articles-grid").setAttribute("aria-busy", String(loading));
  $("#refresh-news").classList.toggle("is-refreshing", loading);
  $("#refresh-news").disabled = loading;
  if (state.user && !$("#admin-view").hidden) { renderAdminArticles(); updateStats(); }
}

function setAPINotice(message = "") {
  apiNotice = message;
  $("#api-notice").textContent = message;
  $("#api-notice").hidden = !message;
  if (state.user) renderAdminNewsStatus();
}

function apiEnvironment() {
  if (location.protocol === "file:") return "file";
  if (!["http:", "https:"].includes(location.protocol)) return "unsupported";
  if (location.hostname === "localhost") return "localhost";
  if (["127.0.0.1", "[::1]"].includes(location.hostname)) return "loopback";
  return "hosted";
}

function updateAPIEnvironment() {
  const element = $("#api-environment-note");
  if (!element) return;
  const environment = apiEnvironment();
  if (environment === "loopback") {
    // Open the same development server using NewsAPI's documented hostname.
    // Do not redirect automatically: LocalStorage belongs to each origin.
    const localhostURL = new URL(location.href);
    localhostURL.hostname = "localhost";
    localhostURL.hash = "admin/api";
    element.innerHTML = `Bạn đang mở trang tại <strong>${escapeHTML(location.origin)}</strong>. Nếu NewsAPI từ chối kết nối, hãy thử địa chỉ localhost cùng cổng. <a href="${escapeHTML(localhostURL.href)}" target="_blank" rel="noopener noreferrer">Mở bằng localhost ↗</a><br>Hai địa chỉ có bộ nhớ riêng. Khi đổi địa chỉ, cần đăng nhập và nhập lại API Key; dữ liệu ở địa chỉ cũ vẫn được giữ nguyên.`;
  } else if (environment === "file" || environment === "unsupported") {
    element.textContent = "Trang đang được mở trực tiếp từ tệp hoặc bằng giao thức không hỗ trợ. Hãy chạy Live Server, sau đó mở http://localhost:5500/index.html và nhập lại API Key. NewsAPI Developer không hỗ trợ trang file://.";
  } else if (environment === "localhost") {
    element.textContent = `Đang chạy trên ${location.origin}, phù hợp để thử NewsAPI Developer. Nếu vẫn lỗi, kiểm tra mã lỗi phía dưới, trạng thái khóa trong tài khoản NewsAPI và kết nối mạng.`;
  } else {
    element.textContent = `Trang đang chạy trên ${location.origin}. Gói NewsAPI Developer chỉ dành cho môi trường phát triển và CORS trên localhost. Với tên miền triển khai, cần gói NewsAPI phù hợp; đổi JavaScript không thể bỏ giới hạn của nhà cung cấp.`;
  }
}

function friendlyAPIError(error) {
  if (error.name === "AbortError") return "Kết nối NewsAPI quá thời gian chờ (14 giây). Hãy kiểm tra mạng rồi thử lại. Bài viết của tòa soạn vẫn đọc được.";
  const messages = {
    apiKeyInvalid: "API Key không hợp lệ. Hãy kiểm tra lại trong Cấu hình API.",
    apiKeyMissing: "Chưa có API Key. Hãy thêm khóa trong Cấu hình API.",
    apiKeyExhausted: "API Key đã hết hạn mức. Bài viết của tòa soạn vẫn được hiển thị.",
    apiKeyDisabled: "API Key đã bị vô hiệu hóa. Hãy kiểm tra tài khoản NewsAPI.",
    rateLimited: "Đã đạt giới hạn yêu cầu NewsAPI. Vui lòng thử lại sau.",
    corsNotAllowed: "NewsAPI từ chối địa chỉ đang mở trang. Với gói Developer, hãy dùng http://localhost thay cho 127.0.0.1, file:// hoặc tên miền triển khai.",
    apiKeyNotActivated: "API Key chưa được kích hoạt. Hãy kiểm tra trạng thái khóa trong tài khoản NewsAPI.",
    parameterInvalid: "NewsAPI từ chối một tham số truy vấn.",
    parametersMissing: "Yêu cầu NewsAPI đang thiếu tham số bắt buộc.",
    unexpectedError: "Máy chủ NewsAPI gặp lỗi. Vui lòng thử lại sau.",
    invalidResponse: "NewsAPI không trả về dữ liệu JSON hợp lệ. Có thể yêu cầu đang bị máy chủ hoặc phần mềm mạng chặn."
  };
  if (messages[error.apiCode] || error.httpStatus) {
    const message = messages[error.apiCode] || ({ 400: "NewsAPI từ chối tham số yêu cầu.", 401: "NewsAPI từ chối xác thực. Hãy kiểm tra lại API Key.", 403: "NewsAPI từ chối quyền truy cập.", 426: "Gói NewsAPI hiện tại không hỗ trợ địa chỉ hoặc yêu cầu này.", 429: "Đã hết hạn mức hoặc gửi quá nhiều yêu cầu NewsAPI." })[error.httpStatus] || "NewsAPI trả về lỗi.";
    const reference = [error.httpStatus ? `HTTP ${error.httpStatus}` : "", error.apiCode || ""].filter(Boolean).join(" · ");
    return `${message}${reference ? ` (${reference})` : ""}${error.apiMessage ? ` Chi tiết: ${error.apiMessage}` : ""}`;
  }
  if (navigator.onLine === false) return "Trình duyệt đang ngoại tuyến. Hãy kết nối Internet rồi thử lại.";
  const environment = apiEnvironment();
  if (environment === "file" || environment === "unsupported") return "Trang đang mở từ file:// hoặc giao thức không được hỗ trợ. Hãy dùng Live Server và mở http://localhost:5500/index.html, sau đó đăng nhập và nhập lại API Key.";
  if (environment === "loopback") return "Trình duyệt không đọc được phản hồi NewsAPI (có thể do mạng hoặc CORS). Bạn đang dùng 127.0.0.1 hoặc ::1; hãy bấm Mở bằng localhost ở phía trên, đăng nhập và nhập lại API Key. Chưa thể kết luận API Key sai vì trình duyệt không cung cấp mã lỗi.";
  if (environment === "hosted") return "Trình duyệt không đọc được phản hồi NewsAPI (có thể do mạng hoặc CORS). Gói Developer chỉ cho CORS trên localhost; với tên miền này cần kiểm tra gói dịch vụ trong tài khoản NewsAPI.";
  return "Trình duyệt không đọc được phản hồi NewsAPI (lỗi mạng hoặc CORS). Hãy kiểm tra trạng thái API Key và hạn mức trên NewsAPI.org; trong DevTools → Network, xem yêu cầu top-headlines để biết mã lỗi. Khi CORS chặn phản hồi, JavaScript không thể xác định khóa sai hay hết hạn mức.";
}

async function requestCategory(category, key, signal) {
  const params = new URLSearchParams({ country: "us", category, pageSize: "12" });
  // Keep the key in its official header. Send only the actual page origin as
  // Referer, so the service can identify the development origin without paths.
  const response = await fetch(`https://newsapi.org/v2/top-headlines?${params}`, { headers: { "X-Api-Key": key }, signal, referrerPolicy: "strict-origin-when-cross-origin", mode: "cors", credentials: "omit" });
  let data;
  try { data = await response.json(); }
  catch (cause) {
    if (cause.name === "AbortError") throw cause;
    const error = new Error("NewsAPI returned an unreadable response");
    error.httpStatus = response.status;
    error.apiCode = "invalidResponse";
    throw error;
  }
  if (!response.ok || !data || data.status !== "ok" || !Array.isArray(data.articles)) {
    const error = new Error("NewsAPI request failed");
    error.httpStatus = response.status;
    error.apiCode = typeof data?.code === "string" ? data.code : response.status === 429 ? "rateLimited" : "";
    // Remote messages may repeat submitted credentials. Redact before showing.
    error.apiMessage = typeof data?.message === "string" ? data.message.split(key).join("[đã ẩn khóa]").slice(0, 350) : "";
    throw error;
  }
  return data.articles.filter((entry) => entry && entry.title && entry.title !== "[Removed]" && safeURL(entry.url)).map((entry) => ({
    id: `api-${category}-${entry.url}`, title: newsText(entry.title), description: newsText(entry.description),
    image: safeURL(entry.urlToImage), url: safeURL(entry.url), category, source: "api", sourceName: newsText(entry.source?.name || "NewsAPI"),
    author: newsText(entry.author || entry.source?.name || "NewsAPI"), publishedAt: String(entry.publishedAt || ""), content: newsExcerpt(entry.content)
  })).filter((entry) => entry.title && entry.title !== "[Removed]");
}

function rebuildRemoteArticles() {
  const unique = new Map();
  // Specific categories win over general when NewsAPI returns the same URL twice.
  for (const category of API_CATEGORIES) {
    const entry = state.cache.get(category);
    if (entry) for (const article of entry.articles) unique.set(article.url, article);
  }
  state.remoteArticles = Array.from(unique.values());
  rememberRemoteArticles(state.remoteArticles);
}

async function fetchNews(force = false) {
  const key = getAPIKey();
  const inLibrary = state.user && !$("#admin-view").hidden && state.adminTab === "articles";
  const localOnly = !inLibrary && state.source === "local";
  // Admin's library covers every category, independent of reader filters.
  const categories = inLibrary || state.category === "all" ? API_CATEGORIES : [state.category];
  const scope = `${localOnly ? "local" : "api"}:${categories.join(",")}`;
  if (!force && pendingNews?.key === key && pendingNews.scope === scope) return pendingNews.promise;
  const task = { key, scope, promise: null };
  pendingNews = task;
  task.promise = loadNews(force, { key, categories, localOnly }).finally(() => {
    if (pendingNews === task) pendingNews = null;
  });
  return task.promise;
}

async function loadNews(force, { key, categories, localOnly }) {
  state.controller?.abort();
  const requestId = ++state.requestId;
  setAPINotice();
  if (!key || localOnly) {
    if (!key) { state.remoteArticles = []; state.cache.clear(); }
    setLoading(false);
    renderArticles();
    return { ok: false, configured: Boolean(key), localOnly };
  }
  const needed = categories.filter((category) => force || !state.cache.has(category) || Date.now() - state.cache.get(category).time > CACHE_TTL);
  if (!needed.length) {
    setLoading(false);
    renderArticles();
    return { ok: true, cached: true };
  }
  const controller = new AbortController();
  state.controller = controller;
  const timeout = setTimeout(() => controller.abort(), 14000);
  setLoading(true);
  renderArticles();
  try {
    const results = await Promise.allSettled(needed.map((category) => requestCategory(category, key, controller.signal)));
    if (requestId !== state.requestId) return { ok: false, cancelled: true };
    let successes = 0;
    let firstError;
    results.forEach((result, index) => {
      if (result.status === "fulfilled") { state.cache.set(needed[index], { time: Date.now(), articles: result.value }); successes++; }
      else { firstError ||= result.reason; }
    });
    rebuildRemoteArticles();
    state.apiConnection = successes === needed.length ? "connected" : successes > 0 ? "partial" : "error";
    if (state.user && !$("#admin-view").hidden) updateStats();
    if (firstError) setAPINotice(`${successes ? "Một số danh mục chưa cập nhật được. " : ""}${friendlyAPIError(firstError)}`);
    return { ok: successes === needed.length, partial: successes > 0, message: firstError ? friendlyAPIError(firstError) : "Kết nối NewsAPI thành công." };
  } finally {
    clearTimeout(timeout);
    if (requestId === state.requestId) { setLoading(false); renderArticles(); }
  }
}

function selectAdminTab(tab) {
  if (["accounts", "api"].includes(tab)) requireAdmin(); else requireWorkspace();
  const labels = {
    articles: ["Bài viết", "Quản lý bài viết", "Những câu chuyện hay bắt đầu từ đây."],
    accounts: ["Tài khoản", "Tài khoản và phân quyền", "Chọn đúng vai trò cho từng người trong tòa soạn."],
    api: ["Cấu hình API", "Cấu hình nguồn tin", "Kết nối NHỊP. với những câu chuyện trên thế giới."],
    appearance: ["Giao diện", "Cài đặt giao diện", "Chọn màu sắc và chế độ hiển thị phù hợp với bạn."]
  };
  state.adminTab = tab;
  document.querySelectorAll("[data-admin-tab]").forEach((button) => {
    const active = button.dataset.adminTab === tab;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  for (const name of Object.keys(labels)) $(`#admin-tab-${name}`).hidden = name !== tab;
  $("#admin-breadcrumb").textContent = labels[tab][0];
  $("#admin-title").textContent = labels[tab][1];
  $("#admin-subtitle").textContent = labels[tab][2];
  $("#new-article-button").hidden = tab !== "articles";
  $(".stats-row").hidden = tab === "appearance";
  window.NhipAppearance?.mount(tab === "appearance" ? $("#admin-appearance-content") : null);
  if (tab === "api") { $("#api-key").value = getAPIKey(); updateAPIEnvironment(); }
}

function renderAdminArticles() {
  const query = normalize($("#admin-article-search").value.trim());
  const source = $("#admin-source-filter").value;
  const byDate = (a, b) => dateValue(b.publishedAt) - dateValue(a.publishedAt);
  const library = [...state.articles.slice().sort(byDate), ...state.remoteArticles.slice().sort(byDate)];
  const articles = library.filter((article) => (source === "all" || (article.source === "api" ? "api" : "local") === source)
    && (!query || normalize(`${article.title} ${CATEGORIES[article.category]} ${article.source === "api" ? `NewsAPI.org ${article.sourceName || ""}` : "Tòa soạn NHỊP."} ${article.author || ""}`).includes(query)));
  $("#table-article-count").textContent = String(library.length);
  $("#admin-article-summary").textContent = `Hiển thị ${articles.length}/${library.length} bài · Tòa soạn: ${state.articles.length} · NewsAPI: ${state.remoteArticles.length}`;
  $("#articles-table-body").setAttribute("aria-busy", String(state.loading));
  $("#articles-table-body").innerHTML = articles.length ? articles.map((article, index) => {
    const remote = article.source === "api";
    const title = escapeHTML(article.title);
    const id = escapeHTML(article.id);
    const actions = remote
      ? `<a class="table-action" href="${escapeHTML(articleHref(article))}" data-read-article="${id}" aria-label="Xem bài viết: ${title}">${icon("eye")} Xem</a><a class="table-action" href="${escapeHTML(safeURL(article.url))}" target="_blank" rel="noopener noreferrer" aria-label="Mở báo gốc: ${title}">${icon("external")} Báo gốc</a>`
      : `<button class="table-action" data-read-article="${id}" aria-haspopup="dialog" aria-label="Xem trước bài viết: ${title}">${icon("eye")} Xem</button>${canManageArticle(article) ? `<button class="table-action" data-edit-article="${id}" aria-label="Sửa bài viết: ${title}">${icon("edit")} Sửa</button><button class="table-action danger" data-delete-article="${id}" aria-label="Xóa bài viết: ${title}">${icon("trash")} Xóa</button>` : ""}`;
    return `<tr data-article-source="${remote ? "api" : "local"}"><td>${String(index + 1).padStart(2, "0")}</td><td><div class="admin-article-cell"><img class="admin-thumbnail" src="${escapeHTML(safeURL(article.image) || FALLBACK_IMAGE)}" alt="" loading="lazy" referrerpolicy="no-referrer"><strong>${title}</strong></div></td><td><span class="category-badge category-${escapeHTML(article.category)}">${escapeHTML(CATEGORIES[article.category])}</span></td><td><div class="admin-article-source"><span>${icon(remote ? "globe" : "file")}${remote ? "NewsAPI.org" : "Tòa soạn NHỊP."}</span>${remote ? `<small>${escapeHTML(article.sourceName || "NewsAPI")}</small>` : ""}</div></td><td class="text-nowrap">${formatDate(article.publishedAt)}</td><td><div class="table-actions">${actions}</div></td></tr>`;
  }).join("") : `<tr><td colspan="6" class="text-center py-5">${query ? "Không có bài viết khớp với từ khóa và nguồn đã chọn." : state.loading && source !== "local" ? "Đang cập nhật bài viết từ NewsAPI…" : source === "api" ? "Chưa có tin NewsAPI. Hãy liên kết nguồn hoặc làm mới để lấy bài viết." : "Chưa có bài viết trong nguồn đã chọn."}</td></tr>`;
  renderAdminNewsStatus();
}

function renderAdminNewsStatus() {
  const configured = Boolean(getAPIKey());
  const button = $("#admin-refresh-news");
  button.disabled = state.loading || (!configured && state.user?.role !== "admin");
  button.innerHTML = `${icon(state.loading ? "refresh" : "globe")} ${state.loading ? "Đang tải NewsAPI…" : configured ? "Làm mới NewsAPI" : "Liên kết NewsAPI"}`;
  const status = $("#admin-news-status");
  status.dataset.state = state.loading ? "loading" : configured && apiNotice ? "error" : "ready";
  if (!configured) status.innerHTML = state.user?.role === "admin" ? 'Chưa liên kết NewsAPI. <a href="#admin/api">Thêm API Key</a> để hiển thị tin từ báo quốc tế trong bảng này.' : "Chưa liên kết NewsAPI. Hãy liên hệ Admin để cấu hình nguồn tin.";
  else status.textContent = state.loading ? "Đang cập nhật tin NewsAPI từ 5 chuyên mục…" : apiNotice || (state.remoteArticles.length ? "Đã liên kết NewsAPI.org. Bạn có thể xem bài hoặc mở báo gốc ngay trong bảng." : "NewsAPI chưa có bài viết. Bấm Làm mới NewsAPI để cập nhật.");
}

function renderAccounts() {
  $("#accounts-table-body").innerHTML = state.accounts.map((account) => {
    const root = isRootAccount(account);
    const current = account.username === state.user?.username;
    const protectedAccount = root || current;
    const username = escapeHTML(account.username);
    return `<tr data-staff-account="${username}"><td><div class="account-name"><span class="avatar">${escapeHTML(account.username.slice(0, 1).toUpperCase())}</span><div>${username}${current ? '<span class="current-account">Đang đăng nhập</span>' : ""}</div></div></td><td><code class="hash-text" aria-label="Mật khẩu SHA-256 đã rút gọn">${escapeHTML(account.passwordHash.slice(0, 16))}...</code></td><td><div class="staff-role-control">${protectedAccount ? `<span class="role-label">${ROLES[account.role].label}${root ? " · Tài khoản gốc" : ""}</span>` : `<select class="form-select staff-role-select" aria-label="Vai trò của ${username}">${Object.entries(ROLES).map(([role, info]) => `<option value="${role}" ${account.role === role ? "selected" : ""}>${info.label}</option>`).join("")}</select>`}<small>${escapeHTML(ROLES[account.role].description)}</small></div></td><td><div class="table-actions">${protectedAccount ? "" : `<button class="table-action" data-save-role="${username}" aria-label="Lưu vai trò của ${username}">${icon("check")} Lưu quyền</button>`}<button class="table-action danger" data-delete-account="${username}" ${protectedAccount ? `disabled title="${root ? "Không thể xóa tài khoản gốc" : "Không thể xóa tài khoản đang đăng nhập"}"` : `aria-label="Xóa tài khoản ${username}"`}>${icon(protectedAccount ? "lock" : "trash")} ${protectedAccount ? "Được bảo vệ" : "Xóa"}</button></div></td></tr>`;
  }).join("");
}

function updateStats() {
  const articleCount = state.articles.length + state.remoteArticles.length;
  $("#stat-articles").textContent = String(articleCount);
  $("#sidebar-article-count").textContent = String(articleCount);
  $("#stat-accounts").textContent = String(state.accounts.length);
  $("#stat-accounts").previousElementSibling.textContent = "Tài khoản nội bộ";
  const configured = Boolean(getAPIKey());
  const connection = configured ? state.apiConnection : "unconfigured";
  const labels = { unconfigured: "Chưa cấu hình", saved: "Đã lưu khóa", checking: "Đang kiểm tra", connected: "Đã kết nối", partial: "Kết nối một phần", error: "Kết nối thất bại" };
  $("#stat-api").textContent = labels[connection] || labels.saved;
  $("#api-connection-badge").textContent = labels[connection] || labels.saved;
  $("#api-connection-badge").classList.toggle("connected", connection === "connected");
}

function renderAdmin() {
  try {
    const account = requireWorkspace();
    state.articles = readArticles();
    renderAdminArticles();
    if (account.role === "admin") renderAccounts(); else $("#accounts-table-body").replaceChildren();
    updateStats();
  } catch (error) { toast(error.message, true); }
}

async function login(event) {
  event.preventDefault();
  const button = event.submitter || $("#login-form button[type='submit']");
    const username = cleanUsername($("#login-username").value);
  const password = $("#login-password").value;
  feedback("#login-feedback");
  if (!username || !password) { feedback("#login-feedback", "Vui lòng nhập tên đăng nhập và mật khẩu."); return; }
  button.disabled = true;
  try {
    const hash = await hashPassword(password);
    state.accounts = readAccounts();
    const account = state.accounts.find((entry) => usernameKey(entry.username) === usernameKey(username) && entry.passwordHash === hash);
    if (!account) { feedback("#login-feedback", "Tên đăng nhập hoặc mật khẩu chưa chính xác."); return; }
    // Store identity only; neither plaintext nor password hashes belong in a session.
    try { sessionStorage.setItem(STORAGE.session, JSON.stringify({ accountId: account.id, username: account.username, loggedInAt: new Date().toISOString() })); }
    catch { throw new Error("Không thể tạo phiên đăng nhập. Hãy cho phép SessionStorage trong trình duyệt."); }
    state.user = account;
    $("#login-form").reset();
    closeDialog("#login-dialog");
    updateAuthUI();
    location.hash = workspaceAccess(account) ? "admin/articles" : "home";
    route();
    toast(`Chào mừng ${account.username} trở lại!`);
  } catch (error) { feedback("#login-feedback", error.message); }
  finally { button.disabled = false; }
}

function openEditor(id = null) {
  const account = requireWorkspace();
  const article = id ? readArticles().find((entry) => entry.id === id) : null;
  if (id && !canManageArticle(article, account)) throw new Error("Bạn chỉ được sửa bài viết do mình đăng.");
  editingArticleId = article?.id || null;
  $("#article-form").reset();
  feedback("#article-feedback");
  $("#editor-title").textContent = article ? "Chỉnh sửa bài viết." : "Viết điều đáng đọc.";
  $("#article-form button[type='submit']").innerHTML = article ? `${icon("check")} Lưu thay đổi` : `Đăng bài viết ${icon("arrow")}`;
  if (article) {
    $("#post-title").value = article.title;
    $("#post-category").value = article.category;
    $("#post-image").value = article.image || "";
    $("#post-description").value = article.description || "";
    $("#post-content").value = article.content;
  }
  $("#content-counter").textContent = `${(article?.content.length || 0).toLocaleString("vi-VN")} ký tự`;
  showDialog("#editor-dialog");
  $("#editor-dialog").scrollTop = 0;
}

function publishArticle(event) {
  event.preventDefault();
  const button = event.submitter || $("#article-form button[type='submit']");
  feedback("#article-feedback");
  try {
    const user = requireWorkspace();
    const title = $("#post-title").value.trim();
    const category = $("#post-category").value;
    const imageInput = $("#post-image").value.trim();
    const description = $("#post-description").value.trim();
    const content = $("#post-content").value.trim();
    if (!title || !description || !content || !Object.hasOwn(CATEGORIES, category)) throw new Error("Vui lòng nhập đầy đủ tiêu đề, danh mục, mô tả và nội dung bài viết.");
    if (title.length > 180 || description.length > 500 || content.length > 50000) throw new Error("Nội dung vượt giới hạn cho phép của biểu mẫu.");
    if (imageInput && !safeURL(imageInput)) throw new Error("Link ảnh cần là địa chỉ HTTP hoặc HTTPS hợp lệ.");
    button.disabled = true;
    const articles = readArticles();
    const editing = Boolean(editingArticleId);
    if (editing) {
      const index = articles.findIndex((article) => article.id === editingArticleId);
      if (index < 0) throw new Error("Bài viết này không còn tồn tại.");
      if (!canManageArticle(articles[index], user)) throw new Error("Bạn chỉ được sửa bài viết do mình đăng.");
      articles[index] = { ...articles[index], title, category, image: safeURL(imageInput), description, content, updatedAt: new Date().toISOString() };
    } else articles.unshift({ id: makeId("post"), title, category, image: safeURL(imageInput), description, content, publishedAt: new Date().toISOString(), author: user.username, authorRef: accountRef(user), source: "local" });
    writeJSON(STORAGE.articles, articles);
    state.articles = articles;
    editingArticleId = null;
    $("#article-form").reset();
    closeDialog("#editor-dialog");
    renderAdmin();
    renderArticles();
    toast(editing ? "Đã lưu thay đổi bài viết." : "Đã đăng bài viết. Câu chuyện của bạn đã sẵn sàng trên trang chủ.");
  } catch (error) { feedback("#article-feedback", error.message); }
  finally { button.disabled = false; }
}

function deleteArticle(id) {
  const user = requireWorkspace();
  const article = readArticles().find((entry) => entry.id === id);
  if (!article) throw new Error("Bài viết này đã được xóa.");
  if (!canManageArticle(article, user)) throw new Error("Bạn chỉ được xóa bài viết do mình đăng.");
  if (!window.confirm(`Xóa bài viết “${article.title}”?\nThao tác này không thể hoàn tác.`)) return;
  // Re-read after confirmation so another tab's changes are preserved.
  const freshUser = requireWorkspace();
  const currentArticles = readArticles();
  if (!canManageArticle(currentArticles.find((entry) => entry.id === id), freshUser)) throw new Error("Bạn không còn quyền xóa bài viết này.");
  const articles = currentArticles.filter((entry) => entry.id !== id);
  writeJSON(STORAGE.articles, articles);
  state.articles = articles;
  renderAdmin();
  renderArticles();
  toast("Đã xóa bài viết.");
}

async function addAccount(event) {
  event.preventDefault();
  const button = event.submitter || $("#account-form button[type='submit']");
  feedback("#account-feedback");
  try {
    requireAdmin();
    const username = cleanUsername($("#new-username").value);
    const password = $("#new-password").value;
    const role = $("#new-role").value;
    if (!Object.hasOwn(ROLES, role)) throw new Error("Vai trò tài khoản không hợp lệ.");
    if (!validUsername(username)) throw new Error(USERNAME_HINT);
    if (password.trim().length < 6 || password.length > 128) throw new Error("Mật khẩu cần từ 6 đến 128 ký tự và không chỉ gồm khoảng trắng.");
    const exists = (accounts) => accounts.some((account) => usernameKey(account.username) === usernameKey(username));
    if (exists(readAccounts())) throw new Error("Tên đăng nhập đã tồn tại. Vui lòng chọn tên khác.");
    button.disabled = true;
    const passwordHash = await hashPassword(password);
    requireAdmin();
    const accounts = readAccounts();
    if (exists(accounts)) throw new Error("Tên đăng nhập đã tồn tại. Vui lòng chọn tên khác.");
    accounts.push({ id: makeId("account"), username, passwordHash, role, createdAt: new Date().toISOString() });
    writeJSON(STORAGE.accounts, accounts);
    state.accounts = accounts;
    $("#account-form").reset();
    $("#new-role-description").textContent = ROLES[$("#new-role").value].description;
    feedback("#account-feedback", `Đã thêm tài khoản ${username} với vai trò ${ROLES[role].label}. Mật khẩu đã được băm SHA-256.`, "success");
    renderAccounts();
    updateStats();
    toast(`Đã thêm tài khoản ${ROLES[role].label}.`);
  } catch (error) { feedback("#account-feedback", error.message); }
  finally { button.disabled = false; }
}

function changeAccountRole(username, role) {
  const user = requireAdmin();
  const accounts = readAccounts();
  const account = accounts.find((entry) => entry.username === username);
  if (!account) throw new Error("Tài khoản này không còn tồn tại.");
  if (isRootAccount(account) || account.username === user.username) throw new Error("Không thể đổi vai trò tài khoản gốc hoặc tài khoản đang đăng nhập.");
  if (!Object.hasOwn(ROLES, role)) throw new Error("Vai trò không hợp lệ.");
  account.role = role;
  writeJSON(STORAGE.accounts, accounts);
  state.accounts = accounts;
  renderAccounts();
  toast(`Đã đổi vai trò của ${username} thành ${ROLES[role].label}.`);
}

function deleteAccount(username) {
  const user = requireAdmin();
  if (usernameKey(username) === "admin" || username === user.username) throw new Error("Không thể xóa tài khoản gốc hoặc tài khoản đang đăng nhập.");
  if (!readAccounts().some((entry) => entry.username === username)) throw new Error("Tài khoản này không còn tồn tại.");
  if (!window.confirm(`Bạn có chắc muốn xóa tài khoản “${username}”?`)) return;
  const freshUser = requireAdmin();
  if (usernameKey(username) === "admin" || username === freshUser.username) throw new Error("Tài khoản này được bảo vệ.");
  const accounts = readAccounts().filter((entry) => entry.username !== username);
  writeJSON(STORAGE.accounts, accounts);
  state.accounts = accounts;
  renderAccounts();
  updateStats();
  toast(`Đã xóa tài khoản ${username}.`);
}

async function saveAPIKey(event) {
  event.preventDefault();
  const button = event.submitter || $("#api-form button[type='submit']");
  feedback("#api-feedback");
  try {
    const user = requireAdmin();
    const username = user.username;
    const key = $("#api-key").value.trim();
    if (!/^[a-zA-Z0-9_-]{16,128}$/.test(key)) throw new Error("Vui lòng nhập API Key hợp lệ từ NewsAPI.org (16–128 ký tự, không chứa khoảng trắng).");
    try { localStorage.setItem(STORAGE.apiKey, key); }
    catch { throw new Error("Không thể lưu API Key. Hãy kiểm tra quyền lưu trữ của trình duyệt."); }
    state.controller?.abort();
    pendingNews = null;
    state.requestId++;
    setLoading(false);
    state.cache.clear();
    state.remoteArticles = [];
    state.apiConnection = "checking";
    updateStats();
    button.disabled = true;
    feedback("#api-feedback", "Đã lưu API Key. Đang kiểm tra kết nối…", "info");
    // Configuration testing always checks at least one endpoint, regardless of reader filters.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 14000);
    try {
      const articles = await requestCategory("general", key, controller.signal);
      if (getAPIKey() !== key) return;
      state.cache.set("general", { time: Date.now(), articles });
      rebuildRemoteArticles();
      if (state.user?.username === username) {
        state.apiConnection = "connected";
        updateStats();
        feedback("#api-feedback", "Kết nối thành công! API Key đã được lưu và tin tức sẽ được cập nhật trên trang chủ.", "success");
      }
      toast("Đã kết nối NewsAPI thành công.");
    } catch (error) {
      if (getAPIKey() === key && state.user?.username === username) {
        state.apiConnection = "error";
        updateStats();
        feedback("#api-feedback", `Khóa đã lưu, nhưng kiểm tra kết nối thất bại. ${friendlyAPIError(error)}`);
      }
    } finally { clearTimeout(timer); }
    renderArticles();
    renderAdminArticles();
  } catch (error) { feedback("#api-feedback", error.message); }
  finally { button.disabled = false; }
}

function removeAPIKey() {
  requireAdmin();
  if (!getAPIKey()) { toast("Chưa có API Key được lưu."); return; }
  if (!window.confirm("Gỡ API Key đã lưu? Các bài viết tự đăng vẫn được giữ lại.")) return;
  requireAdmin();
  try { localStorage.removeItem(STORAGE.apiKey); }
  catch { throw new Error("Không thể gỡ API Key. Hãy kiểm tra quyền lưu trữ."); }
  state.controller?.abort();
  pendingNews = null;
  state.requestId++;
  state.cache.clear();
  state.remoteArticles = [];
  state.apiConnection = "saved";
  $("#api-key").value = "";
  feedback("#api-feedback", "Đã gỡ API Key khỏi trình duyệt.", "success");
  updateStats();
  setLoading(false);
  setAPINotice();
  renderArticles();
  toast("Đã gỡ API Key.");
}

function bindScrollTop() {
  const button = $("#scroll-top");
  let scheduled = false;
  const update = () => {
    button.hidden = window.scrollY < 360;
    scheduled = false;
  };
  window.addEventListener("scroll", () => {
    if (!scheduled) { scheduled = true; requestAnimationFrame(update); }
  }, { passive: true });
  window.addEventListener("pageshow", update);
  button.addEventListener("click", () => {
    const view = ["#reader-view", "#news-article-view", "#admin-view", "#user-auth-view"].map($).find((element) => !element.hidden);
    view?.querySelector("main")?.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
  update();
}

function bindEvents() {
  bindScrollTop();
  $("#user-login-form").addEventListener("submit", loginUser);
  $("#user-register-form").addEventListener("submit", registerUser);
  $("#user-logout").addEventListener("click", logoutUser);
  for (const form of [$("#user-login-form"), $("#user-register-form")]) {
    form.addEventListener("input", (event) => {
      event.target.classList.remove("is-invalid");
      event.target.removeAttribute("aria-invalid");
      feedback(form.id === "user-login-form" ? "#user-login-feedback" : "#user-register-feedback");
    });
  }
  document.addEventListener("click", (event) => { if (!event.target.closest("#user-account-menu")) $("#user-account-menu").open = false; });
  $("#login-open").addEventListener("click", showLogin);
  $("#admin-open").addEventListener("click", () => { location.hash = "admin/articles"; });
  $("#reader-logout").addEventListener("click", logout);
  $("#admin-logout").addEventListener("click", logout);
  $("#login-form").addEventListener("submit", login);
  $("#article-form").addEventListener("submit", publishArticle);
  $("#account-form").addEventListener("submit", addAccount);
  $("#api-form").addEventListener("submit", saveAPIKey);
  $("#new-article-button").addEventListener("click", () => { try { openEditor(); } catch (error) { toast(error.message, true); } });
  $("#remove-api-key").addEventListener("click", () => { try { removeAPIKey(); } catch (error) { toast(error.message, true); } });
  $("#admin-article-search").addEventListener("input", renderAdminArticles);
  $("#admin-source-filter").addEventListener("change", renderAdminArticles);
  $("#new-role").addEventListener("change", () => {
    $("#new-role-description").textContent = ROLES[$("#new-role").value]?.description || "";
  });
  $("#admin-refresh-news").addEventListener("click", async () => {
    try {
      const account = requireWorkspace();
      if (!getAPIKey()) {
        if (account.role !== "admin") throw new Error("Hãy liên hệ Admin để cấu hình nguồn NewsAPI.");
        location.hash = "admin/api"; return;
      }
      const result = await fetchNews(true);
      if (!result.cancelled) toast(result.ok ? "Đã cập nhật bài viết NewsAPI trong thư viện." : result.partial ? "Đã cập nhật một phần tin NewsAPI. Xem chi tiết phía trên bảng." : "Chưa cập nhật được NewsAPI. Xem chi tiết phía trên bảng.", !result.ok);
    } catch (error) { toast(error.message, true); }
  });
  $("#post-content").addEventListener("input", (event) => { $("#content-counter").textContent = `${event.target.value.length.toLocaleString("vi-VN")} ký tự`; });
  $("#article-search").addEventListener("input", (event) => { state.query = normalize(event.target.value.trim()); renderArticles(); });
  $("#sort-order").addEventListener("change", (event) => { state.sort = event.target.value; renderArticles(); });
  $("#source-filter").addEventListener("change", (event) => {
    state.source = event.target.value;
    renderArticles();
    fetchNews().catch((error) => toast(error.message, true));
  });
  $("#translate-news").addEventListener("click", () => {
    if (!state.translationEnabled) { enableTranslation(); return; }
    state.translationEnabled = false;
    state.translationError = "";
    state.translationController?.abort();
    state.translationController = null;
    state.translationBusy = false;
    try { localStorage.setItem(STORAGE.translation, "false"); } catch { /* Optional preference. */ }
    renderArticles();
  });
  $("#retry-translation").addEventListener("click", enableTranslation);
  $("#refresh-news").addEventListener("click", async () => {
    try {
      state.articles = readArticles();
      renderArticles();
      const result = await fetchNews(true);
      if (!result.cancelled) toast(result.configured === false || result.localOnly ? "Đã làm mới các bài viết của tòa soạn." : result.ok ? "Dòng tin đã được cập nhật." : "Đã làm mới bài tòa soạn; nguồn API chưa cập nhật được.");
    } catch (error) { toast(error.message, true); }
  });
  $("#reset-filters").addEventListener("click", () => {
    state.query = ""; state.source = "all"; state.sort = "newest";
    $("#article-search").value = ""; $("#source-filter").value = "all"; $("#sort-order").value = "newest";
    selectCategory("all");
  });
  $("#search-toggle").addEventListener("click", () => { $("#article-search").scrollIntoView({ behavior: "smooth", block: "center" }); $("#article-search").focus({ preventScroll: true }); });
  $("#menu-toggle").addEventListener("click", () => { const expanded = $("#navbar-content").classList.toggle("show"); $("#menu-toggle").setAttribute("aria-expanded", String(expanded)); });
  document.addEventListener("click", (event) => {
    const target = event.target.closest("button, a");
    if (!target) return;
    try {
      if (target.dataset.scrollNews) $("#news-heading").scrollIntoView({ behavior: "smooth", block: "start" });
      else if (target.dataset.closeDialog) closeDialog(`#${target.dataset.closeDialog}`);
      else if (target.dataset.readArticle) {
        if (target.tagName === "A" && (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)) return;
        event.preventDefault();
        const preview = !$("#admin-view").hidden;
        if (preview) requireWorkspace();
        openArticle(target.dataset.readArticle, { preview });
      }
      else if (target.hasAttribute("data-reader-translate")) {
        if (reader.language === "vi") { cancelReaderTranslation(); reader.language = "original"; reader.error = ""; renderArticlePage(); }
        else translateReader();
      }
      else if (target.hasAttribute("data-reader-retry")) translateReader();
      else if (target.hasAttribute("data-copy-article")) copyArticleLink();
      else if (target.dataset.readerSize && ["small", "normal", "large"].includes(target.dataset.readerSize)) {
        reader.fontSize = target.dataset.readerSize;
        $("#article-dialog").dataset.textSize = reader.fontSize;
        $("#news-article-view").dataset.textSize = reader.fontSize;
        document.querySelectorAll("[data-reader-size]").forEach((button) => button.setAttribute("aria-pressed", String(button.dataset.readerSize === reader.fontSize)));
      }
      else if (target.dataset.editArticle) openEditor(target.dataset.editArticle);
      else if (target.dataset.deleteArticle) deleteArticle(target.dataset.deleteArticle);
      else if (target.dataset.saveRole) {
        const role = target.closest("tr").querySelector(".staff-role-select").value;
        changeAccountRole(target.dataset.saveRole, role);
      }
      else if (target.dataset.deleteAccount) deleteAccount(target.dataset.deleteAccount);
      else if (target.dataset.adminTab) {
        if (["accounts", "api"].includes(target.dataset.adminTab)) requireAdmin(); else requireWorkspace();
        location.hash = `admin/${target.dataset.adminTab}`;
      }
      else if (target.dataset.category) selectCategory(target.dataset.category, {
        scrollToNews: Boolean(target.closest(".explore-section")),
        scrollToTop: Boolean(target.closest(".category-nav, .newspaper-nav"))
      });
      else if (target.dataset.togglePassword) {
        const input = document.getElementById(target.dataset.togglePassword);
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        target.setAttribute("aria-pressed", String(show));
        target.setAttribute("aria-label", `${show ? "Ẩn" : "Hiện"} ${input.id === "api-key" ? "API Key" : "mật khẩu"}`);
      }
    } catch (error) { toast(error.message, true); }
  });
  document.querySelectorAll("dialog").forEach((dialog) => {
    dialog.addEventListener("close", () => {
      if (dialog.id === "editor-dialog") editingArticleId = null;
      if (!document.querySelector("dialog[open]")) document.body.classList.remove("dialog-open");
    });
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) closeDialog(`#${dialog.id}`);
    });
  });
  // One capture listener handles failed images in all dynamically rendered views.
  document.addEventListener("error", (event) => {
    if (event.target instanceof HTMLImageElement && event.target.src !== FALLBACK_IMAGE) event.target.src = FALLBACK_IMAGE;
  }, true);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") $("#user-account-menu").open = false;
    if (event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && !$("#reader-view").hidden && !document.querySelector("dialog[open]") && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
      event.preventDefault(); $("#article-search").focus();
    }
  });
  window.addEventListener("hashchange", route);
  window.addEventListener("storage", (event) => {
    if (event.key === STORAGE.users || event.key === null) {
      try {
        members.accounts = readUserAccounts();
        members.ready = Boolean(globalThis.crypto?.subtle);
        members.error = members.ready ? "" : "Đăng nhập cần HTTPS hoặc localhost. Hãy chạy bằng Live Server.";
        restoreUserSession();
        updateUserUI();
      } catch (error) {
        members.current = null;
        members.ready = false;
        members.error = error.message;
        updateUserUI();
        toast(error.message, true);
      }
      if (!$("#user-auth-view").hidden) renderUserAuth(location.hash.split("/")[1]);
    }
    try {
      if (event.key === STORAGE.articles || event.key === null) {
        state.articles = readArticles();
        renderArticles();
        if (!$("#news-article-view").hidden && reader.article && reader.article.source !== "api") {
          const current = state.articles.find((article) => article.id === reader.article.id);
          if (current) { reader.article = current; renderArticlePage(); }
          else showArticlePage(null, { local: true });
        }
      }
      if (event.key === STORAGE.accounts || event.key === null) {
        const previousRole = state.user?.role;
        state.accounts = readAccounts(); restoreSession(); updateAuthUI();
        if (!state.user && !$("#admin-view").hidden) { logout(); return; }
        if (!$("#admin-view").hidden && previousRole !== state.user?.role) {
          document.querySelectorAll("dialog[open]").forEach((dialog) => dialog.close());
          route();
          return;
        }
      }
      if (event.key === STORAGE.apiKey || event.key === null) {
        state.controller?.abort(); pendingNews = null; state.cache.clear(); state.remoteArticles = []; state.apiConnection = "saved";
        fetchNews().catch((error) => toast(error.message, true));
        if (state.user && state.adminTab === "api") $("#api-key").value = getAPIKey();
      }
      if (state.user && !$("#admin-view").hidden) renderAdmin();
    } catch (error) { globalError(error.message); }
  });
}

async function initialize() {
  $("#today-date").textContent = new Intl.DateTimeFormat("vi-VN", { weekday: "long", day: "2-digit", month: "2-digit", year: "numeric", timeZone: "Asia/Ho_Chi_Minh" }).format(new Date());
  $("#copyright-year").textContent = String(new Date().getFullYear());
  bindEvents();
  try { state.translationEnabled = localStorage.getItem(STORAGE.translation) === "true"; } catch { /* Use originals by default. */ }
  if (state.translationEnabled) newsTranslation.prepare();
  try {
    // Seed only when the key does not exist: an intentionally empty list stays empty.
    if (localStorage.getItem(STORAGE.articles) === null) writeJSON(STORAGE.articles, seedArticles());
    state.articles = readArticles();
  } catch (error) { globalError(error.message); }
  renderArticles();
  try {
    if (localStorage.getItem(STORAGE.accounts) === null) {
      const passwordHash = await hashPassword("123456");
      // Re-check after await to avoid overwriting another tab's initialization.
      if (localStorage.getItem(STORAGE.accounts) === null) writeJSON(STORAGE.accounts, [{ id: "root-admin", username: "admin", role: "admin", passwordHash, createdAt: new Date().toISOString() }]);
    }
    // Always verify Crypto availability, including when accounts already exist.
    if (!globalThis.crypto?.subtle) throw new Error("Đăng nhập cần HTTPS hoặc localhost. Hãy chạy dự án bằng Live Server.");
    state.accounts = readAccounts();
    state.authReady = true;
    restoreSession();
  } catch (error) { globalError(error.message); }
  try {
    if (!globalThis.crypto?.subtle) throw new Error("Đăng ký và đăng nhập cần HTTPS hoặc localhost. Hãy chạy dự án bằng Live Server.");
    if (localStorage.getItem(STORAGE.users) === null) writeJSON(STORAGE.users, []);
    members.accounts = readUserAccounts();
    members.ready = true;
    restoreUserSession();
  } catch (error) {
    members.error = error.message;
    members.ready = false;
  }
  state.initialized = true;
  updateAuthUI();
  updateUserUI();
  route();
}

initialize().catch((error) => { globalError(error.message || "Không thể khởi tạo ứng dụng."); });
