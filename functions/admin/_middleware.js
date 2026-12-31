const encoder = new TextEncoder();

function base64UrlToBytes(text) {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

function decodeJson(part) {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(part)));
}

function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const item of header.split(";")) {
    const [key, ...rest] = item.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}

// Trả về payload nếu token hợp lệ, ngược lại trả về null
async function verifyJwt(token, secret) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [header, payload, signature] = parts;
    if (decodeJson(header).alg !== "HS256") return null;

    const key = await crypto.subtle.importKey(
      "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]
    );
    const valid = await crypto.subtle.verify(
      "HMAC", key, base64UrlToBytes(signature), encoder.encode(`${header}.${payload}`)
    );
    if (!valid) return null;

    const data = decodeJson(payload);
    if (typeof data.exp !== "number" || data.exp <= Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch {
    return null;
  }
}

const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()"
};

// _headers không áp dụng cho phản hồi của Pages Functions nên phải gắn thủ công ở đây
function secure(response) {
  const copy = new Response(response.body, response);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) copy.headers.set(name, value);
  return copy;
}

function toLogin(request, reason) {
  const location = new URL(`/login.html?reason=${reason}`, request.url).toString();
  return secure(new Response(null, { status: 302, headers: { Location: location } }));
}

function forbidden(username, reason) {
  const name = String(username).replace(/[^A-Za-z0-9-]/g, "");
  const msg = reason || "không nằm trong danh sách được phép.";
  const html = `<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8"><title>403 - Không có quyền</title>
<link rel="stylesheet" href="/style.css"></head>
<body><main class="card"><h1>403 - Không có quyền truy cập</h1>
<p>Tài khoản GitHub <b>${name}</b> ${msg}</p>
<p><a class="btn danger" href="/api/logout">Đăng xuất</a></p></main><footer>Lê Quốc Bảo · 23004316</footer></body></html>`;
  return secure(new Response(html, {
    status: 403,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }
  }));
}

export async function onRequest(context) {
  const { request, env, next } = context;

  const token = getCookie(request, "cf_lab_session");
  if (!token) return toLogin(request, "unauthenticated");

  const session = await verifyJwt(token, env.SESSION_SECRET);
  if (!session) return toLogin(request, "invalid_token");

  const toList = (value) => (value || "").split(",").map((v) => v.trim().toLowerCase()).filter(Boolean);
  const user = String(session.username).toLowerCase();

  // AuthZ 1: có trong danh sách thành viên được phép dùng /admin
  if (!toList(env.ALLOWED_USERS).includes(user)) return forbidden(session.username);

  // Điều kiện ngữ cảnh: chỉ cho phép truy cập từ các quốc gia nằm trong ALLOWED_COUNTRY
  const country = String(request.cf?.country || "").toLowerCase();
  if (!toList(env.ALLOWED_COUNTRY).includes(country)) {
    return forbidden(session.username, `không được truy cập từ khu vực hiện tại (mã quốc gia: ${country || "không xác định"}).`);
  }

  // AuthZ 2: trang /admin/quan-tri chỉ dành riêng cho ADMIN_USERS (vai trò cao hơn Member)
  const path = new URL(request.url).pathname.toLowerCase();
  if (path.startsWith("/admin/quan-tri") && !toList(env.ADMIN_USERS).includes(user)) {
    return forbidden(session.username, "không có vai trò Quản trị (chỉ ADMIN_USERS mới vào được /admin/quan-tri).");
  }

  const response = await next();
  const protectedResponse = secure(new Response(response.body, response));
  protectedResponse.headers.set("Cache-Control", "no-store");
  return protectedResponse;
}
