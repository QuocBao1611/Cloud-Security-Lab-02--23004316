// Vá đường vòng: lớp chặn /admin so khớp đường dẫn thô, còn kho file tĩnh giải mã %xx
// rồi mới tìm file. Đưa mọi cách viết trỏ vào /admin về một dạng chuẩn duy nhất trước.
function canonicalPath(pathname) {
  let path = pathname;
  for (let previous = null; path !== previous; ) {
    previous = path;
    path = decodeURIComponent(path);
  }
  const out = [];
  for (const part of path.replace(/\\/g, "/").split("/")) {
    if (part === "..") out.pop();
    else if (part !== "" && part !== ".") out.push(part);
  }
  return "/" + out.join("/") + (path.endsWith("/") && out.length ? "/" : "");
}

// Header bảo mật cho các trang ngoài /admin (trang đó đã tự thêm header riêng trong
// functions/admin/_middleware.js). Dùng script-src 'self' thay vì cho phép inline script,
// nên login.html không còn <script> nhúng thẳng nữa mà tách ra login-reason.js.
const SITE_SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()"
};

export async function onRequest({ request, next }) {
  const url = new URL(request.url);
  let canonical;
  try {
    canonical = canonicalPath(url.pathname);
  } catch {
    return new Response("Bad Request", { status: 400 });
  }

  if (/^\/admin(\/|$)/i.test(canonical)) {
    const target = new URL(url);
    target.pathname = canonical;
    if (target.pathname !== url.pathname) {
      return Response.redirect(target.toString(), 308);
    }
    return next();
  }

  const response = await next();
  if (/^\/admin(\/|$)/i.test(canonical)) return response; // không đụng response đã có header riêng
  const copy = new Response(response.body, response);
  for (const [name, value] of Object.entries(SITE_SECURITY_HEADERS)) copy.headers.set(name, value);
  return copy;
}
