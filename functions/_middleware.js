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
  }
  return next();
}
