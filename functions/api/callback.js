const encoder = new TextEncoder();

function toBase64Url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function signJwt(payload, secret) {
  const encode = (obj) => toBase64Url(encoder.encode(JSON.stringify(obj)));
  const data = `${encode({ alg: "HS256", typ: "JWT" })}.${encode(payload)}`;
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return `${data}.${toBase64Url(new Uint8Array(signature))}`;
}

const CLEAR_STATE = "oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/api; Max-Age=0";

function toLogin(request, reason) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: new URL(`/login.html?reason=${reason}`, request.url).toString(),
      "Set-Cookie": CLEAR_STATE
    }
  });
}

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  if (!code) return toLogin(request, "oauth_cancelled");

  const state = url.searchParams.get("state");
  const cookies = (request.headers.get("Cookie") || "").split(";").map((c) => c.trim());
  if (!state || !cookies.includes(`oauth_state=${state}`)) return toLogin(request, "invalid_state");

  let username;
  try {
    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: new URL("/api/callback", request.url).toString()
      })
    });
    const { access_token } = await tokenResponse.json();
    if (!access_token) return toLogin(request, "token_failed");

    const userResponse = await fetch("https://api.github.com/user", {
      headers: {
        Authorization: `Bearer ${access_token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "cf-pages-lab" // GitHub API bắt buộc có User-Agent
      }
    });
    if (!userResponse.ok) return toLogin(request, "token_failed");
    username = (await userResponse.json()).login;
    if (!username) return toLogin(request, "token_failed");
  } catch {
    return toLogin(request, "token_failed");
  }

  let jwt;
  try {
    const iat = Math.floor(Date.now() / 1000);
    jwt = await signJwt(
      { username, provider: "github", iat, exp: iat + 3600 }, env.SESSION_SECRET
    );
  } catch {
    return toLogin(request, "token_failed");
  }

  const headers = new Headers({ Location: new URL("/admin/", request.url).toString() });
  headers.append("Set-Cookie",
    `cf_lab_session=${jwt}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600`);
  headers.append("Set-Cookie", CLEAR_STATE);
  return new Response(null, { status: 302, headers });
}
