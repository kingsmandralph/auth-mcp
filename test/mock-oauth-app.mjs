// Minimal mock OAuth-style login app used by test/selftest.mjs.
import http from "node:http";

export async function startMockApp() {
  const emails = ["account-a@example.com", "account-b@example.com"];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname === "/login") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><title>Mock App Login</title>
        <h1>Mock App Login</h1>
        <a id="google" href="/oauth/google">Sign in with Google</a>
        <form method="post" action="/email-login">
          <input name="email" placeholder="Email">
          <button>Continue</button>
        </form>`);
      return;
    }
    if (url.pathname === "/oauth/google") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><title>Sign in - Google Accounts</title>
        <div data-auth-provider="google">
          <h1>Choose an account</h1>
          ${emails.map((e) => `<div><a href="/oauth/callback?email=${encodeURIComponent(e)}">${e}</a></div>`).join("")}
          <button>Use another account</button>
        </div>`);
      return;
    }
    if (url.pathname === "/oauth/callback") {
      const email = url.searchParams.get("email") || "";
      res.writeHead(302, {
        "Set-Cookie": `app_session=${encodeURIComponent(email)}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax`,
        Location: "/app",
      });
      res.end();
      return;
    }
    if (url.pathname === "/app") {
      const cookie = req.headers.cookie || "";
      const match = /app_session=([^;]+)/.exec(cookie);
      const email = match ? decodeURIComponent(match[1]) : "";
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(email
        ? `<!doctype html><title>Mock App</title><h1>Logged in as ${email}</h1><a href="/signout">Sign out</a>`
        : `<!doctype html><title>Mock App Login</title><h1>Mock App Login</h1><a href="/oauth/google">Sign in with Google</a>`);
      return;
    }
    if (url.pathname === "/api/me") {
      const cookie = req.headers.cookie || "";
      const match = /app_session=([^;]+)/.exec(cookie);
      const email = match ? decodeURIComponent(match[1]) : null;
      res.writeHead(email ? 200 : 401, { "Content-Type": "application/json" });
      res.end(JSON.stringify(email ? { email } : { error: "unauthorized" }));
      return;
    }
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("not found");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
