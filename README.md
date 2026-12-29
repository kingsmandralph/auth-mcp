# auth-mcp

A local MCP server that brokers **persistent, isolated browser sessions** for multiple accounts — so an AI agent can use pre-authenticated identities without ever seeing passwords, cookies, or tokens.

Built for authorized security testing, multi-account QA, and any workflow where an agent needs to act as "Account A", "Account B", or a signed-out guest.

## What it does

- **Slots**: each slot is one named browser profile (e.g. `slot-1` → `alice@example.com`, `slot-2` → `bob@example.com`).
- **Persistent Chromium profiles**: one profile directory per slot, stored on disk, so Google/SSO sessions survive restarts.
- **Secret boundary**: passwords and TOTP seeds live in `secrets.json` (or env vars) and are used only inside the server. `auth_status`, snapshots, and HTTP results never return passwords, cookies, or tokens.
- **SSO helper**: `auth_login` clicks "Sign in with Google" (including custom `div[aria-label="Continue with Google"]` buttons), selects the slot's account, handles consent screens, and fills stored password/TOTP if configured.
- **Authenticated browsing/API**: `auth_open`, `auth_snapshot`, `auth_click`, `auth_fill`, `auth_press`, `auth_wait`, `auth_evaluate`, and `auth_http` use the slot's live cookies.
- **Multi-process safety**: file locks per slot (for MCP clients that spawn one server process per worker), idle auto-close, and isolated profiles.

## Tools

| Tool | Purpose |
|---|---|
| `auth_status` | List slots, lock state, whether password/TOTP is configured, last login summary |
| `auth_login` | Open a login page, click Google SSO, choose the slot account, handle consent / stored password / TOTP |
| `auth_open` | Navigate a slot's browser to a URL and return title, URL, text, and interactive elements (`e1`, `e2`, …) |
| `auth_snapshot` | Return the current page snapshot |
| `auth_click` | Click by ref, CSS selector, visible text, or accessible name |
| `auth_fill` | Fill a field by ref, selector, label, or placeholder; optional submit target |
| `auth_press` | Press a key |
| `auth_wait` | Wait for milliseconds or for text to appear |
| `auth_http` | Send an HTTP request with the slot's browser cookies (Set-Cookie values redacted) |
| `auth_evaluate` | Evaluate a JavaScript expression in the current page |
| `auth_close` | Close the slot's browser context and release its lock |

## Requirements

- Node.js **20+**
- `playwright` (installed via npm) and a Chromium build (`npx playwright install chromium`)
- A desktop/Xvfb if you want to bootstrap Google logins manually in a visible browser

## Install

```bash
git clone <this repo> auth-mcp
cd auth-mcp
npm install
npx playwright install chromium
```

## Configure slots

```bash
cp slots.example.json slots.json
cp secrets.example.json secrets.json
chmod 600 secrets.json
```

`slots.json`:

```json
{
  "proxy": "",
  "headless": true,
  "userAgent": "",
  "extraHeaders": {},
  "idleCloseSeconds": 900,
  "slots": [
    {
      "id": "slot-1",
      "label": "Account A",
      "email": "account-a@example.com",
      "profile": "profiles/slot-1"
    }
  ]
}
```

- `proxy`: optional proxy URL, e.g. `http://127.0.0.1:8080` (works well with a local mitmproxy capture setup). Empty = direct.
- `headless`: `true` by default. Set `false` (with `DISPLAY`, e.g. under Xvfb or WSLg) if a target rejects headless browsers.
- `userAgent`: optional. Empty uses Playwright's default; set a normal Chrome UA if a target's API/WAF rejects unusual UA strings.
- `extraHeaders`: optional JSON headers added to all browser/`auth_http` requests (e.g. a test identification header).
- `idleCloseSeconds`: close a slot browser and release its lock after inactivity (default 900).

`secrets.json` (optional — only needed for hands-off relogin):

```json
{
  "slot-1": { "password": "…", "totpSecret": "BASE32SECRET" }
}
```

Password/TOTP can also be supplied with env vars:
`AUTH_SLOT_1_PASSWORD`, `AUTH_SLOT_1_TOTP` (slot id uppercased, `-` → `_`).

## Bootstrap Google/SSO logins once

Each slot needs its own persistent profile with one Google account signed in. Run a visible Chrome window per slot:

```bash
google-chrome \
  --user-data-dir="$PWD/profiles/slot-1" \
  --no-first-run --no-default-browser-check --new-window \
  https://accounts.google.com/
```

Sign in as `account-a@example.com`, complete 2FA/passkeys, then **close the window completely** before using the slot. Repeat for `slot-2`, `slot-3`, etc.

Notes:
- Use a normal desktop Chrome (or the same Chromium family) so the profile is writable; if a container later writes root-owned files to the profile, `chown -R` it back to your user before reopening manually.
- On WSL, run the command from the WSL shell (not Windows Chrome) so the profile stays in the WSL filesystem.
- Google may bind a session to the browser profile; keep the persistent profile rather than copying cookies out.

## Register with your MCP client

Example (Claude Desktop / Cursor / generic stdio MCP client):

```json
{
  "mcpServers": {
    "auth": {
      "command": "node",
      "args": ["/absolute/path/to/auth-mcp/server.mjs"],
      "env": {
        "AUTH_MCP_HOME": "/absolute/path/to/auth-mcp"
      }
    }
  }
}
```

Environment variables:

| Variable | Meaning |
|---|---|
| `AUTH_MCP_HOME` | Data directory containing `slots.json`, `secrets.json`, `profiles/`, `locks/`, `state/` (defaults to the server script directory; `AUTH_MCP_BASE` is accepted as an alias) |
| `AUTH_MCP_PROXY` | Override `proxy` in `slots.json`; empty string disables |
| `AUTH_MCP_HEADLESS` | Override `headless` (`"false"` for headed) |

## Example agent workflow

```text
auth_status
auth_login   slot=slot-1  url=https://app.example.com/login
auth_snapshot slot=slot-1
auth_http     slot=slot-1 method=GET url=https://api.example.com/api/users/current
auth_close   slot=slot-1
```

For a multi-account authorization check, log in `slot-1` and `slot-2`, then compare the same endpoint across both slots. For guest checks, use a fresh profile/slot without signing in.

## Security model

- The server owns browser profiles; the agent only receives page text, interactive element refs, and HTTP bodies.
- `auth_http` redacts `Set-Cookie` response headers.
- Snapshots omit input values for `type="password"`.
- `secrets.json`, `slots.json`, profiles, locks, state, and screenshots are gitignored.
- **Authorized use only.** Test only accounts and targets you own or are explicitly permitted to test. Do not use this to bypass a target's registration policy, CAPTCHA/anti-bot checks, or provider terms of service. Google/Apple/Microsoft account creation and verification are out of scope — this tool only reuses accounts you legitimately control.

## Target compatibility notes

- **Slow SPAs**: `auth_open` waits for visible text, and `auth_login` waits up to 25s for the Google button. If a page renders late, follow with `auth_wait` or another `auth_snapshot`.
- **Custom SSO buttons**: supports `<button>/<a>` plus custom elements like `<div aria-label="Continue with Google">` and `LoginButton`-style classes. If a target uses a different label/provider, use `auth_snapshot` then `auth_click` by ref/text.
- **Strict API Gateways**: some APIs return empty HTTP 400 for non-browser User-Agent strings (e.g. if you prepend a scanner/test prefix). Use a normal browser UA plus an identification header in `extraHeaders`; verify which headers the target accepts.
- **Google verification**: if Google asks for a password/2FA/CAPTCHA or says "this browser may not be secure", `auth_login` returns `needsManual: true` with the reason and snapshot rather than trying to bypass it. Complete the step manually in the persistent profile or try another slot.
- **Session cookies**: profiles persist persistent cookies; session-only target cookies can be lost when the browser closes. Google SSO cookies typically persist, so `auth_login` can re-establish the target session.

## Docker

```bash
docker build -t auth-mcp .
docker run --rm -it \
  -v "$PWD/data:/data" \
  -v /tmp/.X11-unix:/tmp/.X11-unix \
  -e DISPLAY="\$DISPLAY" \
  auth-mcp
```

Mount a directory containing `slots.json` (and optionally `secrets.json`) at `/data`; set `AUTH_MCP_HOME=/data` (default in the Dockerfile). For manual Google bootstrap, prefer networking a headed Chrome on the host with the same profile directory, or use `AUTH_MCP_HEADLESS=false` with an X display.

## Development

```bash
npm install
npm test
```

`test/selftest.mjs` starts a mock OAuth-style app, spawns `server.mjs` over stdio MCP, and verifies:
- tool discovery and slot status
- Google-style login for two isolated slots
- authenticated `auth_http` calls per slot
- cookie persistence across close/reopen
- `auth_fill` and slot locks

## License

MIT — see [LICENSE](LICENSE).
