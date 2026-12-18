# Un1x

A private, self-hosted web browser gateway built with [Ultraviolet](https://github.com/titaniumnetwork-dev/Ultraviolet), [BareMux](https://github.com/MercuryWorkshop/bare-mux), [Epoxy](https://github.com/MercuryWorkshop/epoxy-transport), and [wisp-js](https://github.com/MercuryWorkshop/wisp-js).

## Security & Hardening

This build is configured as a private instance rather than an open public relay:

- **Authentication (`ACCESS_TOKEN`)**: When set, all app routes and `/wisp/` WebSocket upgrades require signing in with a session cookie (`HttpOnly`, `SameSite=Strict`). `/healthz` remains open for platform health checks.
- **Origin check**: Validates WebSocket `Origin` headers against the request host (or `ALLOWED_ORIGINS`) to prevent cross-site WebSocket hijacking.
- **Wisp restrictions**: Uses `@mercuryworkshop/wisp-js/server` (replacing the deprecated `wisp-server-node`) with:
  - `allow_direct_ip = false`, `allow_private_ips = false`, `allow_loopback_ips = false`
  - `allow_udp_streams = false`
  - `port_whitelist = [80, 443]` (blocks mail, SSH, and arbitrary port scanning)
  - Hostname blocklist for `localhost`, `.local`, `.internal`, `metadata.google.internal`, plus any `BLOCKED_HOSTS`
  - DNS filtering via `DNS_SERVERS` (default: `1.1.1.3,1.0.0.3`, Cloudflare malware/security filtering)
  - Per-connection stream limits (`WISP_STREAM_LIMIT_PER_HOST`, `WISP_STREAM_LIMIT_TOTAL`)
- **Connection & rate limits**: Enforces per-IP and global concurrent WebSocket caps plus sliding-window rate limits on `/wisp/` upgrades and `/auth/login`.

## Features

- Ultraviolet + BareMux + Epoxy backend served over a single HTTP/WebSocket port (`/wisp/`)
- Built-in animated canvas backgrounds and custom wallpaper upload
- Multiple search engines (Google, DuckDuckGo, Bing)
- Ready for deployment on Node.js or Docker hosts

## Requirements

- Node.js 18 or newer
- A host that supports **Node.js and WebSockets** (and serves **HTTPS** in production so Service Workers can register)

## Run Locally

```bash
npm install
cp .env.example .env   # set ACCESS_TOKEN for non-local use
npm start
```

Then open `http://localhost:8080`.

> **Note:** After replacing `wisp-server-node` with `@mercuryworkshop/wisp-js`, run `npm install` once locally to regenerate `package-lock.json` before deploying with `npm ci`.

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | Port the HTTP/WebSocket server listens on |
| `HOST` | `0.0.0.0` | Interface to bind |
| `ACCESS_TOKEN` | _(empty)_ | Shared secret required to sign in and connect to `/wisp/` (auto-generated in `render.yaml`) |
| `ALLOWED_ORIGINS` | _(same host)_ | Optional comma-separated list of allowed WebSocket origins |
| `BLOCKED_HOSTS` | _(empty)_ | Optional comma-separated domain suffixes to block in Wisp |
| `DNS_SERVERS` | `1.1.1.3,1.0.0.3` | Comma-separated DNS servers for Wisp hostname resolution |
| `MAX_WS_PER_IP` | `4` | Max concurrent `/wisp/` WebSockets per client IP |
| `MAX_WS_TOTAL` | `50` | Max concurrent `/wisp/` WebSockets server-wide |
| `MAX_WS_UPGRADES_PER_MIN` | `30` | Max `/wisp/` upgrade attempts per IP per minute |
| `WISP_STREAM_LIMIT_PER_HOST` | `10` | Max open Wisp streams per destination hostname per connection |
| `WISP_STREAM_LIMIT_TOTAL` | `32` | Max total open Wisp streams per connection |

## Deploy

### Option 1: Docker / VPS

```bash
docker build -t un1x .
docker run -p 8080:8080 -e ACCESS_TOKEN="$(openssl rand -hex 24)" un1x
```

### Option 2: Render (Blueprint included)

1. Run `npm install` locally so `package-lock.json` matches `package.json`, then push to GitHub.
2. In Render, choose **New + -> Blueprint** and select your repository.
3. Render reads `render.yaml` and generates an `ACCESS_TOKEN` automatically (find it in the service's **Environment** tab to sign in).

> Check your hosting provider's Acceptable Use Policy before deploying network relay or proxy software on shared/free plans.

## Health Check

`GET /healthz` returns `200 OK` with `{ "status": "ok" }`.

## License

MIT
