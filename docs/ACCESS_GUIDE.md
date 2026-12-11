# VexTunnel Domain, SSL & Access Setup Guide

VexTunnel keeps its Subscription Portal strictly bound to `127.0.0.1:8088` (returning `404` on `/`) so your admin/user surface is never directly exposed on `0.0.0.0:8088`. Run `sudo vex` → Option **15 (`Domain, SSL & Access Setup`)** to configure, inspect, or update your access setup atomically with automatic config rollback.

---

## 1. Access Modes Overview

| Mode | Option `15` Choice | Sub Link Path | Portal Exposure | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Cloudflare Zero Trust (`cloudflared`) [Recommended]** | `1` | `https://sub.<domain>/sub/<token>` | Loopback `127.0.0.1:8088` via outbound Tunnel (`expose_via_ingress: false`) | Clean decoupling of VPN host & sub portal; zero open portal ports; easiest domain/subdomain changes |
| **Single-Domain All-in-One** | `2` | `https://<domain>[:port]/sub/<token>` | In-process `/sub/` dispatch on `ws`/`wss` (`expose_via_ingress: true`, `/` returns `404`) | Running VPN + Sub Link on a single domain without `cloudflared` |
| **No-Domain / IP-Only** | `3` | `http://<VPS_IP>/sub/<token>` or `127.0.0.1:8088` | Port `80` ingress (`expose_via_ingress: true`) or localhost-only (`false`) | Testing or IP-only deployments without owning a domain |

---

## 2. Initial Setup: Cloudflare Zero Trust (`Option 15 -> 1`) [Recommended]

1. **Create DNS `A` Record for VPN Connections:**
   - In Cloudflare DNS, add an `A` record (e.g. `vpn.example.com` → `<VPS_PUBLIC_IP>`).
   - **Gray Cloud (DNS Only):** Use for direct WebSocket/SSH (`:80`, `:443`, `direct_ssh`) or custom ports without Cloudflare proxy limits.
   - **Orange Cloud (Proxied):** Use on Cloudflare CDN HTTP/HTTPS ports (`80`, `443`, `2053`, `2083`, `2087`, `2096`, `8443`). If using **WSS** behind Cloudflare **Full (Strict)** SSL, install a TLS cert on your VPS covering `vpn.example.com` (see wildcard tip below).
2. **Create a Cloudflare Zero Trust Tunnel:**
   - Open **Cloudflare Zero Trust → Networks → Tunnels → Create a tunnel (`Cloudflared`)**.
   - Copy the **Tunnel Token**.
   - Add a **Public Hostname**:
     - Subdomain + Domain: e.g. `sub.example.com`
     - Service Type: `HTTP`
     - URL: `127.0.0.1:8088`
3. **Run the VexTunnel Wizard:**
   - Run `sudo vex` → **15** → **1 (`Cloudflare Zero Trust`)**.
   - Enter **VPN Host domain** (e.g. `vpn.example.com`).
   - Enter **Sub Link Base URL** (e.g. `https://sub.example.com`).
   - Paste the **Cloudflare Tunnel Token** (VexTunnel downloads `cloudflared` if missing and installs the systemd service without logging the token).
4. **Optional WSS Wildcard Certificate Tip:**
   - If you also run a `wss` listener on `:443` behind Cloudflare **Full (Strict)** SSL, issue or paste a **wildcard Cloudflare Origin Certificate** covering `*.example.com` (and `example.com`) via **Option 15 → 4 → 2**.
   - Option `15` checks `CertMatchesHostname` against your active `VPN Host` and prints `[WARN]` if the active WSS certificate does not cover it (which would trigger Cloudflare **Error 526**).

---

## 3. Changing Domains Later (`Option 15 -> 4`)

Use `sudo vex` → **15** → **4 (`Manage / Update Current Access`)** to update domains, certificates, or tunnels without re-entering unrelated settings:

### A. Same Cloudflare Account (Change Subdomain or Domain Without Touching Tunnel Token)
1. In **Cloudflare Zero Trust → Tunnels → Public Hostname**, update the hostname from `old-sub.example.com` to `new-sub.newdomain.com` pointing to `http://127.0.0.1:8088`.
2. On your VPS, run `sudo vex` → **15** → **4** → **1 (`Update VPN Host / Sub Link URL Only`)**.
3. Press `Enter` to keep `VPN Host` (or type a new one), then enter `https://new-sub.newdomain.com` for `Sub Link Base URL`.
   - Note: `cloudflared` stays running untouched with the same tunnel token. (You can also re-run `15 -> 1` and leave the Tunnel Token blank.)

### B. Switching Cloudflare Account / Creating a New Tunnel
1. Create the new tunnel in the target Cloudflare Zero Trust account (`sub.<domain> -> http://127.0.0.1:8088`) and copy the new token.
2. Run `sudo vex` → **15** → **4** → **3 (`Replace or Uninstall cloudflared Tunnel`)** → **1 (`Replace with a new Cloudflare Tunnel Token`)** and paste the new token. VexTunnel automatically uninstalls the old `cloudflared` systemd service first and installs the new token cleanly.
3. Run `sudo vex` → **15** → **4** → **1** if your `VPN Host` or `Sub Link Base URL` also changed.

### C. Changing the VPN Host Domain
1. Point the new DNS `A` record (e.g. `vpn2.example.com`) to your VPS public IP in Cloudflare DNS.
2. Run `sudo vex` → **15** → **4** → **1** and update `VPN Host` (press `Enter` to keep `Sub Link Base URL`).
3. If you run a `wss` listener and your certificate is not a wildcard covering the new domain (Option `15` displays a `[WARN]`), rotate the certificate via `sudo vex` → **15** → **4** → **2 (`Update / Rotate WSS TLS Certificate`)**. This updates only the `wss` listener certificate and preserves your Zero Trust `public_base_url` and `expose_via_ingress: false` setting.

---

## 4. Switching Between Modes

- **Zero Trust → Single-Domain (`Option 15 -> 2`) or IP-Only (`Option 15 -> 3`):**
  1. Run `sudo vex` → **15** → **4** → **3** → **2 (`Uninstall cloudflared service`)** to remove the `cloudflared` systemd service cleanly (and delete the unused tunnel in the Cloudflare Zero Trust Dashboard).
  2. Configure **Option 15 → 2** (Single-Domain HTTPS) or **Option 15 → 3** (No-Domain / IP-Only).
  3. If enabling `wss` on a new port (e.g. `443` or `8443`), run **Option 14 → 3 (`Apply Firewall`)** and open that TCP port in your cloud provider's security group/firewall.
- **Single-Domain / IP-Only → Zero Trust (`Option 15 -> 1`):**
  1. Run `sudo vex` → **15** → **1** and enter your VPN host, Sub Link URL, and Tunnel Token.
  2. VexTunnel sets `portal.expose_via_ingress: false` automatically so the portal is reachable only via your Cloudflare Tunnel (`127.0.0.1:8088`).

---

## 5. Direct Reverse Proxy Rate-Limit Hardening (Nginx / Caddy without Cloudflare)

Because the Subscription Portal trusts `CF-Connecting-IP` on loopback connections from `cloudflared`, any direct reverse proxy on the same host (Nginx or Caddy **not** fronted by Cloudflare) MUST overwrite `CF-Connecting-IP` with the verified peer IP so untrusted clients cannot spoof the header or collide in a single `127.0.0.1` rate-limit bucket:

- **Nginx:** `proxy_set_header CF-Connecting-IP $remote_addr;`
- **Caddy:** `header_up CF-Connecting-IP {remote_host}`
