# Getting Started with Flaron

Install Flaron, bootstrap your first node, open the Admin UI, and serve your first proxied site in under five minutes.

## Requirements

- **OS:** Linux (`amd64` or `arm64`, Debian 12+ / Ubuntu 22.04+ recommended)
- **Resources:** 1 GiB RAM minimum (`GOMEMLIMIT=700MiB` recommended on 1 GiB VPS nodes); 2–4 GiB recommended for heavy WAF + Comet disk caching
- **Ports:** `53` (UDP+TCP DNS), `80` (HTTP), `443` (HTTPS), `4647` (Raft mTLS), `4648` (Internal mTLS), `4649` (TCP+UDP Plasma Gossip)
- **Domain:** Delegate NS records for your zone to your edge node IPs to use built-in authoritative DNS and automatic ACME DNS-01 TLS

## 1. Install Flaron

Install the `.deb` package or build from source (`Go 1.26+`):

```sh
# From .deb release
sudo dpkg -i flaron_linux_amd64.deb

# Or build from source
go build -tags coraza.disabled_operators.inspectFile -o /usr/local/bin/flaron ./cmd/flaron
flaron version
```

## 2. Create Minimal Host Config (`/etc/flaron/flaron.env`)

Operational settings (sites, origins, DNS zones, cache quotas, log levels, sovereignty) live in Raft and hot-reload from the Admin UI. Your host env file only needs bootstrap identity, secrets, bind addresses, and mTLS certificates:

```sh
# /etc/flaron/flaron.env (chmod 0600)
FLARON_NODE_ID=edge-pop-1
FLARON_NODE_SECRET=<openssl rand -hex 32>
FLARON_PUBLIC_IP=198.51.100.10
FLARON_DATA_DIR=/var/lib/flaron

# Cluster mTLS (required for production; see docs/security.md)
FLARON_TLS_CERT=/etc/flaron/node.crt
FLARON_TLS_KEY=/etc/flaron/node.key
FLARON_CA_CERT=/etc/flaron/ca.crt

# Host-route the Admin UI on HTTPS :443
FLARON_ADMIN_HOST=admin.example.com

# Optional: GeoIP databases (city + ASN)
FLARON_GEOIP_PATH=/var/lib/flaron/GeoLite2-City.mmdb
FLARON_GEOIP_ASN_DB=/var/lib/flaron/GeoLite2-ASN.mmdb

# Initial admin account (used once during `flaron init`)
FLARON_ADMIN_USER=admin
FLARON_ADMIN_PASS=change-this-password
```

> **Single-node local dev without mTLS:** Omit `FLARON_TLS_*` and set `FLARON_CLUSTER_INSECURE=true` with `FLARON_INTERNAL_ADDR=127.0.0.1:4648`. Never use insecure mode on a public multi-node cluster.

> **Protect `FLARON_NODE_SECRET`:** It encrypts domain TLS private keys at rest on this node and never enters Raft. Back it up securely.

## 3. Bootstrap and Start

```sh
# One-time single-node cluster bootstrap (optionally add FLARON_CONFIG=/etc/flaron/import.yaml)
set -a && source /etc/flaron/flaron.env && set +a
flaron init
```

Once `flaron init` logs `flaron started`, stop it (`Ctrl+C`) and enable the systemd service for ongoing restarts (`flaron serve`):

```sh
sudo systemctl enable --now flaron
sudo systemctl status flaron
```

## 4. Open the Admin UI & Add Your First Site

1. Visit **`https://admin.example.com`** (or `http://127.0.0.1:4648` in local dev) and sign in with `FLARON_ADMIN_USER` / `FLARON_ADMIN_PASS`.
2. Go to **Settings & Access → Cluster Settings** and set your **Administrator / ACME Email** so Let's Encrypt automatically upgrades self-signed certs to trusted TLS certificates.
3. Go to **DNS & Routing → DNS Zones** and create `example.com`.
4. Go to **Backend Origins** and add your origin server (e.g., `origin-web` → `203.0.113.10:443`, TLS verify mode `Strict`).
5. Go to **Sites & Domains** and add `app.example.com` pointing to `origin-web`. Flaron automatically creates GeoDNS records, issues an immediate self-signed cert, and upgrades it via ACME DNS-01 in the background.

## 5. Verify Traffic & Health

```sh
# Authoritative DNS
dig @198.51.100.10 app.example.com A +short

# Edge health probe (returns 200 OK, or 503 when draining)
curl -H "Host: health.edge.internal" http://198.51.100.10/

# Live HTTPS proxy
curl -I https://app.example.com/
```

## Next Steps

- Join more PoPs across continents: [Clustering](clustering.md)
- Tune live Raft settings without SSH: [Configuration](configuration.md)
- Enable DNSSEC, Failover Pools & DDNS: [Authoritative DNS](dns.md)
- Add Comet disk media caching & Shield bot defense: [Edge Features](edge-features.md)
- Restrict traffic & TLS keys by jurisdiction: [Edge Sovereignty](sovereignty.md)
