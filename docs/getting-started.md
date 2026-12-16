---
title: "Getting Started with Flaron"
description: "Install Flaron, bootstrap your first node, add a domain, and verify everything works."
difficulty: "beginner"
tags:
  - "installation"
  - "quickstart"
  - "bootstrap"
---

# Getting Started with Flaron

Flaron is a self-hosted edge CDN built as a single Go binary that handles DNS, HTTPS proxying, TLS certificates, WAF, caching, and analytics. This guide walks you through installing it, bootstrapping your first node, adding a domain, and verifying traffic flows.

## What You'll Need

- A Linux server (Debian 12+ recommended) with a public IPv4 address
- Root or sudo access
- Ports 53 (DNS), 80 (HTTP redirect), 443 (HTTPS), 4647 (Raft), and 4648 (admin) available
- A domain name with NS records pointing to your server's IP
- 2 GB RAM minimum (4 GB recommended)

## 1. Install the Binary

Flaron ships as a `.deb` package. Download the latest release and install it:

```bash
dpkg -i flaron_0.2.0_amd64.deb
```

This installs:

- `/usr/local/bin/flaron`: the binary
- `/etc/flaron/`: configuration directory
- `/var/lib/flaron/`: data directory (bbolt databases, certificates, GeoIP)
- A systemd unit file for the `flaron` service
- A dedicated `flaron` system user

Verify the installation:

```bash(no-numbers)
flaron version
```

```text
flaron v0.2.0 linux/amd64
```

## 2. Prepare the Environment File

Flaron reads its configuration from environment variables. Create `/etc/flaron/flaron.env`:

```bash
FLARON_NODE_ID=edge-1
FLARON_NODE_SECRET=<generate with: openssl rand -hex 32>
FLARON_DATA_DIR=/var/lib/flaron
FLARON_LOG_LEVEL=info
FLARON_LOG_FORMAT=json
```

`FLARON_NODE_ID` is a short, unique name for this node (e.g., `edge-1`, `edge-us-east`). `FLARON_NODE_SECRET` is a 32-byte hex string used to encrypt TLS private keys at rest. Generate one and keep it safe.

> [!IMPORTANT]
> The node secret encrypts all domain private keys on this node. If you lose it, you lose access to the encrypted certificates. Back it up securely.

See [Configuration Reference](configuration.md) for the full list of environment variables.

## 3. Create the Import Config

Flaron bootstraps from a YAML config file that defines your origins, domains, DNS zones, and initial admin user. Create `import.yaml`:

```yaml
admin_email: admin@example.com
prefer_ipv6_origins: true

users:
  - username: admin
    password: your-secure-password-here
    role: admin
    allowed_domains: "*"

origin_servers:
  web:
    v4: 203.0.113.10
    v6: 2001:db8::10

edge_ips:
  primary: 198.51.100.1
edge_ips_v6:
  primary: 2001:db8:1::1

use_central_nameservers: true
central_ns_domain: example.com
dns_ttl: 300

proxy_domains:
  web:
    - domain: app.example.com
      origin: 203.0.113.10
      websocket: false

dns_zones:
  example.com:
    proxied: true
```

The `origin_servers` section maps friendly names to upstream IP addresses. The `proxy_domains` section tells Flaron which hostnames to proxy and where to send the traffic. The `dns_zones` section defines which zones Flaron serves authoritatively.

## 4. Bootstrap the First Node

Run `flaron init` to create a single-node Raft cluster and import your config:

```bash(no-numbers)
FLARON_CONFIG=import.yaml flaron init
```

This does several things:

1. Starts a single-node Raft cluster (the node elects itself leader)
2. Imports all origins, domains, DNS zones, and records from the YAML file
3. Generates self-signed TLS certificates for every domain (so HTTPS works immediately)
4. Begins listening on all ports

> [!TIP]
> Self-signed certificates are temporary. Flaron's ACME subsystem will automatically replace them with Let's Encrypt certificates via DNS-01 challenges. This typically takes a few minutes per domain.

## 5. Start the Service

If you bootstrapped manually, enable and start the systemd service:

```bash
systemctl enable flaron
systemctl start flaron
```

Watch the logs to confirm startup:

```bash(no-numbers)
journalctl -u flaron --no-pager -f
```

You should see:

```text
"listening on :53"
"listening on :443"
"listening on :80"
"subsystems started"
```

## 6. Verify It Works

### Health Check

```bash(no-numbers)
curl -s localhost:4648/health | jq .
```

```json(compact)
{
  "status": "healthy",
  "raft": {
    "state": "Leader",
    "voters": 1
  }
}
```

### DNS Resolution

If you've configured `app.example.com` in your import config:

```bash(no-numbers)
dig @localhost app.example.com A +short
```

This should return the edge IP you configured in `edge_ips`.

### HTTPS Proxy

```bash(no-numbers)
curl -sk --resolve "app.example.com:443:127.0.0.1" \
  -o /dev/null -w "%{http_code}" \
  "https://app.example.com/"
```

A `200` means the request was proxied to your origin and returned successfully. You'll see a TLS warning because the certificate is still self-signed. This resolves automatically once ACME issuance completes.

### Admin UI

Access the admin interface via SSH tunnel (port 4648 is not exposed publicly by default):

```bash(no-numbers)
ssh -L 4648:localhost:4648 root@your-server-ip
```

Then open `http://localhost:4648` in your browser and log in with the credentials from your import config.

## 7. Add a Domain via the Admin API

Once the cluster is running, you can add domains without touching config files. From the node (or via SSH tunnel):

```bash
curl -X POST http://localhost:4648/api/v1/domains \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "Cookie: __Host-session=<your-session-cookie>" \
  -d '{
    "domain": "blog.example.com",
    "origin": "203.0.113.10",
    "websocket": false,
    "waf_enabled": true,
    "cache_enabled": true
  }'
```

The change replicates via Raft to all cluster nodes within seconds. Flaron automatically:

- Creates GeoDNS records for the new domain
- Issues a self-signed cert (HTTPS works immediately)
- Begins ACME DNS-01 issuance for a Let's Encrypt cert
- Distributes the real cert to all nodes once issued

## What's Next

- **[Clustering](clustering.md)**: Add more nodes for fault tolerance and geographic distribution
- **[Configuration](configuration.md)**: Full reference for all environment variables and feature flags
- **[Architecture](architecture.md)**: How Flaron's subsystems fit together
- **[Security](security.md)**: mTLS, WAF, cert management, and admin auth
- **[Admin API](admin-api.md)**: Full API reference for programmatic management
- **[Operations](operations.md)**: Day-to-day operations, monitoring, backup, and upgrades
