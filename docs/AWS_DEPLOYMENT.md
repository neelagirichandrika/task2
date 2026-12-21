# AWS Deployment Guide (Phase 11)

This guide deploys **SecureVault API** on AWS with HTTPS/TLS, a private database network, least-privilege firewall rules, and zero hardcoded secrets.

> **Honesty Note:** Because I do not have access to your AWS account, **you** execute these steps in your own AWS Console and record your real deployment URL and screenshots.

---

## 1. Architecture Overview

### Internship / Low-Cost Deployment (EC2 + Docker Compose + Caddy HTTPS)
```text
Internet (HTTPS :443)
        │
        ▼
[ AWS Security Group: allow 443, 80, and 22 (My IP only) ]
        │
        ▼
[ EC2 Ubuntu 24.04 LTS ]
  └── Docker internal bridge network (securevault_internal)
       ├── proxy (Caddy 2)      ── Automatic Let's Encrypt TLS, drops Server header
       ├── api   (FastAPI)      ── Non-root, read-only rootfs, cap_drop ALL (no public port)
       └── db    (PostgreSQL 16)── Persistent EBS volume (no public port 5432!)
```

### Recommended Production Upgrade (Talking Point for Interviews & Report)
If this project moved from internship demo to enterprise production:
- **Compute:** Amazon **ECS Fargate** (serverless containers, auto-scaling, no OS patching)
- **Database:** Amazon **RDS for PostgreSQL** in private subnets (automated backups, Multi-AZ, encryption at rest via KMS)
- **Secrets & Keys:** **AWS Secrets Manager** (DB password, JWT secret) + **AWS KMS** envelope encryption for the AES-256 master key
- **Edge & TLS:** **Application Load Balancer** (ACM TLS certificate) + **AWS WAF** (distributed rate limiting & managed SQLi rules)
- **Observability:** **Amazon CloudWatch** logs, metrics, and alarms

---

## 2. Step 1: Set Up AWS Billing Safety First

1. Sign in to the AWS Console → open **Billing and Cost Management → Budgets**.
2. Create a **Zero-Spend Budget** (or \$5 monthly alert) with your email address so you get alerted immediately if anything exceeds Free Tier limits.

---

## 3. Step 2: Launch an EC2 Instance

1. Go to **EC2 → Launch instance**.
2. **Name:** `securevault-api-server`
3. **AMI:** Ubuntu Server 24.04 LTS (64-bit x86)
4. **Instance type:** `t3.micro` or `t2.micro` *(check Free Tier eligibility badge in your AWS region)*
5. **Key pair:** Create new key pair (`.pem`), save safely on your PC *(NEVER commit `.pem` to GitHub!)*
6. **Network / Firewall (Security Group) — Strict Inbound Rules:**

| Type | Port | Source | Why |
|---|---|---|---|
| SSH | `22` | **My IP** (NOT `0.0.0.0/0`) | Admin access only from your network |
| HTTP | `80` | `0.0.0.0/0` | Required for Let's Encrypt TLS challenge & HTTP→HTTPS redirect |
| HTTPS | `443` | `0.0.0.0/0` | Encrypted client API traffic |

   - **DO NOT** open port `5432` (PostgreSQL).
   - **DO NOT** open port `8000` (Uvicorn/FastAPI stays internal behind Caddy).
7. **Storage:** 15–20 GiB `gp3` volume (encrypted EBS volume enabled).
8. Click **Launch instance** and note its **Public IPv4 address**.

---

## 4. Step 3: Point a Free Domain to Your EC2 IP (for HTTPS)

Let's Encrypt issues free TLS certificates for domain names (not raw IPs).
- Use your own domain **or** a free subdomain (e.g., [DuckDNS](https://www.duckdns.org/)) and point an `A` record to your EC2 Public IPv4 address.
- Example: `your-name-vault.duckdns.org` → `<EC2_PUBLIC_IP>`.

---

## 5. Step 4: Connect via SSH & Install Docker

From **Windows PowerShell**:
```powershell
ssh -i "C:\path\to\your-key.pem" ubuntu@<EC2_PUBLIC_IP>
```

Once connected to Ubuntu, run:
```bash
sudo apt-get update && sudo apt-get upgrade -y
sudo apt-get install -y git docker.io docker-compose-v2
sudo usermod -aG docker ubuntu
newgrp docker
docker --version
docker compose version
```

---

## 6. Step 5: Clone Your Repository & Create Production `.env`

```bash
git clone https://github.com/neelagirichandrika/task2.git
cd task2
cp .env.example .env
```

Generate **brand-new production secrets** directly on the EC2 server (do NOT reuse dev keys!):
```bash
python3 -c "import secrets, base64; print('DB_PW=' + secrets.token_urlsafe(24)); print('AES_KEY=' + base64.b64encode(secrets.token_bytes(32)).decode()); print('JWT_KEY=' + secrets.token_urlsafe(48))"
```

Edit `.env` (`nano .env`) and set:
- `ENVIRONMENT=production`
- `ENABLE_DOCS=false` *(set `true` temporarily only while taking Swagger screenshots, then switch back to `false`)*
- `DOMAIN_NAME=your-name-vault.duckdns.org`
- `POSTGRES_USER=securevault_user`
- `POSTGRES_PASSWORD=<DB_PW>`
- `POSTGRES_DB=securevault`
- `DATABASE_URL=postgresql+psycopg://securevault_user:<DB_PW>@db:5432/securevault`
- `AES_MASTER_KEY=<AES_KEY>`
- `JWT_SECRET_KEY=<JWT_KEY>`

Restrict `.env` file permissions:
```bash
chmod 600 .env
```

---

## 7. Step 6: Start the Production Stack

```bash
docker compose -f docker-compose.prod.yml up --build -d
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml logs -f proxy
```

Once Caddy prints `certificate obtained successfully`, test from your laptop:
```powershell
curl https://your-name-vault.duckdns.org/health
```
Expected response:
```json
{"status":"ok","service":"SecureVault API","database":"connected","version":"1.0.0"}
```

Also verify HTTP response headers include `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store`:
```powershell
curl -I https://your-name-vault.duckdns.org/health
```

---

## 8. Step 7: Cost-Safety Cleanup (After Your Internship Evaluation)

When you are finished demonstrating the live cloud deployment:
1. On EC2: `docker compose -f docker-compose.prod.yml down`
2. In **AWS Console → EC2 → Instances**: select your instance → **Instance state → Terminate instance**.
3. Verify **Volumes** and **Elastic IPs** have no leftover unattached resources.
