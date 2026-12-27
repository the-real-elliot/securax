#!/usr/bin/env bash
set -euo pipefail

# SECURAX — Oracle Cloud Always Free (Ubuntu 22.04/24.04) Bootstrap Script
# Runs TimescaleDB (PostgreSQL 16) + Redis 7 + API + Web + Caddy Auto-HTTPS.
# Exposes ONLY ports 80 and 443 publicly.

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root: sudo bash deploy/oracle/setup-oracle.sh"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/.env"

echo "=== SECURAX Oracle Cloud Setup ==="

# 1. Ensure curl & openssl exist
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates openssl gnupg lsb-release >/dev/null

# 2. Add 2 GB swap on small instances (e.g., AMD E2.1.Micro 1 GB RAM)
MEM_MB="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)"
SWAP_MB="$(awk '/SwapTotal/ {print int($2/1024)}' /proc/meminfo)"
if [ "${MEM_MB}" -lt 3072 ] && [ "${SWAP_MB}" -lt 1024 ] && [ ! -f /swapfile ]; then
  echo "[1/5] Low RAM detected (${MEM_MB} MB) — creating 2 GB swapfile..."
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
else
  echo "[1/5] Memory check OK (${MEM_MB} MB RAM, ${SWAP_MB} MB swap)."
fi

# 3. Install Docker Engine + Compose plugin if missing
if ! command -v docker >/dev/null 2>&1; then
  echo "[2/5] Installing Docker Engine..."
  curl -fsSL https://get.docker.com | sh >/dev/null
  systemctl enable --now docker
else
  echo "[2/5] Docker already installed."
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "Docker Compose v2 plugin missing; installing..."
  apt-get install -y -qq docker-compose-plugin >/dev/null
fi

# 4. Open TCP 80 & 443 in OS firewall (Oracle Ubuntu images ship restrictive iptables rules)
echo "[3/5] Opening TCP 80 and 443 in OS firewall..."
if command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 80 -j ACCEPT
  iptables -C INPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 443 -j ACCEPT
  iptables -C INPUT -p udp --dport 443 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 443 -j ACCEPT
  if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save >/dev/null 2>&1 || true
  elif [ -d /etc/iptables ]; then
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
  fi
fi
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 80/tcp >/dev/null || true
  ufw allow 443/tcp >/dev/null || true
  ufw allow 443/udp >/dev/null || true
fi

# 5. Generate deploy/oracle/.env (if not already present)
if [ -f "${ENV_FILE}" ]; then
  echo "[4/5] Using existing ${ENV_FILE} (delete it to regenerate)."
else
  echo "[4/5] Configuring ${ENV_FILE}..."
  DETECTED_IP="$(curl -fsS --max-time 6 https://api.ipify.org || curl -fsS --max-time 6 https://ifconfig.me || echo "")"
  DEFAULT_DOMAIN=""
  if [ -n "${DETECTED_IP}" ]; then
    DEFAULT_DOMAIN="${DETECTED_IP}.sslip.io"
  fi

  read -r -p "Domain for HTTPS [${DEFAULT_DOMAIN:-enter-your-domain}]: " INPUT_DOMAIN
  DOMAIN="${INPUT_DOMAIN:-${DEFAULT_DOMAIN}}"
  if [ -z "${DOMAIN}" ]; then
    echo "Error: A domain (or <PUBLIC_IP>.sslip.io) is required for automatic HTTPS."
    exit 1
  fi

  read -r -p "Platform admin email [admin@securax.io]: " INPUT_EMAIL
  ADMIN_EMAIL="${INPUT_EMAIL:-admin@securax.io}"

  read -r -s -p "Platform admin password (min 12 chars, blank = auto-generate): " INPUT_PASS
  echo ""
  if [ -z "${INPUT_PASS}" ]; then
    ADMIN_PASS="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"
    GENERATED_PASS="yes"
  elif [ "${#INPUT_PASS}" -lt 12 ]; then
    echo "Error: Password must be at least 12 characters."
    exit 1
  else
    ADMIN_PASS="${INPUT_PASS}"
    GENERATED_PASS="no"
  fi

  read -r -s -p "GEMINI_API_KEY (optional, hidden input, press Enter to skip): " INPUT_GEMINI
  echo ""

  PG_PASS="$(openssl rand -hex 24)"
  MASTER_SEC="$(openssl rand -hex 32)"
  JWT_SEC="$(openssl rand -hex 32)"
  GW_SEC="$(openssl rand -hex 32)"

  umask 077
  cat > "${ENV_FILE}" <<EOF
SECURAX_DOMAIN=${DOMAIN}
POSTGRES_PASSWORD=${PG_PASS}
AEGIS_MASTER_SECRET=${MASTER_SEC}
AEGIS_JWT_SECRET=${JWT_SEC}
AEGIS_GATEWAY_SIGNING_SECRET=${GW_SEC}
AEGIS_PLATFORM_OWNER_EMAIL=${ADMIN_EMAIL}
AEGIS_PLATFORM_OWNER_PASSWORD=${ADMIN_PASS}
GEMINI_API_KEY=${INPUT_GEMINI}
EOF
  chmod 600 "${ENV_FILE}"

  echo ""
  echo "Saved secrets to ${ENV_FILE} (chmod 600)."
  echo "Admin Email: ${ADMIN_EMAIL}"
  if [ "${GENERATED_PASS}" = "yes" ]; then
    echo "Generated Admin Password (SAVE THIS NOW): ${ADMIN_PASS}"
  fi
fi

# 6. Build and launch stack
echo "[5/5] Building and starting SECURAX containers (first build takes 2-5 min)..."
docker compose -f "${SCRIPT_DIR}/docker-compose.yml" --env-file "${ENV_FILE}" up -d --build

DOMAIN_VAL="$(grep '^SECURAX_DOMAIN=' "${ENV_FILE}" | cut -d= -f2-)"
echo ""
echo "Waiting for API health check..."
for i in $(seq 1 30); do
  if curl -fsS --max-time 3 "https://${DOMAIN_VAL}/health" >/dev/null 2>&1; then
    echo "LIVE HTTPS CHECK PASSED: https://${DOMAIN_VAL}/health"
    break
  fi
  sleep 4
done

echo ""
echo "=== DONE ==="
echo "Website & Console : https://${DOMAIN_VAL}"
echo "Admin Sign-In     : https://${DOMAIN_VAL}/login"
echo "Reminder          : Make sure Oracle Cloud VCN Security List allows Ingress TCP 80 and 443 from 0.0.0.0/0."
echo "View logs         : sudo docker compose -f deploy/oracle/docker-compose.yml --env-file deploy/oracle/.env logs -f"
