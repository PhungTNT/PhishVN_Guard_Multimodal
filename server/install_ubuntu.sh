#!/usr/bin/env bash
set -euo pipefail
if [[ "$(id -u)" != "0" ]]; then echo 'Run as root: sudo bash server/install_ubuntu.sh YOUR_DOMAIN'; exit 1; fi
DOMAIN="${1:-}"
if [[ ! "$DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ || "$DOMAIN" != *.* ]]; then
  echo 'Usage: sudo bash server/install_ubuntu.sh scan.example.vn (DNS A record must point at server)' >&2; exit 1
fi
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip nginx rsync ca-certificates certbot python3-certbot-nginx
id -u phishvn >/dev/null 2>&1 || useradd --system --home-dir /var/lib/phishvn --shell /usr/sbin/nologin phishvn
install -d -o phishvn -g phishvn -m 0750 /opt/phishvn/current /var/lib/phishvn
# Copy without .git/ env/ cache/ test data. Keep source read-only to service.
rsync -a --delete --exclude='.git/' --exclude='.venv/' --exclude='__pycache__/' --exclude='output/' --exclude='tests/' --exclude='.env' "$SRC/" /opt/phishvn/current/
chown -R root:phishvn /opt/phishvn/current
find /opt/phishvn/current -type d -exec chmod 0750 {} +
python3 -m venv /opt/phishvn/venv
/opt/phishvn/venv/bin/pip install --upgrade pip
/opt/phishvn/venv/bin/pip install -r /opt/phishvn/current/requirements-cloud.txt
install -d -o root -g phishvn -m 0750 /etc/phishvn
if [[ ! -e /etc/phishvn/server.env ]]; then
  printf 'PHISHVN_PUBLIC_API=1\n' > /etc/phishvn/server.env
  chown root:phishvn /etc/phishvn/server.env
  chmod 0640 /etc/phishvn/server.env
fi
install -m 0644 "$SRC/server/systemd/phishvn.service" /etc/systemd/system/phishvn.service
# Preserve Certbot-managed HTTPS config when upgrading; do not replace SSL blocks.
if [[ ! -e /etc/nginx/sites-available/phishvn ]]; then
  sed "s/__DOMAIN__/$DOMAIN/g" "$SRC/server/nginx/phishvn.conf.template" > /etc/nginx/sites-available/phishvn
else
  echo 'Existing Nginx config preserved. Review changes manually before updating routes.'
fi
ln -sfn /etc/nginx/sites-available/phishvn /etc/nginx/sites-enabled/phishvn
nginx -t
systemctl daemon-reload
systemctl enable --now phishvn
systemctl restart phishvn
systemctl enable --now nginx
systemctl reload nginx
printf '\nInstalled HTTP reverse proxy for %s. Check: curl -fsS http://127.0.0.1:8000/health\n' "$DOMAIN"
printf 'DNS and ports 80/443 must be reachable BEFORE TLS: sudo certbot --nginx -d %s\n' "$DOMAIN"
printf 'After TLS: python3 configure_extension.py https://%s && python3 verify_release.py\n' "$DOMAIN"
