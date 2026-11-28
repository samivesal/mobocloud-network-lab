#!/bin/sh
set -eu
umask 077
ROOT=${HOME}/.local/lib/mobocloud-proxychains
CONFIG_DIR=${HOME}/.config/mobocloud
mkdir -p "$ROOT" "$CONFIG_DIR"
PREFIX=${ROOT}/install
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
REV=${MOBO_PROXYCHAINS_REV:-0d8f57e7d8c007804d6dff085a88d8eff5aad2ca}
URL="https://github.com/rofl0r/proxychains-ng/archive/${REV}.tar.gz"
curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 120 "$URL" -o "$TMP/source.tgz"
tar -xzf "$TMP/source.tgz" -C "$TMP"
SRC=$(find "$TMP" -mindepth 1 -maxdepth 1 -type d | head -n 1)
(cd "$SRC" && ./configure --prefix="$PREFIX" && make -j2 && make install)
PORT=${MOBO_SOCKS_PORT:-10808}
case "$PORT" in *[!0-9]*|'') echo 'Invalid MOBO_SOCKS_PORT' >&2; exit 2;; esac
cat > "$CONFIG_DIR/speedtest-proxychains.conf" <<EOF
strict_chain
proxy_dns
remote_dns_subnet 224
tcp_read_time_out 15000
tcp_connect_time_out 8000
[ProxyList]
socks5 127.0.0.1 $PORT
EOF
chmod 700 "$CONFIG_DIR/speedtest-proxychains.conf"
cat > "$HOME/.local/bin/mobocloud-speedtest" <<'EOF'
#!/bin/sh
set -eu
PC=${MOBO_PROXYCHAINS:-$HOME/.local/lib/mobocloud-proxychains/install/bin/proxychains4}
CFG=${MOBO_PROXYCHAINS_CONFIG:-$HOME/.config/mobocloud/speedtest-proxychains.conf}
[ -x "$PC" ] || { echo "proxychains4 is not installed: $PC" >&2; exit 1; }
[ -r "$CFG" ] || { echo "proxychains config is missing: $CFG" >&2; exit 1; }
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NO_PROXY no_proxy
exec "$PC" -q -f "$CFG" speedtest --accept-license --accept-gdpr --progress=no -f json "$@"
EOF
chmod 700 "$HOME/.local/bin/mobocloud-speedtest"
printf 'Installed: %s\n' "$HOME/.local/bin/mobocloud-speedtest"
printf 'SOCKS route: 127.0.0.1:%s\n' "$PORT"
