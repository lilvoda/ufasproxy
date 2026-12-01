# ufasproxy

On-demand OpenVPN-to-Proxy API Gateway (`http://user:pass@host:port`) for checker workers such as `ufasvpn` — uses existing `.ovpn` folders (`vpns-surfshark` / `vpns-proton`) directly without manually downloading WireGuard keys.

## Overview
- Clients send `POST /lease` with the required proxy count (`count = workers + 50%` backup).
- The gateway launches isolated `openvpn` + `microsocks` instances inside per-slot `ip netns` namespaces (host routing & SSH `port 22` remain 100% untouched), **tests each slot against the Moonton API (`accountmtapi.mobilelegends.com`) before returning**, and returns `http://user:pass@GATEWAY_IP:PORT` URLs.
- Flagged IPs rotate per slot via `POST /rotate`, dead leases are reaped automatically by the TTL reaper, and active leases are released via `POST /release`.

## Quick Start
### 1. Gateway Server (Linux / VPS)
```bash
sudo bash install.sh --server --tg-token "<BOT_TOKEN>" --tg-chat-id "<CHAT_ID>"
# Open firewall ports 8080/tcp (API) and 20001:20045/tcp (proxy slots)
sudo python3 server.py --ovpn-dir /path/to/vpns-surfshark --udp-only --port 8080
```
*(Credentials `UFASPROXY_TOKEN`, `UFASPROXY_TG_TOKEN`, `UFASPROXY_TG_CHAT_ID`, and `UFASPROXY_TG_INTERVAL` are stored in `token.env` `chmod 600` and loaded automatically by `server.py` / `systemd EnvironmentFile`.)*

### 2. Induk Controller Server (Multi-VPS Control Plane, Optional)
Can be installed on a separate VPS **or** alongside the VPN Gateway (`--server --induk` use separate services & ports: `:8000` vs `:8080`):
```bash
sudo bash install.sh --induk --induk-port 8000
# Open the Web UI Dashboard at http://<INDUK_IP>:8000 (log in with username/password from /etc/ufasproxy-induk/env)
```

### 3. Client Checker (`old_browser_vpn.py` & Optional Worker Induk Agent)
```bash
bash install.sh --client
# Or register a 2-way worker agent with Induk at the same time:
bash install.sh --client --induk-url http://<INDUK_IP>:8000 --agent-token "<TOKEN>" --vps-id vps-1

source .venv/bin/activate
python old_browser_vpn.py -c input/koi.txt -w auto --vpn-api-url http://<GATEWAY_IP>:8080 --vpn-api-token "<SECRET>" --no-prompt
```
*(Run `bash install.sh` without flags to pick `[1] Client`, `[2] Server VPN`, `[3] Induk Server`, `[4] Server VPN + Induk`, or `[5] All`. Save `UFASPROXY_URL` & `UFASPROXY_TOKEN` in env / `.env` / `token.env` for auto-connect.)*

## Files & Architecture Plan
See [docs/PLAN.md](docs/PLAN.md) for the gateway architecture and [docs/superpowers/plans/2026-11-28-induk-controller.md](docs/superpowers/plans/2026-11-28-induk-controller.md) for the multi-VPS Induk controller.
