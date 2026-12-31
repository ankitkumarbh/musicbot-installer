#!/bin/bash

filepath="$(realpath "$0")"
mypath="$(dirname "$filepath")"
cd "$mypath" || exit 1

rm -rf BOT

if [ -z "$REPO_URL" ]; then
    echo "[!] REPO_URL is not set! Starting fallback Web Terminal (health check = 503)..."
    exec python3 web_terminal.py --fallback "REPO_URL env var is missing"
fi

CLONE_URL="$(printf '%s' "$REPO_URL" | base64 -d 2>/dev/null || true)"
if [ -z "$CLONE_URL" ]; then
    echo "[!] Failed to base64-decode REPO_URL! Starting fallback Web Terminal (health check = 503)..."
    exec python3 web_terminal.py --fallback "REPO_URL base64 decode failed"
fi

echo "[*] Cloning BOT repository..."
if ! git clone "$CLONE_URL" BOT; then
    echo "[!] git clone failed! Starting fallback Web Terminal (health check = 503)..."
    exec python3 web_terminal.py --fallback "git clone failed"
fi

if [ ! -f "BOT/start.sh" ]; then
    echo "[!] BOT/start.sh not found! Starting fallback Web Terminal (health check = 503)..."
    exec python3 web_terminal.py --fallback "BOT/start.sh missing"
fi

echo "[*] Launching BOT/start.sh..."
bash BOT/start.sh
EXIT_CODE=$?
if [ "$EXIT_CODE" -eq 42 ]; then
    echo "[*] Intentional full-kill reboot (code 42); exiting so host restarts container..."
    exit 42
fi
echo "[!] BOT exited with code ${EXIT_CODE}! Starting fallback Web Terminal (health check = 503)..."
exec python3 web_terminal.py --fallback "bot exited with code ${EXIT_CODE}"
