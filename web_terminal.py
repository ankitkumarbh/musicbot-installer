import asyncio
import hmac
import os
import platform
import secrets
import sys
import time
import traceback
from collections import deque

from aiohttp import web

CURRENT_CWD = os.getcwd()
SERVER_START_TIME = time.time()
SESSION_MAX_AGE = 86400 * 7  # 7 days
ACTIVE_SESSIONS = {}  # token -> {"created": float, "expires": float, "ip": str}

BOT_STATE = {
    "healthy": False,
    "reason": "fallback_mode",
    "mode": "fallback",
    "updated_at": time.time(),
}
BOT_HEALTH_CHECKER = None

GLOBAL_RUNNER = None
GLOBAL_SITE = None


def set_bot_health(healthy: bool, reason: str = "", mode: str | None = None):
    """Update reported bot health state used by /health and /healthz."""
    BOT_STATE["healthy"] = bool(healthy)
    BOT_STATE["reason"] = reason or ("running" if healthy else "bot_unhealthy")
    if mode is not None:
        BOT_STATE["mode"] = mode
    BOT_STATE["updated_at"] = time.time()


def get_bot_health() -> tuple[bool, str]:
    """Return (is_healthy, reason) using both explicit state and live checker."""
    if not BOT_STATE.get("healthy"):
        return False, BOT_STATE.get("reason") or "bot_down"
    if callable(BOT_HEALTH_CHECKER):
        try:
            ok = bool(BOT_HEALTH_CHECKER())
        except Exception as ex:
            return False, f"health_check_error: {type(ex).__name__}"
        if not ok:
            return False, "bot_disconnected"
    return True, BOT_STATE.get("reason") or "running"


class BruteForceDefender:
    """In-memory rate limiter and IP lockout shield."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300, lockout_seconds: int = 900):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.records = {}

    def _prune(self, now: float):
        if len(self.records) < 1000:
            return
        stale = [
            ip
            for ip, rec in self.records.items()
            if rec.get("locked_until", 0) <= now
            and (now - rec.get("last_attempt", 0)) > self.window_seconds
        ]
        for ip in stale:
            self.records.pop(ip, None)

    def is_locked(self, ip: str) -> tuple[bool, int]:
        now = time.time()
        rec = self.records.get(ip)
        if not rec:
            return False, 0
        locked_until = rec.get("locked_until", 0)
        if locked_until > now:
            return True, int(locked_until - now)
        if locked_until > 0:
            rec["attempts"] = 0
            rec["locked_until"] = 0
        return False, 0

    def record_failure(self, ip: str) -> tuple[bool, int, int]:
        now = time.time()
        self._prune(now)
        rec = self.records.setdefault(
            ip, {"attempts": 0, "locked_until": 0, "last_attempt": now}
        )
        if (
            now - rec.get("last_attempt", 0) > self.window_seconds
            and rec.get("locked_until", 0) <= now
        ):
            rec["attempts"] = 0
            rec["locked_until"] = 0

        rec["attempts"] += 1
        rec["last_attempt"] = now

        if rec["attempts"] >= self.max_attempts:
            rec["locked_until"] = now + self.lockout_seconds
            return True, 0, self.lockout_seconds
        return False, self.max_attempts - rec["attempts"], 0

    def record_success(self, ip: str):
        self.records.pop(ip, None)


DEFENDER = BruteForceDefender(max_attempts=5, window_seconds=300, lockout_seconds=900)


def get_client_ip(request: web.Request) -> str:
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    cf = request.headers.get("CF-Connecting-IP")
    if cf:
        return cf.strip()
    return request.remote or "127.0.0.1"


def get_terminal_password() -> str:
    """Read terminal password from environment only (fail-closed if unset)."""
    for key in ("TERMINAL_PASSWORD", "ADMIN_PASSWORD", "WEB_PASSWORD"):
        val = os.environ.get(key)
        if val and val.strip():
            return val.strip()
    return ""


def create_session(ip: str) -> str:
    now = time.time()
    expired = [t for t, s in ACTIVE_SESSIONS.items() if s.get("expires", 0) <= now]
    for t in expired:
        ACTIVE_SESSIONS.pop(t, None)
    token = secrets.token_hex(32)
    ACTIVE_SESSIONS[token] = {
        "created": now,
        "expires": now + SESSION_MAX_AGE,
        "ip": ip,
    }
    return token


def _extract_token(request: web.Request) -> str:
    token = request.cookies.get("terminal_session", "")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
    return token


def is_authenticated(request: web.Request) -> bool:
    token = _extract_token(request)
    if not token or token not in ACTIVE_SESSIONS:
        return False
    sess = ACTIVE_SESSIONS[token]
    if sess.get("expires", 0) <= time.time():
        ACTIVE_SESSIONS.pop(token, None)
        return False
    return True


def get_readable_time(seconds: int) -> str:
    count = 0
    time_list = []
    time_suffix_list = ["s", "m", "h", "days"]
    while count < 4:
        count += 1
        remainder, result = divmod(seconds, 60) if count < 3 else divmod(seconds, 24)
        if seconds == 0 and remainder == 0:
            break
        time_list.append(int(result))
        seconds = int(remainder)
    for x in range(len(time_list)):
        time_list[x] = str(time_list[x]) + time_suffix_list[x]
    parts = []
    if len(time_list) == 4:
        parts.append(time_list.pop())
    time_list.reverse()
    if parts:
        return parts[0] + ", " + ":".join(time_list)
    return ":".join(time_list) or "0s"


def _find_log_file() -> str:
    base_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.getcwd(), "BOT", "log.txt"),
        os.path.join(os.getcwd(), "log.txt"),
        os.path.join(base_dir, "BOT", "log.txt"),
        os.path.join(base_dir, "log.txt"),
    ]
    for path in candidates:
        norm = os.path.abspath(path)
        if os.path.isfile(norm):
            return norm
    return os.path.abspath(candidates[0])


def _read_log_tail(max_lines: int) -> dict:
    log_path = _find_log_file()
    if not os.path.isfile(log_path):
        return {
            "exists": False,
            "path": log_path,
            "lines": 0,
            "size": 0,
            "content": "log.txt not found yet.",
        }
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        tail = list(deque(f, maxlen=max_lines))
    return {
        "exists": True,
        "path": log_path,
        "lines": len(tail),
        "size": os.path.getsize(log_path),
        "content": "".join(tail),
    }


async def run_shell_command(cmd: str, cwd: str, timeout: int = 90) -> dict:
    delimiter = "__CWD_END_DELIMITER__"
    wrapped_script = (
        f"{cmd}\n"
        f"__EXIT_CODE__=$?\n"
        f"echo -n '{delimiter}'\n"
        f"pwd\n"
        f"exit $__EXIT_CODE__\n"
    )
    shell_bin = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
    proc = None
    try:
        proc = await asyncio.create_subprocess_shell(
            wrapped_script,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
            executable=shell_bin,
        )
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout,
        )
        raw_stdout = stdout_bytes.decode("utf-8", errors="replace")
        stderr = stderr_bytes.decode("utf-8", errors="replace")
        exit_code = proc.returncode

        new_cwd = cwd
        if delimiter in raw_stdout:
            cmd_stdout, tail = raw_stdout.rsplit(delimiter, 1)
            discovered_cwd = tail.strip()
            if os.path.isdir(discovered_cwd):
                new_cwd = discovered_cwd
        else:
            cmd_stdout = raw_stdout

        return {
            "stdout": cmd_stdout,
            "stderr": stderr,
            "exit_code": exit_code,
            "cwd": new_cwd,
        }
    except asyncio.TimeoutError:
        if proc is not None:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
        return {
            "stdout": "",
            "stderr": f"Error: Command timed out after {timeout} seconds.\n",
            "exit_code": 124,
            "cwd": cwd,
        }
    except Exception as e:
        return {
            "stdout": "",
            "stderr": f"Exception: {str(e)}\n{traceback.format_exc()}",
            "exit_code": 1,
            "cwd": cwd,
        }


LOGIN_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>Private Console - Fallback Recovery</title>
<style>
:root {
  --bg: #0d1117;
  --card: #161b22;
  --border: #30363d;
  --text: #c9d1d9;
  --dim: #8b949e;
  --green: #238636;
  --cyan: #58a6ff;
  --red: #f85149;
  --yellow: #d29922;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  width: 100%;
  max-width: 420px;
  padding: 32px 28px;
  box-shadow: 0 16px 36px rgba(0, 0, 0, 0.6);
}
.header { text-align: center; margin-bottom: 24px; }
.badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 56px;
  height: 56px;
  background: rgba(248, 81, 73, 0.12);
  border: 1px solid rgba(248, 81, 73, 0.4);
  border-radius: 50%;
  font-size: 24px;
  margin-bottom: 12px;
}
h1 { color: #fff; font-size: 20px; margin-bottom: 6px; }
.sub { color: var(--dim); font-size: 13px; }
.alert {
  display: none;
  padding: 12px 14px;
  border-radius: 6px;
  font-size: 13px;
  margin-bottom: 18px;
  line-height: 1.4;
  word-break: break-word;
}
.alert-error {
  background: rgba(248, 81, 73, 0.15);
  border: 1px solid var(--red);
  color: var(--red);
}
.alert-locked {
  background: rgba(210, 153, 34, 0.15);
  border: 1px solid var(--yellow);
  color: var(--yellow);
}
.group { margin-bottom: 20px; }
label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 8px; }
.wrap { position: relative; display: flex; align-items: center; }
input {
  width: 100%;
  background: #0d1117;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px 42px 12px 14px;
  color: #fff;
  font-size: 15px;
  outline: none;
  font-family: monospace;
}
input:focus {
  border-color: var(--cyan);
  box-shadow: 0 0 0 3px rgba(88, 166, 255, 0.25);
}
.toggle {
  position: absolute;
  right: 10px;
  background: none;
  border: none;
  color: var(--dim);
  cursor: pointer;
  font-size: 16px;
  padding: 4px;
}
.submit {
  width: 100%;
  background: var(--green);
  border: 1px solid rgba(255, 255, 255, 0.1);
  color: #fff;
  font-weight: 600;
  font-size: 14px;
  padding: 12px;
  border-radius: 6px;
  cursor: pointer;
}
.submit:hover:not(:disabled) { background: #2ea043; }
.submit:disabled { opacity: 0.5; cursor: not-allowed; }
.footer {
  margin-top: 22px;
  text-align: center;
  font-size: 11px;
  color: var(--dim);
  border-top: 1px solid var(--border);
  padding-top: 14px;
}
</style>
</head>
<body>
<div class="card">
  <div class="header">
    <div class="badge" id="lock-icon">⚠️</div>
    <h1>Fallback Recovery Console</h1>
    <div class="sub">Bot is down &bull; Health check returns HTTP 503</div>
  </div>
  <div id="alert-box" class="alert"></div>
  <form id="login-form" onsubmit="handleLogin(event)">
    <div class="group">
      <label for="password">Security Password</label>
      <div class="wrap">
        <input type="password" id="password" placeholder="Enter TERMINAL_PASSWORD..." required autofocus autocomplete="current-password" />
        <button type="button" class="toggle" onclick="toggleVisibility()" title="Show/Hide Password">👁️</button>
      </div>
    </div>
    <button type="submit" id="submit-btn" class="submit">Unlock Console</button>
  </form>
  <div class="footer">Anti-BruteForce &bull; IP Lockout &bull; Secure Sessions</div>
</div>
<script>
let lockoutInterval = null;
function toggleVisibility() {
  const p = document.getElementById('password');
  p.type = p.type === 'password' ? 'text' : 'password';
}
function showAlert(text, isLocked = false) {
  const box = document.getElementById('alert-box');
  box.style.display = 'block';
  box.className = 'alert ' + (isLocked ? 'alert-locked' : 'alert-error');
  box.textContent = text;
}
function startCountdown(seconds) {
  if (lockoutInterval) clearInterval(lockoutInterval);
  const input = document.getElementById('password');
  const btn = document.getElementById('submit-btn');
  const icon = document.getElementById('lock-icon');
  input.disabled = true;
  btn.disabled = true;
  icon.textContent = '⏳';
  function update() {
    if (seconds <= 0) {
      clearInterval(lockoutInterval);
      input.disabled = false;
      btn.disabled = false;
      icon.textContent = '⚠️';
      document.getElementById('alert-box').style.display = 'none';
      input.focus();
      return;
    }
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    const t = (mins > 0 ? mins + 'm ' : '') + secs + 's';
    showAlert('Too many failed attempts. Try again in ' + t + '.', true);
    seconds--;
  }
  update();
  lockoutInterval = setInterval(update, 1000);
}
function handleLogin(e) {
  e.preventDefault();
  const input = document.getElementById('password');
  const btn = document.getElementById('submit-btn');
  const pwd = input.value;
  if (!pwd) return;
  btn.disabled = true;
  btn.textContent = 'Verifying...';
  fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: pwd })
  })
  .then(async r => {
    const data = await r.json().catch(() => ({}));
    if (r.ok && data.status === 'ok') {
      window.location.reload();
      return;
    }
    if (r.status === 429 && data.retry_after) {
      startCountdown(data.retry_after);
    } else {
      showAlert(data.error || 'Authentication failed.');
      input.value = '';
      input.focus();
    }
  })
  .catch(err => showAlert('Network error: ' + err.message))
  .finally(() => {
    if (!input.disabled) {
      btn.disabled = false;
      btn.textContent = 'Unlock Console';
    }
  });
}
</script>
</body>
</html>
"""

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, interactive-widget=resizes-content">
<title>Koyeb Fallback Console - musicbot-installer</title>
<style>
:root {
  --bg: #0d1117;
  --panel: #161b22;
  --header: #21262d;
  --border: #30363d;
  --text: #c9d1d9;
  --dim: #8b949e;
  --green: #2ea043;
  --cyan: #58a6ff;
  --red: #f85149;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body {
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  height: 100%;
  height: 100vh;
  height: 100dvh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
header {
  flex-shrink: 0;
  background: var(--header);
  border-bottom: 1px solid var(--border);
  padding: 10px 16px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.header-left, .header-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.title { font-weight: 700; font-size: 16px; color: #fff; }
.pill {
  font-size: 11px;
  padding: 3px 9px;
  border-radius: 12px;
  font-weight: 600;
  border: 1px solid var(--green);
  background: rgba(46, 160, 67, 0.2);
  color: #7ee787;
}
.pill-bad {
  border-color: var(--red);
  background: rgba(248, 81, 73, 0.2);
  color: #ff7b72;
}
.bar {
  flex-shrink: 0;
  background: #1a1e24;
  border-bottom: 1px solid var(--border);
  padding: 8px 16px;
  display: flex;
  gap: 8px;
  overflow-x: auto;
  white-space: nowrap;
  align-items: center;
}
.btn {
  background: #21262d;
  border: 1px solid var(--border);
  color: var(--text);
  padding: 5px 12px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}
.btn:hover { background: #30363d; color: #fff; }
.btn-primary { background: #1f6feb; border-color: rgba(240,246,252,0.1); color: #fff; }
.btn-primary:hover { background: #388bfd; }
.btn-active { border-color: var(--cyan); color: #fff; background: rgba(88,166,255,0.2); }
.btn-warn { background: rgba(248,81,73,0.15); border-color: rgba(248,81,73,0.4); color: var(--red); }
.pane {
  flex: 1 1 auto;
  min-height: 0;
  background: var(--panel);
  padding: 14px;
  overflow-y: auto;
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  font-size: 13px;
  line-height: 1.5;
}
.hidden { display: none !important; }
.term-entry { margin-bottom: 14px; }
.term-cmd-line { color: var(--cyan); font-weight: 600; margin-bottom: 4px; display: flex; gap: 8px; }
.term-cmd-prompt { color: var(--green); user-select: none; }
.term-cmd { color: #fff; }
.term-output {
  white-space: pre-wrap;
  word-break: break-word;
  background: #0d1117;
  padding: 10px 12px;
  border-radius: 6px;
  border-left: 3px solid var(--border);
}
.term-error { border-left-color: var(--red); color: #ff7b72; }
.term-meta { font-size: 11px; color: var(--dim); margin-top: 4px; }
.log-box {
  white-space: pre-wrap;
  word-break: break-word;
  background: #0d1117;
  padding: 12px;
  border-radius: 6px;
  border: 1px solid var(--border);
  min-height: 200px;
}
.footer {
  flex-shrink: 0;
  position: relative;
  z-index: 10;
  background: var(--header);
  border-top: 1px solid var(--border);
  padding: 10px 12px;
  padding-bottom: max(10px, env(safe-area-inset-bottom));
  display: flex;
  align-items: center;
  gap: 8px;
}
.prompt-label {
  flex-shrink: 0;
  font-family: monospace;
  font-weight: 700;
  color: var(--cyan);
  font-size: 13px;
  white-space: nowrap;
  max-width: 140px;
  overflow: hidden;
  text-overflow: ellipsis;
}
#cmd-input {
  flex: 1 1 auto;
  min-width: 0;
  width: 100%;
  background: #0d1117;
  border: 1px solid var(--border);
  border-radius: 6px;
  color: #fff;
  padding: 10px 12px;
  font-family: monospace;
  font-size: 14px;
  outline: none;
}
#cmd-input:focus { border-color: var(--cyan); box-shadow: 0 0 0 2px rgba(88,166,255,0.25); }
#run-btn { flex-shrink: 0; padding: 10px 14px; }
@media (max-width: 520px) {
  .prompt-label { max-width: 85px; font-size: 12px; }
  #cmd-input { font-size: 16px; }
  header { padding: 8px 12px; gap: 6px; }
  .bar { padding: 6px 12px; }
}
.spinner {
  display: inline-block;
  width: 14px;
  height: 14px;
  border: 2px solid rgba(255,255,255,0.3);
  border-radius: 50%;
  border-top-color: #fff;
  animation: spin 1s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>
<header>
  <div class="header-left">
    <div class="title">musicbot-installer Fallback Console</div>
    <span class="pill pill-bad" id="bot-pill">Bot: DOWN</span>
    <span class="pill" id="uptime-pill">--</span>
  </div>
  <div class="header-right">
    <span style="font-size:11px;color:var(--dim)" id="host-info">Loading...</span>
    <button class="btn btn-warn" onclick="logout()">Logout</button>
  </div>
</header>

<div class="bar">
  <button class="btn btn-active" id="tab-terminal" onclick="switchTab('terminal')">Terminal</button>
  <button class="btn" id="tab-logs" onclick="switchTab('logs')">Live Logs</button>
  <span style="color:var(--border)">|</span>
  <button class="btn" onclick="runCmd('pip list')">Pip List</button>
  <button class="btn" onclick="runCmd('pwd && ls -la')">Files</button>
  <button class="btn" onclick="runCmd('ps aux | head -n 25')">Processes</button>
  <button class="btn btn-warn" onclick="clearTerm()">Clear</button>
</div>

<div id="terminal-container" class="pane">
  <div class="term-entry">
    <div class="term-output" style="border-left-color:var(--red);color:#ff7b72;">
Bot is NOT running (fallback recovery mode).
- /health and /healthz return HTTP 503 so health checks report failure.
- Use Live Logs or run commands below to diagnose the issue.
    </div>
  </div>
</div>

<div id="logs-container" class="pane hidden">
  <div style="display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap;">
    <button class="btn btn-primary" onclick="fetchLogs()">Refresh</button>
    <button class="btn" id="auto-log-btn" onclick="toggleAutoLogs()">Auto: OFF</button>
    <select id="log-lines" class="btn" onchange="fetchLogs()">
      <option value="80">80 lines</option>
      <option value="150" selected>150 lines</option>
      <option value="300">300 lines</option>
      <option value="500">500 lines</option>
    </select>
    <span id="logs-meta" style="font-size:11px;color:var(--dim);"></span>
  </div>
  <pre id="log-content" class="log-box">Click Refresh to load log.txt...</pre>
</div>

<div class="footer" id="term-footer">
  <span class="prompt-label" id="cwd-label">~$</span>
  <input type="text" id="cmd-input" placeholder="Type bash command..." autocomplete="off" spellcheck="false" />
  <button class="btn btn-primary" id="run-btn" onclick="submitCmd()">Run</button>
</div>

<script>
let cmdHistory = [];
let historyIndex = -1;
let currentCwd = "~";
let autoLogTimer = null;

function ansiToHtml(str) {
  if (!str) return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\x1b\[0;31m/g, '<span style="color:#ff7b72">')
    .replace(/\x1b\[0;32m/g, '<span style="color:#7ee787">')
    .replace(/\x1b\[0;33m/g, '<span style="color:#d29922">')
    .replace(/\x1b\[0;34m/g, '<span style="color:#58a6ff">')
    .replace(/\x1b\[0;35m/g, '<span style="color:#bc8cff">')
    .replace(/\x1b\[0;36m/g, '<span style="color:#79c0ff">')
    .replace(/\x1b\[1m/g, '<span style="font-weight:bold">')
    .replace(/\x1b\[0m/g, '</span>');
}

function switchTab(tab) {
  const isTerm = tab === 'terminal';
  document.getElementById('terminal-container').classList.toggle('hidden', !isTerm);
  document.getElementById('term-footer').classList.toggle('hidden', !isTerm);
  document.getElementById('logs-container').classList.toggle('hidden', isTerm);
  document.getElementById('tab-terminal').classList.toggle('btn-active', isTerm);
  document.getElementById('tab-logs').classList.toggle('btn-active', !isTerm);
  if (!isTerm) {
    fetchLogs();
  }
}

function appendEntry(cmd, stdout, stderr, exitCode, cwd) {
  const container = document.getElementById('terminal-container');
  const entry = document.createElement('div');
  entry.className = 'term-entry';
  const isError = (exitCode !== 0 && exitCode !== undefined);
  const outText = (stdout || '') + (stderr || '');
  const cleanOut = ansiToHtml(outText) || '<i style="color:#8b949e">(No output)</i>';
  entry.innerHTML =
    '<div class="term-cmd-line">' +
      '<span class="term-cmd-prompt">' + ansiToHtml(cwd || '~') + '&gt;</span>' +
      '<span class="term-cmd">' + ansiToHtml(cmd) + '</span>' +
    '</div>' +
    '<div class="term-output ' + (isError ? 'term-error' : '') + '">' + cleanOut + '</div>' +
    '<div class="term-meta">Exit: ' + (exitCode === undefined ? '0' : exitCode) + ' &bull; ' + new Date().toLocaleTimeString() + '</div>';
  container.appendChild(entry);
  container.scrollTop = container.scrollHeight;
}

function submitCmd() {
  const input = document.getElementById('cmd-input');
  const cmd = input.value.trim();
  if (!cmd) return;
  runCmd(cmd);
  input.value = '';
}

function runCmd(cmd) {
  if (!cmd) return;
  switchTab('terminal');
  cmdHistory.push(cmd);
  historyIndex = cmdHistory.length;
  const input = document.getElementById('cmd-input');
  const runBtn = document.getElementById('run-btn');
  input.disabled = true;
  runBtn.disabled = true;
  runBtn.innerHTML = '<span class="spinner"></span>';
  fetch('/api/exec', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ cmd: cmd })
  })
  .then(r => {
    if (r.status === 401) {
      window.location.href = '/';
      throw new Error('Unauthorized');
    }
    return r.json();
  })
  .then(data => {
    if (data.cwd) {
      currentCwd = data.cwd;
      document.getElementById('cwd-label').textContent =
        (currentCwd.length > 25 ? '...' + currentCwd.slice(-22) : currentCwd) + '$';
    }
    appendEntry(cmd, data.stdout, data.stderr, data.exit_code, data.cwd);
  })
  .catch(err => {
    if (err.message !== 'Unauthorized') {
      appendEntry(cmd, '', 'Request error: ' + err.message, 1, currentCwd);
    }
  })
  .finally(() => {
    input.disabled = false;
    runBtn.disabled = false;
    runBtn.textContent = 'Run';
    input.focus();
  });
}

function fetchLogs() {
  const lines = document.getElementById('log-lines').value || '150';
  fetch('/api/logs?lines=' + encodeURIComponent(lines))
    .then(r => {
      if (r.status === 401) {
        window.location.href = '/';
        return;
      }
      return r.json();
    })
    .then(data => {
      if (!data) return;
      const box = document.getElementById('log-content');
      box.textContent = data.content || '(Empty log)';
      const pane = document.getElementById('logs-container');
      pane.scrollTop = pane.scrollHeight;
      document.getElementById('logs-meta').textContent =
        (data.exists ? data.path + ' • ' + data.lines + ' lines • ' + data.size + ' bytes' : data.path + ' (missing)');
    })
    .catch(err => {
      document.getElementById('logs-meta').textContent = 'Log fetch error: ' + err.message;
    });
}

function toggleAutoLogs() {
  const btn = document.getElementById('auto-log-btn');
  if (autoLogTimer) {
    clearInterval(autoLogTimer);
    autoLogTimer = null;
    btn.textContent = 'Auto: OFF';
    btn.classList.remove('btn-active');
  } else {
    fetchLogs();
    autoLogTimer = setInterval(fetchLogs, 3000);
    btn.textContent = 'Auto: ON (3s)';
    btn.classList.add('btn-active');
  }
}

function clearTerm() {
  document.getElementById('terminal-container').innerHTML = '';
}

function logout() {
  fetch('/api/logout', { method: 'POST' })
    .finally(() => { window.location.href = '/'; });
}

document.getElementById('cmd-input').addEventListener('keydown', function(e) {
  if (e.key === 'Enter') {
    submitCmd();
  } else if (e.key === 'ArrowUp' && historyIndex > 0) {
    e.preventDefault();
    historyIndex--;
    this.value = cmdHistory[historyIndex];
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    if (historyIndex < cmdHistory.length - 1) {
      historyIndex++;
      this.value = cmdHistory[historyIndex];
    } else {
      historyIndex = cmdHistory.length;
      this.value = '';
    }
  }
});

function updateStatus() {
  fetch('/api/status')
    .then(r => {
      if (r.status === 401) {
        window.location.href = '/';
        return;
      }
      return r.json();
    })
    .then(data => {
      if (!data) return;
      const pill = document.getElementById('bot-pill');
      if (data.bot_healthy) {
        pill.textContent = 'Bot: OK (' + data.bot_reason + ')';
        pill.classList.remove('pill-bad');
      } else {
        pill.textContent = 'Bot: DOWN (' + data.bot_reason + ')';
        pill.classList.add('pill-bad');
      }
      document.getElementById('uptime-pill').textContent = 'Up ' + data.uptime;
      document.getElementById('host-info').textContent =
        data.os + ' | Python ' + data.python_version + ' | PID ' + data.pid + ' | ' + data.mode;
    })
    .catch(() => {});
}

updateStatus();
setInterval(updateStatus, 10000);
</script>
</body>
</html>
"""


async def handle_index(request: web.Request):
    if not is_authenticated(request):
        return web.Response(text=LOGIN_PAGE, content_type="text/html")
    return web.Response(text=HTML_PAGE, content_type="text/html")


async def handle_login(request: web.Request):
    expected_pwd = get_terminal_password()
    if not expected_pwd:
        return web.json_response(
            {
                "status": "error",
                "error": "TERMINAL_PASSWORD env var is not configured on the server.",
            },
            status=503,
        )

    ip = get_client_ip(request)
    locked, retry_after = DEFENDER.is_locked(ip)
    if locked:
        mins = max(1, (retry_after + 59) // 60)
        return web.json_response(
            {
                "status": "error",
                "error": f"Too many failed attempts. IP locked for {mins} minute(s).",
                "locked": True,
                "retry_after": retry_after,
            },
            status=429,
        )

    try:
        data = await request.json()
    except Exception:
        data = {}

    provided_pwd = str(data.get("password", "")).strip()
    if provided_pwd and hmac.compare_digest(
        provided_pwd.encode("utf-8"), expected_pwd.encode("utf-8")
    ):
        DEFENDER.record_success(ip)
        token = create_session(ip)
        resp = web.json_response({"status": "ok"})
        is_sec = (
            request.scheme == "https"
            or request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https"
        )
        resp.set_cookie(
            "terminal_session",
            token,
            max_age=SESSION_MAX_AGE,
            path="/",
            httponly=True,
            samesite="Lax",
            secure=is_sec,
        )
        return resp

    is_now_locked, remaining, lockout_secs = DEFENDER.record_failure(ip)
    if is_now_locked:
        mins = max(1, lockout_secs // 60)
        return web.json_response(
            {
                "status": "error",
                "error": f"Too many failed attempts. IP locked for {mins} minute(s).",
                "locked": True,
                "retry_after": lockout_secs,
            },
            status=429,
        )

    return web.json_response(
        {
            "status": "error",
            "error": f"Incorrect password. {remaining} attempt(s) remaining before lockout.",
            "remaining_attempts": remaining,
        },
        status=401,
    )


async def handle_logout(request: web.Request):
    token = _extract_token(request)
    if token:
        ACTIVE_SESSIONS.pop(token, None)
    resp = web.json_response({"status": "logged_out"})
    resp.del_cookie("terminal_session", path="/")
    return resp


async def handle_health(request: web.Request):
    """Public health check tied directly to actual bot health."""
    healthy, reason = get_bot_health()
    if healthy:
        return web.Response(text="OK", status=200, content_type="text/plain")
    return web.Response(
        text=f"ERROR: {reason}",
        status=503,
        content_type="text/plain",
    )


async def handle_api_status(request: web.Request):
    if not is_authenticated(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    healthy, reason = get_bot_health()
    uptime_sec = int(time.time() - SERVER_START_TIME)
    return web.json_response(
        {
            "status": "online" if healthy else "degraded",
            "bot_healthy": healthy,
            "bot_reason": reason,
            "mode": BOT_STATE.get("mode", "fallback"),
            "uptime": get_readable_time(uptime_sec),
            "cwd": CURRENT_CWD,
            "python_version": sys.version.split()[0],
            "os": f"{platform.system()} {platform.release()}",
            "pid": os.getpid(),
        }
    )


async def handle_api_logs(request: web.Request):
    if not is_authenticated(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    raw_lines = request.query.get("lines", "150")
    try:
        max_lines = max(1, min(500, int(raw_lines)))
    except ValueError:
        max_lines = 150
    try:
        data = await asyncio.to_thread(_read_log_tail, max_lines)
        return web.json_response(data)
    except Exception as ex:
        return web.json_response(
            {"exists": False, "content": f"Failed to read log.txt: {ex}"},
            status=500,
        )


async def handle_api_exec(request: web.Request):
    if not is_authenticated(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    global CURRENT_CWD
    try:
        data = await request.json()
    except Exception:
        data = {}
    cmd = str(data.get("cmd", "")).strip()
    if not cmd:
        return web.json_response(
            {
                "stdout": "",
                "stderr": "No command provided\n",
                "exit_code": 0,
                "cwd": CURRENT_CWD,
            }
        )
    res = await run_shell_command(cmd, CURRENT_CWD)
    CURRENT_CWD = res["cwd"]
    return web.json_response(res)


def setup_routes(web_app: web.Application):
    web_app.router.add_get("/", handle_index)
    web_app.router.add_post("/api/login", handle_login)
    web_app.router.add_post("/api/logout", handle_logout)
    web_app.router.add_get("/health", handle_health)
    web_app.router.add_get("/healthz", handle_health)
    web_app.router.add_get("/api/status", handle_api_status)
    web_app.router.add_get("/api/logs", handle_api_logs)
    web_app.router.add_post("/api/exec", handle_api_exec)


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--fallback" in args:
        idx = args.index("--fallback")
        reason = " ".join(args[idx + 1 :]).strip() or "bot_down_fallback_mode"
        set_bot_health(False, reason, mode="fallback")
    else:
        set_bot_health(False, "standalone_no_bot", mode="fallback")
    port = int(os.environ.get("PORT", 8000))
    web_app = web.Application()
    setup_routes(web_app)
    web.run_app(web_app, host="0.0.0.0", port=port)
