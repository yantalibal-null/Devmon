#!/usr/bin/env python3
"""devmon 2.0 - asyncio-daemon мониторинга устройств и логов.

Plugins: tcp (send/expect), udp (async), modbus_tcp, ssh_exec (serial-over-ssh),
logwatch (tail+regex). Core deps: pyyaml. Optional: pymodbus, asyncssh.

Built-in extras:
  - REST API + token auth:   GET /api/status, /api/events, /api/config
                             POST /api/config, /api/check/<name>/run|toggle
  - Embedded web dashboard:  GET /
  - Telegram bot (optional): DOWN/RECOVERED alerts + inline buttons
Runs on CPython 3.9+ (x86-64, arm64, Termux).
"""

from __future__ import annotations

import asyncio
import collections
import http.client
import inspect
import json
import logging
import os
import re
import signal
import socket
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlparse

import yaml

__version__ = "2.0.1"

log = logging.getLogger("devmon")


def now() -> float:
    return time.time()


def jitter(base: float, frac: float = 0.2) -> float:
    import random
    return base * (1.0 + random.uniform(-frac, frac))


class Status:
    """Latest state of every check + recent events log."""

    def __init__(self) -> None:
        self._data: dict = {}
        self._events: collections.deque = collections.deque(maxlen=200)
        self.started = now()

    def update(self, name: str, snap: dict) -> None:
        prev = self._data.get(name)
        self._data[name] = snap
        if prev is None:
            self._event(name, "start", f"check created ({snap.get('type')})")
        elif bool(prev.get("ok")) != bool(snap.get("ok")):
            self._event(name, "up" if snap.get("ok") else "down",
                        "recovered" if snap.get("ok") else snap.get("error", "fail"))

    def _event(self, name: str, kind: str, msg: str) -> None:
        self._events.append({"ts": round(now(), 1), "check": name,
                             "kind": kind, "msg": msg[:200]})
        log.info("[%s] event: %s (%s)", name, kind, msg)

    def events(self) -> list:
        return list(self._events)

    def prune(self, keep: set) -> None:
        for name in list(self._data):
            if name not in keep:
                self._data.pop(name, None)

    def snapshot(self) -> dict:
        return {
            "version": __version__,
            "uptime_s": round(now() - self.started, 1),
            "checks": self._data,
        }


@dataclass
class Check:
    name: str
    type: str
    interval: float = 10.0
    timeout: float = 5.0
    webhook: Optional[str] = None
    extra: dict = field(default_factory=dict)


class Poller:
    """Poll loop with jitter, backoff reporting into Status + alert.

    Pause/resume and out-of-band re-run are supported via the _wake event:
    the sleep phase waits on it, so trigger() fires an immediate poll.
    """

    def __init__(self, cfg: Check, status: Status, alert: "Alert") -> None:
        self.cfg = cfg
        self.status = status
        self.alert = alert
        self._fail_streak = 0
        self._wake = asyncio.Event()
        self.paused = False
        self.pause_until: Optional[float] = None

    async def poll(self) -> dict:
        raise NotImplementedError

    def trigger(self) -> None:
        """Request an immediate out-of-band poll."""
        self._wake.set()

    def toggle(self) -> bool:
        """Pause / resume. Returns new state (True = paused)."""
        if self.paused:
            self.paused = False
            self.pause_until = None
            self.trigger()
            log.info("[%s] resumed", self.cfg.name)
        else:
            self.paused = True
            self.pause_until = None
            log.info("[%s] paused", self.cfg.name)
        return self.paused

    def pause_for(self, seconds: float) -> None:
        self.paused = True
        self.pause_until = now() + seconds
        log.info("[%s] paused for %ss", self.cfg.name, seconds)

    async def run(self) -> None:
        while True:
            if self.paused:
                if self.pause_until is not None and now() >= self.pause_until:
                    self.paused = False
                    self.pause_until = None
                    self.trigger()
                    log.info("[%s] auto-resume after timed pause", self.cfg.name)
                else:
                    await asyncio.sleep(1)
                continue
            t0 = now()
            snap: dict = {"type": self.cfg.type, "ts": t0}
            try:
                snap.update(await asyncio.wait_for(self.poll(), self.cfg.timeout))
                snap["ok"] = True
                self._fail_streak = 0
            except asyncio.CancelledError:
                raise
            except Exception as exc:                      # noqa: BLE001
                snap.update(ok=False, error=f"{type(exc).__name__}: {exc}")
                self._fail_streak += 1
            snap["latency_ms"] = round((now() - t0) * 1000, 1)
            snap["fail_streak"] = self._fail_streak
            self.status.update(self.cfg.name, snap)
            level = logging.INFO if snap["ok"] else logging.WARNING
            log.log(level, "[%s] %s", self.cfg.name,
                    "ok" if snap["ok"] else snap.get("error", "fail"))
            await self.alert.notify(self.cfg, snap)
            try:
                await asyncio.wait_for(self._wake.wait(), jitter(self.cfg.interval))
            except asyncio.TimeoutError:
                pass
            self._wake.clear()


class TcpPoller(Poller):
    """TCP check: connect + optional send/expect."""

    async def poll(self) -> dict:
        c = self.cfg.extra
        reader, writer = await asyncio.open_connection(
            c["host"], int(c.get("port", 80)))
        try:
            if send := c.get("send"):
                writer.write(send.encode().decode("unicode_escape").encode())
                await writer.drain()
            data = b""
            if c.get("expect") is not None or c.get("expect_not") is not None:
                data = await asyncio.wait_for(reader.read(4096), self.cfg.timeout)
            text = data.decode(errors="replace")
            if (exp := c.get("expect")) and not re.search(exp, text):
                raise RuntimeError(f"response mismatch: {text[:80]!r}")
            if (exp := c.get("expect_not")) and re.search(exp, text):
                raise RuntimeError(f"forbidden pattern matched: {exp}")
            return {"detail": text.strip()[:120] or "connected"}
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class UdpPoller(Poller):
    """UDP probe: send datagram, wait for a reply. Fully non-blocking."""

    async def poll(self) -> dict:
        c = self.cfg.extra
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            payload = c.get("send", "ping").encode().decode("unicode_escape").encode()
            await loop.sock_sendto(sock, payload, (c["host"], int(c["port"])))
            data, _addr = await loop.sock_recvfrom(sock, 4096)
        finally:
            sock.close()
        return {"detail": f"{len(data)} bytes: {data[:60]!r}"}


class ModbusPoller(Poller):
    """Modbus TCP read with scaling. Requires: pip install pymodbus."""

    _kw: Optional[str] = None   # 'device_id' (pymodbus >=3.10) or 'slave'

    @classmethod
    def _param(cls) -> str:
        if cls._kw is None:
            from pymodbus.client import ModbusTcpClient
            params = inspect.signature(
                ModbusTcpClient.read_holding_registers).parameters
            cls._kw = "device_id" if "device_id" in params else "slave"
        return cls._kw

    async def poll(self) -> dict:
        from pymodbus.client import ModbusTcpClient
        c = self.cfg.extra
        kw = {self._param(): int(c.get("unit", 1))}
        client = ModbusTcpClient(c["host"], port=int(c.get("port", 502)),
                                 timeout=self.cfg.timeout)
        if not client.connect():
            raise ConnectionError("modbus connect failed")
        try:
            rr = await asyncio.to_thread(
                client.read_holding_registers,
                address=int(c.get("address", 0)),
                count=int(c.get("count", 1)),
                **kw)
            if rr.isError():
                raise RuntimeError(f"modbus error: {rr}")
            regs = list(rr.registers)
            value = regs[0]
            if scale := c.get("scale"):
                value = value * float(scale) + float(c.get("offset", 0))
            return {"registers": regs, "value": value}
        finally:
            client.close()


class SshExecPoller(Poller):
    """Run a command over SSH and parse its output (asyncssh).

    Typical use: read a serial port on a remote box, e.g.
      command: "head -c 32 /dev/ttyUSB0 | od -An -tx1"
    """

    async def poll(self) -> dict:
        import asyncssh
        c = self.cfg.extra
        auth: dict = {}
        if c.get("password"):
            auth["password"] = c["password"]
        elif c.get("key"):
            auth["client_keys"] = c["key"]
        async with asyncssh.connect(
            c["host"], port=int(c.get("port", 22)),
            username=c.get("user"), known_hosts=None,
            connect_timeout=self.cfg.timeout, **auth,
        ) as conn:
            res = await asyncio.wait_for(conn.run(c["command"]), self.cfg.timeout)
            out = res.stdout or ""
            if res.exit_status != 0:
                raise RuntimeError(
                    f"exit={res.exit_status}: {(res.stderr or '')[:120]}")
            detail = out.strip()[:200]
            if exp := c.get("expect"):
                m = re.search(exp, out)
                if not m:
                    raise RuntimeError(f"no match for {exp!r}")
                detail = m.group(1) if m.groups() else m.group(0)
            return {"detail": detail}


class LogWatchPoller(Poller):
    """Tail a log file: regex alerts + staleness control."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._offset = 0
        self._last_seen = now()

    async def poll(self) -> dict:
        c = self.cfg.extra
        path = c["path"]
        pattern = re.compile(c["pattern"]) if c.get("pattern") else None
        try:
            size = os.path.getsize(path)
            if size < self._offset:              # log rotation -> restart
                self._offset = 0
            with open(path, "rb") as fh:
                fh.seek(self._offset)
                chunk = fh.read()
                self._offset = fh.tell()
        except FileNotFoundError:
            raise FileNotFoundError(f"log file missing: {path}") from None
        hits = []
        for line in chunk.decode(errors="replace").splitlines():
            if pattern and (m := pattern.search(line)):
                hits.append(m.group(0)[:160])
        if hits:
            self._last_seen = now()
            if c.get("hits_are_ok") is not True:
                raise RuntimeError(f"{len(hits)} match(es): {hits[0]}")
        stale = c.get("stale_after")
        if stale and now() - self._last_seen > stale:
            raise RuntimeError(f"no new lines for {int(now() - self._last_seen)}s")
        return {"new_bytes": len(chunk), "hits": len(hits)}


PLUGINS: dict = {
    "tcp": TcpPoller,
    "udp": UdpPoller,
    "modbus_tcp": ModbusPoller,
    "ssh_exec": SshExecPoller,
    "logwatch": LogWatchPoller,
}


# --------------------------- Telegram Bot API -------------------------------

def tg_call_sync(token: str, method: str, payload: dict) -> dict:
    """One Telegram Bot API call over HTTPS, stdlib only, run in a thread."""
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=15)
    try:
        conn.request("POST", f"/bot{token}/{method}",
                     json.dumps(payload), {"Content-Type": "application/json"})
        resp = conn.getresponse()
        return json.loads(resp.read() or b"{}")
    finally:
        conn.close()


def alert_keyboard(name: str) -> dict:
    return {"inline_keyboard": [
        [{"text": "🔄 Проверить снова", "callback_data": f"run:{name}"},
         {"text": "⏸ Пауза 1ч", "callback_data": f"pause:{name}:3600"}],
        [{"text": "📊 Статус всех систем", "callback_data": "status"}],
    ]}


class Alert:
    """DOWN / RECOVERED notifications: webhook + Telegram, on state change."""

    def __init__(self, telegram: Optional[dict] = None) -> None:
        self._down: set = set()
        self.tg = telegram or None

    async def notify(self, cfg: Check, snap: dict) -> None:
        if snap.get("ok"):
            if cfg.name in self._down:                 # recovery
                self._down.discard(cfg.name)
                text = f"✅ {cfg.name}: RECOVERED (UP)"
                log.info(text)
                asyncio.create_task(self._broadcast(
                    cfg, text, {"state": "UP"}, snap))
            return
        if cfg.name in self._down or snap.get("fail_streak", 1) < 2:
            return                                     # need 2 in a row
        self._down.add(cfg.name)
        text = f"🔻 {cfg.name}: DOWN — {snap.get('error', 'fail')}"
        asyncio.create_task(self._broadcast(cfg, text, {"state": "DOWN"}, snap))

    async def _broadcast(self, cfg: Check, text: str,
                         payload: dict, snap: dict) -> None:
        payload.update({"check": cfg.name, "ts": snap["ts"]})
        if cfg.webhook:
            await self._post(cfg.webhook, payload)
        if self.tg:
            await self.tg_send(text, cfg.name)

    async def tg_send(self, text: str, name: str) -> None:
        try:
            await asyncio.to_thread(
                tg_call_sync, self.tg["token"], "sendMessage",
                {"chat_id": self.tg["chat_id"], "text": text,
                 "reply_markup": alert_keyboard(name)})
        except Exception as exc:                       # noqa: BLE001
            log.warning("telegram send failed: %s", exc)

    async def _post(self, url: str, payload: dict) -> None:
        try:
            u = urlparse(url)
            port = u.port or (443 if u.scheme == "https" else 80)
            r, w = await asyncio.open_connection(u.hostname, port)
            body = json.dumps(payload).encode()
            path = u.path or "/"
            head = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {u.hostname}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            w.write(head + body)
            await w.drain()
            await r.read(256)
            w.close()
        except Exception as exc:                       # noqa: BLE001
            log.warning("webhook failed: %s", exc)


# ------------------------------ Web dashboard -------------------------------

DASHBOARD = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>devmon</title><style>
:root{--bg:#0f141a;--card:#1b2330;--ok:#22c55e;--bad:#ef4444;--fg:#e6edf3;--dim:#8b98a5}
*{box-sizing:border-box;font-family:system-ui,sans-serif}
body{margin:0;background:var(--bg);color:var(--fg)}
header{display:flex;align-items:center;gap:12px;padding:12px 16px;background:var(--card);position:sticky;top:0;z-index:5}
h1{font-size:18px;margin:0}.sp{flex:1}
button{border:0;border-radius:8px;padding:8px 12px;background:#2d3948;color:var(--fg);cursor:pointer}
button.danger{background:#7f1d1d}
main{padding:16px;max-width:920px;margin:0 auto}
#grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px}
.card{background:var(--card);border-radius:12px;padding:12px;border-left:4px solid var(--dim)}
.card.ok{border-color:var(--ok)}.card.bad{border-color:var(--bad)}
.card h3{margin:0 0 6px;font-size:15px;display:flex;justify-content:space-between;gap:8px}
.badge{font-size:11px;padding:2px 8px;border-radius:99px;background:#223;white-space:nowrap}
.meta{font-size:13px;color:var(--dim);margin:2px 0;word-break:break-all}
.acts{display:flex;gap:6px;margin-top:8px;flex-wrap:wrap}
.acts button{font-size:12px;padding:5px 10px}
details{margin-top:16px;background:var(--card);border-radius:12px;padding:12px}
summary{cursor:pointer;font-weight:600}
label{display:block;font-size:12px;color:var(--dim);margin-top:8px}
input,select,textarea{width:100%;padding:8px;border-radius:8px;border:1px solid #334;background:#0f141a;color:var(--fg);font:inherit}
#feed{background:#0a0e13;border-radius:12px;padding:10px;font:12px/1.5 monospace;max-height:240px;overflow:auto;margin-top:16px}
.ev-down{color:var(--bad)}.ev-up{color:var(--ok)}
</style></head><body>
<header><h1>🛡 devmon</h1><span id="sum"></span><span class="sp"></span>
<button onclick="setToken()">Токен</button></header>
<main><div id="grid"></div>
<details><summary>+ Добавить проверку</summary>
<label>Имя</label><input id="f_name">
<label>Тип</label><select id="f_type">
<option value="tcp">TCP</option><option value="udp">UDP</option>
<option value="modbus_tcp">Modbus TCP</option>
<option value="ssh_exec">SSH (команда / serial)</option>
<option value="logwatch">Logwatch (лог-файл)</option></select>
<label>Хост</label><input id="f_host" placeholder="192.168.1.1">
<label>Порт</label><input id="f_port" placeholder="80">
<label>Интервал, сек</label><input id="f_interval" value="15">
<label>Webhook (необязательно)</label><input id="f_webhook">
<label>Параметры типа (JSON): path/pattern/stale_after — logwatch;
command/user/key — ssh; address/unit/scale/offset — modbus; send/expect — tcp,udp</label>
<textarea id="f_extra" rows="3"></textarea>
<button onclick="saveCheck()">Сохранить</button>
<button class="danger" onclick="cancelEdit()">Отмена</button>
<span id="edit_hint"></span>
</details>
<div id="feed"></div></main>
<script>
let token = localStorage.getItem('devmon_token') || '';
let editing = null;
function h(){ return token ? {'X-Token':token,'Content-Type':'application/json'}
                            : {'Content-Type':'application/json'}; }
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,
  c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function api(url, opts){
  const r = await fetch(url, Object.assign({headers:h()}, opts||{}));
  if (r.status === 401){ setToken(); throw new Error('unauthorized'); }
  return r;
}
function setToken(){
  token = prompt('API-токен (оставь пустым, если api_token в конфиге не задан):') || '';
  localStorage.setItem('devmon_token', token);
  refresh();
}
async function refresh(){
  try{
    const s = await (await api('/api/status')).json();
    render(s);
    const ev = await (await api('/api/events')).json();
    renderFeed(ev.events || []);
  }catch(e){}
}
function render(s){
  const grid = document.getElementById('grid'); grid.innerHTML = '';
  let up = 0, down = 0;
  for (const [name, c] of Object.entries(s.checks || {})){
    if (c.paused){ /* не в счёт */ }
    else if (c.ok) up++; else down++;
    let val = '';
    if (c.value !== undefined) val += '<div class="meta">значение: <b>' + esc(c.value) + '</b></div>';
    if (c.detail) val += '<div class="meta">' + esc(c.detail) + '</div>';
    const div = document.createElement('div');
    div.className = 'card ' + (c.paused ? '' : (c.ok ? 'ok' : 'bad'));
    div.innerHTML = '<h3>' + esc(name) + '<span class="badge">' + esc(c.type) +
      (c.paused ? ' ⏸' : '') + '</span></h3>' +
      (c.paused ? '<div class="meta">на паузе</div>' :
        (c.ok ? '<div class="meta">🟢 ' + (c.latency_ms || 0) + ' мс</div>'
              : '<div class="meta">🔴 ' + esc(c.error || 'fail') + '</div>')) + val +
      '<div class="meta">интервал ' + esc(c.interval) + 'с · сбоев подряд ' + (c.fail_streak || 0) + '</div>' +
      '<div class="acts">' +
      '<button onclick="runNow(\\'' + esc(name) + '\\')">↻ Сейчас</button>' +
      '<button onclick="toggleCheck(\\'' + esc(name) + '\\')">' + (c.paused ? '▶ Пуск' : '⏸ Пауза') + '</button>' +
      '<button onclick="editCheck(\\'' + esc(name) + '\\')">✎</button>' +
      '<button class="danger" onclick="delCheck(\\'' + esc(name) + '\\')">✕</button></div>';
    grid.appendChild(div);
  }
  document.getElementById('sum').textContent = up + ' ок · ' + down + ' проблем';
}
function renderFeed(events){
  const feed = document.getElementById('feed');
  feed.innerHTML = events.slice().reverse().map(e =>
    '<div class="' + (e.kind === 'down' ? 'ev-down' : e.kind === 'up' ? 'ev-up' : '') + '">' +
    new Date(e.ts * 1000).toLocaleTimeString() + ' [' + esc(e.check) + '] ' +
    e.kind + ': ' + esc(e.msg) + '</div>').join('');
}
async function runNow(name){ await api('/api/check/' + encodeURIComponent(name) + '/run', {method:'POST'}); refresh(); }
async function toggleCheck(name){ await api('/api/check/' + encodeURIComponent(name) + '/toggle', {method:'POST'}); refresh(); }
async function delCheck(name){
  if (!confirm('Удалить проверку ' + name + '?')) return;
  const cfg = await (await api('/api/config')).json();
  cfg.checks = (cfg.checks || []).filter(c => c.name !== name);
  await api('/api/config', {method:'POST', body: JSON.stringify(cfg)});
  refresh();
}
async function editCheck(name){
  const cfg = await (await api('/api/config')).json();
  const c = (cfg.checks || []).find(x => x.name === name);
  if (!c) return;
  editing = name;
  f_name.value = c.name; f_type.value = c.type || 'tcp';
  f_host.value = c.host || ''; f_port.value = c.port || '';
  f_interval.value = c.interval || 15; f_webhook.value = c.webhook || '';
  const extra = Object.assign({}, c);
  ['name','type','host','port','interval','timeout','webhook'].forEach(k => delete extra[k]);
  f_extra.value = Object.keys(extra).length ? JSON.stringify(extra) : '';
  document.getElementById('edit_hint').textContent = 'редактирование: ' + name;
  document.querySelector('details').open = true;
}
function cancelEdit(){ editing = null;
  ['f_name','f_host','f_port','f_webhook','f_extra'].forEach(id => document.getElementById(id).value = '');
  document.getElementById('edit_hint').textContent = ''; }
async function saveCheck(){
  let extra = {};
  try{ extra = JSON.parse(document.getElementById('f_extra').value || '{}'); }
  catch(e){ return alert('Некорректный JSON в параметрах'); }
  const cfg = await (await api('/api/config')).json();
  const name = f_name.value.trim();
  if (!name) return alert('Укажите имя');
  const chk = Object.assign({}, extra, {
    name: name, type: f_type.value, host: f_host.value,
    port: f_port.value, interval: +f_interval.value || 15 });
  if (f_webhook.value) chk.webhook = f_webhook.value;
  cfg.checks = (cfg.checks || []).filter(c => c.name !== name && c.name !== editing);
  cfg.checks.push(chk);
  const r = await api('/api/config', {method:'POST', body: JSON.stringify(cfg)});
  if (!r.ok){ alert('Ошибка сохранения: ' + await r.text()); return; }
  editing = null; cancelEdit(); refresh();
}
refresh(); setInterval(refresh, 3000);
</script></body></html>
"""


# ------------------------------- REST API -----------------------------------

class App:
    """Holds config, pollers, status; supports live config reload."""

    def __init__(self, cfg: dict, config_path: str) -> None:
        self.cfg = cfg
        self.config_path = config_path
        self.status = Status()
        self.alert = Alert(cfg.get("telegram"))
        self.pollers: dict = {}
        self.tasks: list = []

    # -- poller management ---------------------------------------------------

    def make_check(self, raw: dict) -> Check:
        raw = dict(raw)
        raw.setdefault("type", "tcp")
        extra = {k: v for k, v in raw.items()
                 if k not in {"name", "type", "interval", "timeout", "webhook"}}
        return Check(name=raw["name"], type=raw["type"],
                     interval=float(raw.get("interval", 10)),
                     timeout=float(raw.get("timeout", 5)),
                     webhook=raw.get("webhook"), extra=extra)

    def start_pollers(self) -> None:
        for raw in self.cfg.get("checks", []):
            check = self.make_check(raw)
            plugin = PLUGINS.get(check.type)
            if plugin is None:
                raise SystemExit(f"unknown check type: {check.type}")
            poller = plugin(check, self.status, self.alert)
            self.pollers[check.name] = poller
            self.tasks.append(asyncio.create_task(poller.run(), name=check.name))

    async def stop_pollers(self) -> None:
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks.clear()
        self.pollers.clear()

    async def apply_config(self, new_cfg: dict) -> None:
        checks = new_cfg.get("checks") or []
        names = set()
        for c in checks:
            if not c.get("name") or not isinstance(c.get("name"), str):
                raise ValueError("every check needs a non-empty 'name'")
            if c["name"] in names:
                raise ValueError(f"duplicate check name: {c['name']}")
            names.add(c["name"])
            if PLUGINS.get(c.get("type", "tcp")) is None:
                raise ValueError(f"unknown check type: {c.get('type')}")
            if c.get("interval") is not None and float(c["interval"]) <= 0:
                raise ValueError(f"interval must be > 0: {c['name']}")
        new_cfg["checks"] = checks
        with open(self.config_path, "w", encoding="utf-8") as fh:
            yaml.safe_dump(new_cfg, fh, allow_unicode=True, sort_keys=False)
        self.cfg = new_cfg
        self.alert.tg = new_cfg.get("telegram")
        await self.stop_pollers()
        self.status.prune(names)
        self.start_pollers()
        log.info("config reloaded: %d check(s)", len(checks))

    # -- helpers -------------------------------------------------------------

    def status_payload(self) -> dict:
        snap = self.status.snapshot()
        for name, p in self.pollers.items():
            if name in snap["checks"]:
                snap["checks"][name]["paused"] = p.paused
        return snap

    def status_text(self) -> str:
        snap = self.status_payload()
        lines = [f"🛡 devmon — {len(snap['checks'])} проверок, "
                 f"uptime {int(snap['uptime_s'])}с"]
        for name, s in snap["checks"].items():
            if s.get("paused"):
                state = "⏸ пауза"
            elif s.get("ok"):
                state = "🟢 OK"
            else:
                state = "🔴 DOWN"
            extra = ""
            if "value" in s:
                extra = f" value={s['value']}"
            elif s.get("detail"):
                extra = f" {str(s['detail'])[:60]}"
            lines.append(f"{state} {name} [{s.get('type')}]{extra}")
        return "\n".join(lines)


async def telegram_bot(app: App) -> None:
    """Long-polling Telegram bot: /status command + inline-button actions."""
    tg = app.cfg.get("telegram") or {}
    token, chat_id = tg.get("token"), tg.get("chat_id")
    if not token or not chat_id:
        return
    log.info("telegram bot: polling enabled (chat %s)", chat_id)
    offset = 0

    async def send(text: str, kb: Optional[dict] = None) -> None:
        payload: dict = {"chat_id": chat_id, "text": text}
        if kb:
            payload["reply_markup"] = kb
        try:
            await asyncio.to_thread(tg_call_sync, token, "sendMessage", payload)
        except Exception as exc:                       # noqa: BLE001
            log.warning("telegram send failed: %s", exc)

    while True:
        try:
            data = await asyncio.to_thread(
                tg_call_sync, token, "getUpdates",
                {"offset": offset + 1, "timeout": 25})
            for upd in data.get("result", []):
                offset = max(offset, int(upd.get("update_id", offset)))
                cb = upd.get("callback_query")
                msg = upd.get("message")
                if cb:
                    action = cb.get("data", "")
                    try:
                        await asyncio.to_thread(
                            tg_call_sync, token, "answerCallbackQuery",
                            {"callback_query_id": cb.get("id")})
                    except Exception:
                        pass
                    if action == "status":
                        await send(app.status_text())
                    elif action.startswith("run:"):
                        name = action[4:]
                        if p := app.pollers.get(name):
                            p.trigger()
                            await send(f"🔄 {name}: внеочередной опрос запущен")
                    elif action.startswith("pause:"):
                        _, name, secs = action.split(":", 2)
                        if p := app.pollers.get(name):
                            p.pause_for(int(secs))
                            await send(
                                f"⏸ {name}: пауза на {int(secs) // 60} мин")
                elif msg:
                    text = (msg.get("text") or "").strip()
                    if text in {"/status", "/start"}:
                        await send(app.status_text(), alert_keyboard(
                            next(iter(app.pollers), "")))
        except asyncio.CancelledError:
            raise
        except Exception as exc:                       # noqa: BLE001
            log.warning("telegram poll failed: %s", exc)
            await asyncio.sleep(5)


def _json_response(code: int, data: Any) -> tuple:
    body = json.dumps(data, ensure_ascii=False).encode()
    return code, "application/json", body


async def http_server(app: App, port: int) -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request_line = await asyncio.wait_for(reader.readline(), 10)
            method, raw_path, _ = request_line.decode().split(" ", 2)
            headers = {}
            while True:
                h = await reader.readline()
                if h in (b"\r\n", b"\n", b""):
                    break
                k, _, v = h.decode().partition(":")
                headers[k.strip().lower()] = v.strip()
            body = b""
            if cl := headers.get("content-length"):
                body = await reader.read(int(cl))
            path, _, query = raw_path.partition("?")
            q_token = (parse_qs(query).get("token") or [""])[0]
            token = headers.get("x-token") or q_token

            if method == "GET" and path == "/":
                code, ctype, out = 200, "text/html; charset=utf-8", DASHBOARD.encode()
            elif path.startswith("/api/"):
                if app.cfg.get("api_token") and token != app.cfg["api_token"]:
                    code, ctype, out = _json_response(401, {"error": "unauthorized"})
                elif method == "GET" and path == "/api/status":
                    code, ctype, out = _json_response(200, app.status_payload())
                elif method == "GET" and path == "/api/events":
                    code, ctype, out = _json_response(
                        200, {"events": app.status.events()})
                elif method == "GET" and path == "/api/config":
                    code, ctype, out = _json_response(200, app.cfg)
                elif method == "POST" and path == "/api/config":
                    try:
                        new_cfg = json.loads(body.decode("utf-8"))
                        await app.apply_config(new_cfg)
                        code, ctype, out = _json_response(200, {"ok": True})
                    except Exception as exc:       # noqa: BLE001
                        code, ctype, out = _json_response(400, {"error": str(exc)})
                elif method == "POST" and (m := re.fullmatch(
                        r"/api/check/([^/]+)/(run|toggle)", path)):
                    name, action = unquote(m.group(1)), m.group(2)
                    p = app.pollers.get(name)
                    if p is None:
                        code, ctype, out = _json_response(
                            404, {"error": f"no such check: {name}"})
                    elif action == "run":
                        p.trigger()
                        code, ctype, out = _json_response(200, {"ok": True})
                    else:
                        paused = p.toggle()
                        code, ctype, out = _json_response(200, {"paused": paused})
                else:
                    code, ctype, out = _json_response(404, {"error": "not found"})
            elif method == "GET" and path == "/status":     # legacy endpoint
                code, ctype, out = _json_response(200, app.status_payload())
            else:
                code, ctype, out = _json_response(404, {"error": "not found"})

            head = (f"HTTP/1.1 {code} OK\r\n"
                    f"Content-Type: {ctype}\r\n"
                    f"Content-Length: {len(out)}\r\n"
                    "Connection: close\r\n\r\n").encode()
            writer.write(head + out)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError,
                ValueError):
            pass
        except Exception as exc:                       # noqa: BLE001
            log.error("http handler error: %r", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    server = await asyncio.start_server(handle, "0.0.0.0", port)
    log.info("HTTP API on :%d (/, /api/status, /api/events, /api/config)", port)
    async with server:
        await server.serve_forever()


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    if not cfg.get("checks"):
        raise SystemExit("config: at least one checks: entry required")
    return cfg


async def amain(cfg: dict, config_path: str) -> None:
    app = App(cfg, config_path)
    app.start_pollers()
    tasks = list(app.tasks)
    if port := int(cfg.get("http_port", 0)):
        tasks.append(asyncio.create_task(http_server(app, port)))
    if cfg.get("telegram") and cfg["telegram"].get("token"):
        tasks.append(asyncio.create_task(telegram_bot(app)))

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for s in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(s, stop.set)
    log.info("devmon %s: %d check(s) started", __version__, len(cfg["checks"]))
    await stop.wait()
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    log.info("devmon stopped")


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] in {"-h", "--help"}:
        print(f"usage: {sys.argv[0]} config.yaml [--check-config]")
        return
    cfg = load_config(sys.argv[1])
    logging.basicConfig(
        level=os.environ.get("DEVMON_LOGLEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S")
    if "--check-config" in sys.argv:
        print("config OK:", len(cfg["checks"]), "checks")
        return
    try:
        asyncio.run(amain(cfg, sys.argv[1]))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
