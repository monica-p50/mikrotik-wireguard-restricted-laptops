'use strict';
// TVM Devices: the restricted TVM laptops (home VPN peers). The network side comes from the router: VPN sessions (rules 100470/100471),
// connections (rule 100490, counted per minute) and website lookups (rule 100401). The Windows side comes only from a Wazuh agent on the laptop.
const db = require('./db');
const health = require('./health');
const sites = require('./sites');
const auth = require('./auth');

const MIN = 60000, HOUR = 3600000, DAY = 86400000;
const DEFAULTS = [
  { id: 'laptop1', name: 'Laptop 1', ip: '10.8.0.11', agent: 'LAPTOP-01', owner: '' },
  { id: 'laptop2', name: 'Laptop 2', ip: '10.8.0.12', agent: '', owner: '' },
  { id: 'laptop3', name: 'Laptop 3', ip: '10.8.0.13', agent: '', owner: '' },
];
const J = (s, d) => { try { const v = JSON.parse(s); return v == null ? d : v; } catch (e) { return d; } };
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function devices() {
  const r = db.prepare(`SELECT v FROM kv WHERE k='tvm_devices'`).get();
  const l = r ? J(r.v, null) : null;
  return Array.isArray(l) && l.length ? l : DEFAULTS.map(d => ({ ...d }));
}
function clean(list) {
  if (!Array.isArray(list) || !list.length || list.length > 50) throw new Error('Give between 1 and 50 devices');
  const ids = new Set(), out = [];
  for (const d of list) {
    const id = String(d.id || '').trim().toLowerCase(), ip = String(d.ip || '').trim();
    if (!/^[a-z0-9_-]{1,24}$/.test(id)) throw new Error(`Device id "${id}" must be 1 to 24 letters, digits, - or _`);
    if (ids.has(id)) throw new Error(`Device id "${id}" is used twice`); ids.add(id);
    const m = IPV4.exec(ip); if (!m || m.slice(1).some(x => +x > 255)) throw new Error(`"${ip}" is not an IPv4 address`);
    out.push({ id, name: String(d.name || id).trim().slice(0, 60), ip, agent: String(d.agent || '').trim().toUpperCase().slice(0, 60), owner: String(d.owner || '').trim().slice(0, 60) });
  }
  return out;
}
function saveDevices(list) {
  const out = clean(list);
  db.prepare(`INSERT INTO kv(k,v) VALUES ('tvm_devices',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).run(JSON.stringify(out));
  return out;
}

// VPN sessions of one laptop (connect and disconnect lines of rules 100470 / 100471), newest first
function sessions(ip, from, now) {
  const rows = db.prepare(`SELECT id, ts, kind, x FROM events WHERE kind IN ('vpn_connect','vpn_disconnect') AND src_ip=? AND ts >= ? AND ts <= ? ORDER BY ts, id`).all(ip, Math.max(0, from - 3 * DAY), now + 2 * MIN);
  const out = []; let cur = null;
  for (const e of rows) {
    const x = J(e.x, {});
    if (e.kind === 'vpn_connect') { cur = { start: e.ts, end: null, public: x.public || '', sec: null, up: null, down: null }; out.push(cur); }
    else if (cur && cur.end == null) { cur.end = e.ts; cur.sec = x.sec; cur.up = x.up; cur.down = x.down; cur = null; }
    else out.push({ start: null, end: e.ts, public: x.public || '', sec: x.sec, up: x.up, down: x.down });
  }
  return out.filter(s => (s.end || s.start || 0) >= from).reverse().slice(0, 50);
}
function lastVpn(ip) {
  return db.prepare(`SELECT ts, kind, x FROM events WHERE kind IN ('vpn_connect','vpn_disconnect') AND src_ip=? ORDER BY ts DESC, id DESC LIMIT 1`).get(ip) || null;
}
function stateOf(ip, now) {
  const v = lastVpn(ip), c = db.prepare(`SELECT MAX(COALESCE(ts2,ts)) t FROM events WHERE kind='tvm_conn' AND src_ip=?`).get(ip).t;
  const x = v ? J(v.x, {}) : {};
  if (v && v.kind === 'vpn_connect') return { state: 'Connected', since: v.ts, from: x.public || '', last: c, basis: 'VPN log' };
  if (c != null && now - c <= 10 * MIN) return { state: 'Active', since: null, from: v ? x.public || '' : '', last: c, basis: 'Connection log' };
  if (v) return { state: 'Disconnected', since: v.ts, from: x.public || '', last: c, basis: 'VPN log' };
  if (c != null) return { state: 'No traffic', since: null, from: '', last: c, basis: 'Connection log' };
  return { state: 'No data yet', since: null, from: '', last: null, basis: '' };
}
function siteRows(ip, from, now) {
  const rows = db.prepare(`SELECT ts, domain FROM dns_visits WHERE ip=? AND ts >= ? AND ts <= ? ORDER BY ts LIMIT 20000`).all(ip, from, now + 2 * MIN);
  const m = new Map();
  for (const r of rows) {
    const s = sites.site(r.domain) || r.domain, o = m.get(s) || { site: s, visits: 0, first: r.ts, last: r.ts, names: new Set() };
    o.visits++; o.last = Math.max(o.last, r.ts); o.first = Math.min(o.first, r.ts); if (o.names.size < 5) o.names.add(r.domain); m.set(s, o);
  }
  return [...m.values()].sort((a, b) => b.visits - a.visits).map(o => ({ site: o.site, visits: o.visits, first: o.first, last: o.last, names: [...o.names] }));
}
function summary(d, from, now) {
  const st = stateOf(d.ip, now);
  const c = db.prepare(`SELECT COALESCE(SUM(n),0) n, COUNT(DISTINCT dst_ip) dest, MIN(ts) first, MAX(COALESCE(ts2,ts)) last FROM events WHERE kind='tvm_conn' AND src_ip=? AND ts >= ? AND ts <= ?`).get(d.ip, from, now + 2 * MIN);
  const ag = d.agent ? db.prepare('SELECT ip, last_ts FROM agents WHERE name=?').get(d.agent) : null;
  return { id: d.id, name: d.name, ip: d.ip, agent: d.agent, owner: d.owner, ...st, conns: c.n, dest: c.dest, first: c.first, last_conn: c.last, sites: siteRows(d.ip, from, now).length,
    win: !d.agent ? 'No agent name set' : ag ? 'Agent reporting' : 'No agent alerts yet', win_last: ag ? ag.last_ts : null };
}
const WIN_KINDS = { win_logon: 'Logons', win_fail: 'Failed logons', win_cmd: 'Commands', win_fileact: 'File actions', win_delete: 'Deletes', win_usb: 'USB drives', win_site: 'Website lookups', win_vpnprog: 'VPN programs', win_remotetool: 'Remote tools', win_script_file: 'Script files' };
function detail(d, from, now) {
  if (!d) return null;
  const top = db.prepare(`SELECT dst_ip, dst_port, proto, SUM(n) n, MAX(COALESCE(ts2,ts)) last FROM events WHERE kind='tvm_conn' AND src_ip=? AND ts >= ? AND ts <= ? GROUP BY dst_ip, dst_port, proto ORDER BY n DESC LIMIT 30`).all(d.ip, from, now + 2 * MIN);
  const logs = db.prepare(`SELECT id, ts, ts2, kind, dst_ip, dst_port, proto, n, summary FROM events WHERE src_ip=? AND kind IN ('tvm_conn','vpn_connect','vpn_disconnect') AND ts >= ? AND ts <= ? ORDER BY ts DESC, id DESC LIMIT 100`).all(d.ip, from, now + 2 * MIN)
    .map(e => ({ id: e.id, t: e.ts, kind: e.kind, n: e.n || 1, desc: e.kind === 'tvm_conn' ? `Connected to ${e.dst_ip}${e.dst_port ? ':' + e.dst_port : ''} ${e.proto || ''}`.trim() : (e.summary || e.kind) }));
  let win = { configured: !!d.agent, rows: [], counts: [], last: null };
  if (d.agent) {
    const ag = db.prepare('SELECT last_ts FROM agents WHERE name=?').get(d.agent); win.last = ag ? ag.last_ts : null;
    win.counts = db.prepare(`SELECT kind, SUM(n) n FROM events WHERE source='windows' AND domain=? AND ts >= ? AND ts <= ? GROUP BY kind ORDER BY n DESC`).all(d.agent, from, now + 2 * MIN).map(r => ({ kind: r.kind, label: WIN_KINDS[r.kind] || r.kind, n: r.n }));
    win.rows = db.prepare(`SELECT id, ts, kind, user, path, summary FROM events WHERE source='windows' AND domain=? AND ts >= ? AND ts <= ? AND kind <> 'win_site' ORDER BY ts DESC, id DESC LIMIT 60`).all(d.agent, from, now + 2 * MIN)
      .map(r => ({ id: r.id, t: r.ts, label: WIN_KINDS[r.kind] || r.kind, user: r.user || '', what: r.summary || r.path || '' }));
  }
  return { id: d.id, name: d.name, ip: d.ip, agent: d.agent, owner: d.owner, sessions: sessions(d.ip, from, now), sites: siteRows(d.ip, from, now).slice(0, 60), top, logs, win };
}

function mount(r, h) {
  const { viewed, needRole } = h;
  r.get('/tvm', (req, res) => {
    viewed(req, 'tvm');
    const now = health.nowMs(), t = req.query.time === 'all' ? 0 : (Number(req.query.time) || DAY), from = t ? now - t : 0;
    const list = devices(), sel = String(req.query.sel || '');
    const admin = !!req.user && req.user.role === 'admin';
    res.json({ now, time: t, editable: admin, devices: list.map(d => summary(d, from, now)), detail: sel ? detail(list.find(d => d.id === sel), from, now) : null, config: admin ? list : undefined });
  });
  r.post('/tvm/devices', needRole('admin'), (req, res) => {
    try { const out = saveDevices((req.body || {}).devices); auth.audit(req, 'tvm_devices', null, { n: out.length }); res.json({ ok: true, devices: out }); }
    catch (e) { res.status(400).json({ error: e.message }); }
  });
}
module.exports = { mount, devices, saveDevices, summary, detail, sessions, stateOf };
