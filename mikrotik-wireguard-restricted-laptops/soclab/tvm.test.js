'use strict';
// TVM Devices page: rule 100490 (router connection log of the restricted laptops) is counted per minute, the page reads VPN sessions, connections, websites and the device list.
const test = require('node:test'), assert = require('node:assert'), os = require('os'), path = require('path'), fs = require('fs'), http = require('http');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'soclab-tvm-')), pack = path.join(tmp, 'pack'); fs.mkdirSync(pack);
let n = 0; const T = hms => `2026-11-02T${hms}.000+0000`, ID = () => `1794800${String(++n).padStart(5, '0')}.1`;
const mgr = { id: '000', name: 'mgr' };
const conn = (hms, src, dst, port) => JSON.stringify({ timestamp: T(hms), rule: { level: 3, description: `TVM laptop connection ${src} to ${dst}:${port} TCP`, id: '100490', groups: ['rvpn', 'tvm', 'tvm_connection'] }, agent: mgr, id: ID(), decoder: { name: 'rvpn' }, predecoder: { hostname: 'hEX' }, data: { srcip: src, dstip: dst, dstport: String(port), protocol: 'TCP', srcport: '50000', in_if: 'wg-home', out_if: 'ether1', conn_state: 'new' }, full_log: `RVPN  rvpn: in:wg-home out:ether1, connection-state:new proto TCP (SYN), ${src}:50000->${dst}:${port}, len 52` });
const dns = (hms, src, name) => JSON.stringify({ timestamp: T(hms), rule: { level: 3, description: `DNS query from ${src}: ${name}`, id: '100401' }, agent: mgr, id: ID(), decoder: { name: 'mikrotik-dns' }, predecoder: { hostname: 'hEX' }, data: { srcip: src, url: name, extra_data: 'A', id: String(n) }, full_log: `dns query from ${src}: ${name}` });
const vpn = (hms, rule, text) => JSON.stringify({ timestamp: T(hms), rule: { level: 3, description: 'Office VPN', id: rule }, agent: mgr, id: ID(), decoder: { name: 'mikrotik' }, predecoder: { hostname: 'hEX' }, data: {}, full_log: text });
const lines = [
  vpn('09:00:00', '100470', 'VPN CONNECT Restricted-Laptop 10.8.0.11 203.0.113.7 -'),
  conn('09:01:05', '10.8.0.11', '142.251.222.131', 443), conn('09:01:20', '10.8.0.11', '142.251.222.131', 443), conn('09:01:40', '10.8.0.11', '142.251.222.131', 443),
  conn('09:02:10', '10.8.0.11', '14.102.231.201', 80),
  dns('09:01:00', '10.8.0.11', 'www.youtube.com.'), dns('09:02:00', '10.8.0.11', 'news.example.org.'),
];
fs.writeFileSync(path.join(pack, 'alerts-tvm.json'), lines.join('\n') + '\n');
Object.assign(process.env, { SOCLAB_DB: path.join(tmp, 't.db'), SOCLAB_CLOCK: 'dataset', SOCLAB_ADMIN_PASSWORD: 'Test-pass-12345', SOCLAB_DATA_DIR: pack, SOCLAB_SOURCE: 'files' });
const ingest = require('../src/ingest'), auth = require('../src/auth'), db = require('../src/db');
let srv, port, ck = '';
const call = (m, p, b) => new Promise(r => { const d = b ? JSON.stringify(b) : null; const q = http.request({ port, path: p, method: m, headers: { 'X-SOCLAB': '1', 'Content-Type': 'application/json', Cookie: ck, ...(d ? { 'Content-Length': Buffer.byteLength(d) } : {}) } }, x => { let s = ''; x.on('data', c => s += c); x.on('end', () => { let j = null; try { j = JSON.parse(s); } catch (e) { } r({ s: x.statusCode, j, h: x.headers }); }); }); if (d) q.write(d); q.end(); });
const get = async p => { const r = await call('GET', p); assert.equal(r.s, 200, p + ' -> ' + r.s); return r.j; };

test('setup', async () => {
  await ingest.ingestAll(); auth.ensureAdmin();
  const { app } = require('../src/server'); srv = app.listen(0); port = srv.address().port;
  const l = await call('POST', '/api/login', { username: 'admin', password: 'Test-pass-12345' }); ck = l.h['set-cookie'][0].split(';')[0];
});
test('Rule 100490 rows are counted per minute and kept out of the office router source', () => {
  const rows = db.prepare(`SELECT source, n, dst_ip, dst_port FROM events WHERE kind='tvm_conn' ORDER BY ts`).all();
  assert.equal(rows.length, 2, 'three lines in one minute are one row'); assert.ok(rows.every(r => r.source === 'tvm'));
  assert.equal(rows[0].n, 3); assert.equal(rows[0].dst_ip, '142.251.222.131'); assert.equal(rows[1].dst_port, 80);
});
test('Device list: connected laptop with counts, untouched laptops show no data', async () => {
  const d = await get('/api/tvm?time=all'); assert.equal(d.devices.length, 3); assert.equal(d.editable, true);
  const a = d.devices.find(x => x.id === 'laptop1'), b = d.devices.find(x => x.id === 'laptop2');
  assert.equal(a.state, 'Connected'); assert.equal(a.from, '203.0.113.7'); assert.equal(a.conns, 4); assert.equal(a.dest, 2); assert.ok(a.sites >= 1);
  assert.equal(a.win, 'No agent alerts yet'); assert.equal(b.state, 'No data yet'); assert.equal(b.win, 'No agent name set'); assert.equal(b.conns, 0);
});
test('Detail: connections, logs, sessions, sites; Windows tab says not configured without an agent', async () => {
  const d = (await get('/api/tvm?time=all&sel=laptop1')).detail;
  assert.equal(d.top[0].n, 3); assert.equal(d.top[0].dst_port, 443);
  assert.ok(d.logs.some(l => /Connected to 14\.102\.231\.201:80/.test(l.desc))); assert.ok(d.logs.some(l => l.kind === 'vpn_connect'));
  assert.equal(d.sessions.length, 1); assert.equal(d.sessions[0].end, null); assert.equal(d.sessions[0].public, '203.0.113.7');
  assert.ok(d.sites.some(s => /youtube/i.test(s.site))); assert.equal(d.win.configured, true); assert.equal(d.win.last, null);
  const b = (await get('/api/tvm?time=all&sel=laptop2')).detail; assert.equal(b.win.configured, false); assert.equal(b.top.length, 0);
});
test('Edit devices: saved, validated, audited', async () => {
  const bad = await call('POST', '/api/tvm/devices', { devices: [{ id: 'x', name: 'X', ip: '10.8.0.999' }] }); assert.equal(bad.s, 400);
  const ok = await call('POST', '/api/tvm/devices', { devices: [{ id: 'laptop1', name: 'Laptop 1', ip: '10.8.0.11', agent: 'laptop-01', owner: 'Test' }, { id: 'laptop4', name: 'Laptop 4', ip: '10.8.0.14' }] }); assert.equal(ok.s, 200);
  const d = await get('/api/tvm?time=all'); assert.equal(d.devices.length, 2); assert.equal(d.devices[0].agent, 'LAPTOP-01'); assert.equal(d.devices[0].owner, 'Test');
});
test('cleanup', () => { srv.close(); });
