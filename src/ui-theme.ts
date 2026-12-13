import { logo } from './ui-logo.js';

export const themeHead = `<link href="https://fonts.googleapis.com/css2?family=Michroma&family=Instrument+Sans:wght@400;600&display=swap" rel="stylesheet" />
<style>
  * { box-sizing: border-box; }
  body { margin: 0; background: #04070d; color: #96a8b8; font: 15px/1.6 'Instrument Sans', system-ui, sans-serif; padding: 24px 20px 48px; }
  #sky { position: fixed; inset: 0; z-index: -1; }
  .wrap { max-width: 980px; margin: 0 auto; }
  .logo { display: block; width: 100%; max-height: 340px; object-fit: contain; -webkit-mask-image: radial-gradient(closest-side, #000 68%, transparent); mask-image: radial-gradient(closest-side, #000 68%, transparent); }
  .badge { color: #2dd4bf; font-size: 14px; }
  h1, h2 { font-family: Michroma, sans-serif; font-weight: 400; color: #edf3f8; }
  h1 { font-size: clamp(34px, 6vw, 58px); margin: 28px 0 8px; background: linear-gradient(178deg, #fff 15%, #b9c8d6 45%, #5d7185 58%, #eef6fc 85%); -webkit-background-clip: text; background-clip: text; color: transparent; }
  h2 { font-size: 17px; margin: 32px 0 12px; }
  h3 { color: #edf3f8; font-size: 15px; margin: 0 0 6px; }
  a, code { color: #58c4dc; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); margin: 28px 0; }
  .grid .card { border-top: 1px solid #275769; padding: 18px 16px 0 0; position: relative; }
  .grid .card::before { content: '✦'; position: absolute; top: -13px; left: 0; color: #edf3f8; text-shadow: 0 0 10px #58c4dc; }
  div.card:not(.grid .card) { background: #0c141dd9; border: 1px solid #275769; border-radius: 18px; padding: 22px; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
  input { flex: 1; min-width: 240px; background: #04070d; border: 1px solid #1e3543; color: #edf3f8; padding: 10px 16px; border-radius: 99px; }
  button { font: 600 14px 'Instrument Sans', sans-serif; background: #edf3f8; color: #04070d; border: 1px solid #edf3f8; border-radius: 99px; padding: 10px 20px; cursor: pointer; }
  button.secondary { background: #0c141d; color: #edf3f8; border-color: #275769; }
  button:hover { box-shadow: 0 0 22px #58c4dc66; }
  button:disabled { opacity: 0.55; cursor: wait; }
  :focus-visible { outline: 2px solid #58c4dc; outline-offset: 3px; }
  pre { background: #070c13e6; border: 1px solid #1e3543; border-radius: 12px; padding: 16px; color: #cbd5e1; font-size: 13px; white-space: pre-wrap; word-break: break-word; }
  .status { margin-top: 12px; color: #fbbf24; }
  footer { display: flex; flex-direction: column; align-items: center; gap: 2px; margin-top: 56px; font-size: 13px; }
  footer img { width: 180px; -webkit-mask-image: radial-gradient(closest-side, #000 70%, transparent); mask-image: radial-gradient(closest-side, #000 70%, transparent); }
  #report { border: 1px solid #1e3543; border-radius: 16px; background: #070c13e6; padding: 20px; }
  .stats { display: flex; gap: 32px; flex-wrap: wrap; margin-bottom: 16px; }
  .stats b { display: block; font: 30px Michroma, sans-serif; }
  .scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e3543; vertical-align: top; }
  th { color: #edf3f8; font-weight: 600; }
  td { overflow-wrap: anywhere; }
  td small { display: block; color: #96a8b8; margin-top: 4px; }
  .pill { border: 1px solid currentColor; border-radius: 99px; padding: 2px 10px; font-size: 12px; white-space: nowrap; }
  .ALLOWED { color: #2dd4bf; } .REVIEW { color: #fbbf24; } .BLOCKED { color: #f87171; }
  details { margin-top: 16px; } summary { cursor: pointer; color: #58c4dc; }
  :root { --silver: linear-gradient(178deg, #fff 0%, #c9d6e1 38%, #6f8397 52%, #b7c6d4 70%, #f4f9fc 100%);
    --edge: linear-gradient(135deg, #fff, #5d7185 22%, #24313f 45%, #8fa2b4 68%, #fff 82%, #47596b); }
  button, button.secondary, input::file-selector-button { font: 600 14px 'Instrument Sans', sans-serif; border: 1px solid transparent; border-radius: 99px; cursor: pointer; transition: filter .2s, box-shadow .2s; }
  button { background: var(--silver) padding-box, var(--edge) border-box; color: #04070d; text-shadow: 0 1px 0 #ffffff80; box-shadow: inset 0 1px 0 #fff, 0 3px 12px #0009; }
  button.secondary, input::file-selector-button { background: linear-gradient(#111b26, #070c13) padding-box, var(--edge) border-box; color: #edf3f8; text-shadow: none; box-shadow: none; }
  button:hover, input::file-selector-button:hover { filter: brightness(1.15); box-shadow: 0 0 18px #c9d6e166; }
  input::file-selector-button { padding: 5px 14px; margin-right: 12px; font-size: 13px; }
  input[type="file"] { padding: 5px 16px 5px 6px; line-height: 30px; color: #96a8b8; }
  input { border: 1px solid transparent; background: linear-gradient(#04070d, #04070d) padding-box, var(--edge) border-box; }
  div.card:not(.grid .card), #report { border: 1px solid transparent; background: linear-gradient(#0a111a, #0a111a) padding-box, var(--edge) border-box; box-shadow: 0 0 30px #8fa2b41f; }
  input[type="file"] { display: none; }
  .upload { flex: 1; min-width: 240px; display: flex; align-items: center; gap: 12px; padding: 10px 18px; border: 1px solid transparent; border-radius: 99px; cursor: pointer; font-family: ui-monospace, Consolas, monospace; font-size: 14px; color: #96a8b8; overflow-wrap: anywhere;
    background: linear-gradient(#04070d, #04070d) padding-box, var(--edge) border-box; }
  .upload::before { content: ''; flex: 0 0 20px; height: 20px; background: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23edf3f8' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M12 16V4M7 9l5-5 5 5M4 16v4h16v-4'/%3E%3C/svg%3E") center / contain no-repeat; }
  .upload:hover { box-shadow: 0 0 18px #c9d6e166; }
  .upload.picked { color: #edf3f8; border-color: #2dd4bf; background: #04070d; }
  #targetUrl, .upload { height: 46px; font: 14px/24px ui-monospace, Consolas, monospace; }
  #targetUrl { padding: 10px 18px 10px 50px; color: #edf3f8; background: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23edf3f8' stroke-width='1.8'%3E%3Ccircle cx='12' cy='12' r='9'/%3E%3Cpath d='M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18z'/%3E%3C/svg%3E") 18px center / 20px no-repeat padding-box, linear-gradient(#04070d, #04070d) padding-box, var(--edge) border-box; }
  #targetUrl::placeholder { color: #96a8b8; opacity: 1; }
  #targetUrl:hover { box-shadow: 0 0 18px #c9d6e166; }
  .upload { height: auto; min-height: 46px; }
  div.card:not(.grid .card) { border-color: transparent !important; }
  .status { display: flex; align-items: center; gap: 10px; font: 13px/1.6 ui-monospace, Consolas, monospace; color: #b7c6d4; overflow-wrap: anywhere; }
  .status::before { content: '✦'; color: #edf3f8; text-shadow: 0 0 10px #58c4dc; }
  .status.error, .status.error::before { color: #f87171; }
  .limit { border-left: 3px solid #fbbf24; padding: 8px 14px; color: #edf3f8; font-size: 16px; }
</style>`;

export const themeHeader = `<canvas id="sky" aria-hidden="true"></canvas>`;

export const themeSky = String.raw`<footer><img src="${logo}" alt="Team TITRIT logo" />Built by Team TITRIT</footer>
<script>
(() => {
  const c = document.getElementById('sky'), g = c.getContext('2d');
  function draw() {
    c.width = innerWidth; c.height = innerHeight;
    const s = Array.from({ length: Math.min(150, (c.width * c.height) / 9000) }, () => [Math.random() * c.width, Math.random() * c.height]);
    g.fillStyle = '#dcebf599'; g.strokeStyle = '#58c4dc30';
    s.forEach(([x, y], i) => {
      g.fillRect(x, y, 1.6, 1.6);
      s.slice(i + 1).forEach(([a, b]) => {
        if (Math.hypot(x - a, y - b) < 80) { g.beginPath(); g.moveTo(x, y); g.lineTo(a, b); g.stroke(); }
      });
    });
  }
  addEventListener('resize', draw); draw();
})();
(() => {
  if (!document.getElementById('auditOutput')) return;
  const pre = document.getElementById('auditOutput');
  const box = document.createElement('div');
  box.id = 'report';
  pre.replaceWith(box);
  pre.id = 'raw';
  const el = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const table = (head, rows) => {
    const wrap = el('div', undefined, 'scroll'), t = el('table'), h = el('tr');
    head.forEach((x) => h.append(el('th', x)));
    t.append(h);
    rows.forEach((r) => {
      const tr = el('tr');
      r.forEach((c) => { const td = el('td'); td.append(c); tr.append(td); });
      t.append(tr);
    });
    wrap.append(t);
    return wrap;
  };
  const show = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
  const endpoints = (list) => table(['Verdict', 'Endpoint', 'Tool', 'Risk'], list.map((e) => {
    const verdict = e.disposition || 'BLOCKED';
    const path = el('div', e.method + ' ' + e.pathTemplate);
    const why = e.riskReason || e.reason;
    if (why) path.append(el('small', why));
    return [el('span', verdict, 'pill ' + verdict), path, e.toolName || (verdict === 'BLOCKED' ? 'Not registered' : ''), String(e.riskScore)];
  }));
  const markdown = (text) => {
    let rows = [];
    const flush = () => {
      if (rows.length) box.append(table(rows[0], rows.slice(1)));
      rows = [];
    };
    text.split('\n').forEach((line) => {
      const clean = line.replace(/[\x60*]/g, '').trim();
      if (clean.startsWith('|')) {
        if (!/^[|\s:-]+$/.test(clean)) rows.push(clean.slice(1, -1).split('|').map((c) => c.trim()));
        return;
      }
      flush();
      if (clean.startsWith('#')) box.append(el('h3', clean.replace(/^#+\s*/, '')));
      else if (clean && !/^-+$/.test(clean)) box.append(el('div', clean));
    });
    flush();
  };
  const file = document.getElementById('harFile');
  const hint = 'Upload a .har or .json file';
  const upload = el('label', hint, 'upload');
  upload.htmlFor = 'harFile';
  upload.tabIndex = 0;
  upload.title = 'Upload a .har or .json file';
  upload.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); file.click(); }
  });
  file.before(upload);
  file.addEventListener('change', () => {
    const name = file.files[0] ? file.files[0].name : '';
    upload.textContent = name || hint;
    upload.classList.toggle('picked', !!name);
  });
  const status = document.getElementById('status');
  new MutationObserver(() => status.classList.toggle('error', status.textContent.startsWith('Error')))
    .observe(status, { childList: true });
  window.showOutput = (title, text) => {
    document.getElementById('resultsTitle').textContent = title;
    document.getElementById('resultsWrap').style.display = 'block';
    box.replaceChildren();
    const main = text.split('\n\n=== REGISTERED MCP TOOLS ===')[0];
    let data;
    try { data = JSON.parse(main); } catch { data = null; }
    if (data && data.status === 'limit_reached') {
      box.append(el('div', data.message, 'limit'));
    } else if (data && typeof data === 'object') {
      const list = data.evaluations || [...(data.registeredTools || data.activeVerifiedTools || []), ...(data.blockedEndpoints || [])];
      if (data.summaryCounts) {
        const stats = el('div', undefined, 'stats');
        ['allowed', 'review', 'blocked'].forEach((k) => {
          const d = el('div', k[0].toUpperCase() + k.slice(1), k.toUpperCase());
          d.prepend(el('b', String(data.summaryCounts[k] ?? 0)));
          stats.append(d);
        });
        box.append(stats);
      }
      if (list.length) box.append(endpoints(list));
      else {
        box.append(table(['Field', 'Value'], Object.entries(data).map(([k, v]) => [k, show(v)])));
      }
    } else markdown(main);
    const details = el('details');
    pre.textContent = text;
    details.append(el('summary', 'Raw output'), pre);
    box.append(details);
    document.getElementById('resultsWrap').scrollIntoView({ behavior: 'smooth' });
  };
})();
</script>`;