(() => {
  const state = { cases: [], results: {}, endpoints: {} };
  const tbody = document.querySelector('#matrix tbody');
  const statusEl = document.getElementById('matrix-status');
  const btnAll = document.getElementById('run-all');

  function endpointKeys() {
    return Object.keys(state.endpoints);
  }

  function renderHead() {
    const tr = document.getElementById('matrix-head');
    if (!tr) return;
    const labels = endpointKeys().length
      ? endpointKeys().map(k => state.endpoints[k].label || k)
      : ['Direct (no WAF)', 'ModSecurity · active', 'ModSecurity · detect', 'Coraza · active', 'Coraza · detect'];
    tr.innerHTML = '<th>Case</th>' + labels.map(l => `<th>${escapeHtml(l)}</th>`).join('') + '<th></th>';
  }

  function cellHtml(caseId, key, meta) {
    const r = (state.results[caseId] || {})[key];
    if (!r) return '<div class="cell loading">…</div>';
    if (r.error) return `<div class="cell bad"><div class="code">ERR</div><div class="sub">${escapeHtml(r.error.slice(0, 90))}</div></div>`;
    const title = JSON.stringify({ headers: r.headers, snippet: r.body_snippet, marker: r.marker_seen }, null, 2);
    const mode = meta.kind || (key === 'direct' ? 'direct' : (key.endsWith('_active') ? 'active' : 'detect'));
    let expectedBlocked = false;
    if (mode === 'active') {
      const c = state.cases.find(c => c.id === caseId);
      expectedBlocked = !!(c && c.active_block_expected);
    }
    const ok = (mode === 'active') ? (r.blocked === expectedBlocked) : (!r.blocked);
    let badge;
    if (r.blocked) badge = `<span class="badge red">${r.status} BLOCKED</span>`;
    else badge = `<span class="badge green">${r.status} ALLOWED</span>`;
    const marker = r.marker_seen ? '<span class="badge amber">marker seen</span>' : '';
    const engine = r.headers['x-waf-engine'] ? `<div class="sub">engine: ${escapeHtml(r.headers['x-waf-engine'])}</div>` : '';
    const rule = r.headers['x-waf-rule'] ? `<div class="sub">rule: ${escapeHtml(r.headers['x-waf-rule'])}</div>` : '';
    return `<div class="cell ${ok ? 'ok' : 'bad'}" title="${escapeAttr(title)}">${badge} ${marker}${engine}${rule}</div>`;
  }

  function render() {
    renderHead();
    tbody.innerHTML = '';
    for (const c of state.cases) {
      const tr = document.createElement('tr');
      tr.dataset.case = c.id;
      tr.innerHTML = `<td><div class="case-name">${escapeHtml(c.name)}</div>
        <div class="case-meta">${escapeHtml(c.category)} · ${escapeHtml(c.cwe || '')}</div></td>`;
      const keys = endpointKeys().length ? endpointKeys() : ['direct', 'modsec_active', 'modsec_detect', 'coraza_active', 'coraza_detect'];
      for (const key of keys) {
        const td = document.createElement('td');
        td.innerHTML = cellHtml(c.id, key, state.endpoints[key] || {});
        tr.appendChild(td);
      }
      const action = document.createElement('td');
      const b = document.createElement('button');
      b.textContent = 'Run';
      b.className = 'preset';
      b.title = 'Re-run this single case across all endpoints';
      b.onclick = () => run({ caseId: c.id });
      action.appendChild(b);
      tr.appendChild(action);
      tbody.appendChild(tr);
    }
  }

  async function run(opts = {}) {
    statusEl.textContent = opts.caseId ? `Running ${opts.caseId} across endpoints…` : `Running ${state.cases.length} cases across 5 endpoints…`;
    btnAll.disabled = true;
    try {
      const url = opts.caseId ? `/lab/run?case=${encodeURIComponent(opts.caseId)}` : '/lab/run';
      const resp = await fetch(url, { cache: 'no-store' });
      const data = await resp.json();
      if (data.error) throw new Error(data.error);
      if (data.endpoints) state.endpoints = data.endpoints;
      if (data.cases) {
        if (opts.caseId) {
          const one = data.cases[0];
          const existing = state.cases.findIndex(c => c.id === one.id);
          if (existing >= 0) state.cases[existing] = one; else state.cases.push(one);
        } else {
          state.cases = data.cases;
        }
      }
      Object.assign(state.results, data.results || {});
      render();
      statusEl.textContent = opts.caseId ? `Updated ${opts.caseId}.` : `Completed at ${new Date().toLocaleTimeString()}.`;
    } catch (e) {
      statusEl.textContent = 'Error: ' + e.message;
    } finally {
      btnAll.disabled = false;
    }
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  }
  function escapeAttr(s) { return escapeHtml(s).replace(/\n/g, '&#10;'); }
  function setField(id, value) {
    const el = document.getElementById(id);
    if (el) el.value = value;
  }
  document.addEventListener('click', ev => {
    const btn = ev.target.closest('[data-fill]');
    if (!btn) return;
    ev.preventDefault();
    if (btn.dataset.case) {
      const c = state.cases.find(c => c.id === btn.dataset.case);
      if (c) setField(btn.dataset.fill, c.payload || c.path);
    } else {
      setField(btn.dataset.fill, btn.dataset.value || '');
      if (btn.dataset.fill2) setField(btn.dataset.fill2, btn.dataset.value2 || '');
    }
  });
  document.getElementById('btn-shell').addEventListener('click', async () => {
    const out = document.getElementById('upload-output');
    out.hidden = false;
    out.textContent = 'Sending multipart PHP webshell payload…';
    try {
      const fd = new FormData();
      fd.append('file', new Blob(['<?php system($_GET["cmd"]); ?>\n'], { type: 'application/x-php' }), 'shell.php');
      const r = await fetch('/upload', { method: 'POST', body: fd });
      const text = await r.text();
      out.textContent = `HTTP ${r.status}\n${text.slice(0, 1500)}`;
    } catch (e) {
      out.textContent = 'Error: ' + e.message;
    }
  });
  document.getElementById('xml-form').addEventListener('submit', async ev => {
    ev.preventDefault();
    const xml = document.getElementById('f-xml').value;
    const out = document.getElementById('xml-output');
    out.hidden = false;
    out.textContent = 'Sending raw application/xml request…';
    try {
      const r = await fetch('/xml', { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: xml });
      const text = await r.text();
      out.textContent = `HTTP ${r.status}\n${text.slice(0, 1600)}`;
    } catch (e) {
      out.textContent = 'Error: ' + e.message;
    }
  });
  btnAll.addEventListener('click', () => run());
  (async () => {
    try {
      const meta = await (await fetch('/lab/cases', { cache: 'no-store' })).json();
      state.cases = meta.cases || [];
      state.endpoints = meta.endpoints || {};
      statusEl.textContent = 'Cases loaded; running matrix…';
      await run();
    } catch (e) {
      statusEl.textContent = 'Failed to load cases: ' + e.message;
    }
  })();
})();
