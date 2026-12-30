const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function escapePointer(token) {
  return String(token).replace(/~/g, '~0').replace(/\//g, '~1');
}

function unescapePointer(token) {
  return token.replace(/~1/g, '/').replace(/~0/g, '~');
}

function parsePointer(path) {
  if (path === '') return [];
  if (typeof path !== 'string' || !path.startsWith('/')) {
    throw new Error('Invalid JSON Pointer: must start with "/" or be empty string');
  }
  return path.slice(1).split('/').map(unescapePointer);
}

function deepClone(val) {
  return val === undefined ? undefined : JSON.parse(JSON.stringify(val));
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  const aArr = Array.isArray(a);
  const bArr = Array.isArray(b);
  if (aArr !== bArr) return false;
  if (aArr) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
    if (!deepEqual(a[k], b[k])) return false;
  }
  return true;
}

function computeDiff(source, target, basePath = '', ops = []) {
  if (deepEqual(source, target)) return ops;

  const isObjA = source !== null && typeof source === 'object' && !Array.isArray(source);
  const isObjB = target !== null && typeof target === 'object' && !Array.isArray(target);

  if (isObjA && isObjB) {
    const keysA = Object.keys(source);
    const keysB = Object.keys(target);
    for (const k of keysA) {
      const nextPath = basePath + '/' + escapePointer(k);
      if (!Object.prototype.hasOwnProperty.call(target, k)) {
        ops.push({ op: 'remove', path: nextPath });
      } else {
        computeDiff(source[k], target[k], nextPath, ops);
      }
    }
    for (const k of keysB) {
      if (!Object.prototype.hasOwnProperty.call(source, k)) {
        const nextPath = basePath + '/' + escapePointer(k);
        ops.push({ op: 'add', path: nextPath, value: deepClone(target[k]) });
      }
    }
    return ops;
  }

  if (Array.isArray(source) && Array.isArray(target)) {
    const minLen = Math.min(source.length, target.length);
    for (let i = 0; i < minLen; i++) {
      computeDiff(source[i], target[i], basePath + '/' + i, ops);
    }
    if (target.length > source.length) {
      for (let i = source.length; i < target.length; i++) {
        ops.push({ op: 'add', path: basePath + '/-', value: deepClone(target[i]) });
      }
    } else if (source.length > target.length) {
      for (let i = source.length - 1; i >= target.length; i--) {
        ops.push({ op: 'remove', path: basePath + '/' + i });
      }
    }
    return ops;
  }

  ops.push({ op: 'replace', path: basePath, value: deepClone(target) });
  return ops;
}

function getByPointer(doc, tokens) {
  let curr = doc;
  for (const t of tokens) {
    if (curr === null || typeof curr !== 'object') {
      throw new Error('Cannot traverse non-object at token "' + t + '"');
    }
    if (Array.isArray(curr)) {
      const idx = Number(t);
      if (!Number.isInteger(idx) || idx < 0 || idx >= curr.length) {
        throw new Error('Array index out of bounds: ' + t);
      }
      curr = curr[idx];
    } else {
      if (!Object.prototype.hasOwnProperty.call(curr, t)) {
        throw new Error('Missing object key: ' + t);
      }
      curr = curr[t];
    }
  }
  return curr;
}

function applyOperation(doc, operation) {
  if (!operation || typeof operation !== 'object' || typeof operation.op !== 'string') {
    throw new Error('Each patch entry must be an object with an "op" string');
  }
  const { op, path, from, value } = operation;
  const tokens = parsePointer(path);

  if (op === 'test') {
    const actual = getByPointer(doc, tokens);
    if (!deepEqual(actual, value)) {
      throw new Error('Test operation failed at path "' + path + '"');
    }
    return doc;
  }

  if (op === 'add') {
    if (!Object.prototype.hasOwnProperty.call(operation, 'value')) {
      throw new Error('add operation requires "value"');
    }
    if (tokens.length === 0) return deepClone(value);
    const parent = getByPointer(doc, tokens.slice(0, -1));
    const key = tokens[tokens.length - 1];
    if (Array.isArray(parent)) {
      if (key === '-') {
        parent.push(deepClone(value));
      } else {
        const idx = Number(key);
        if (!Number.isInteger(idx) || idx < 0 || idx > parent.length) {
          throw new Error('Invalid array add index: ' + key);
        }
        parent.splice(idx, 0, deepClone(value));
      }
    } else if (parent && typeof parent === 'object') {
      parent[key] = deepClone(value);
    } else {
      throw new Error('Cannot add to non-container at "' + path + '"');
    }
    return doc;
  }

  if (op === 'remove') {
    if (tokens.length === 0) throw new Error('Cannot remove root document');
    const parent = getByPointer(doc, tokens.slice(0, -1));
    const key = tokens[tokens.length - 1];
    if (Array.isArray(parent)) {
      const idx = Number(key);
      if (!Number.isInteger(idx) || idx < 0 || idx >= parent.length) {
        throw new Error('Invalid array remove index: ' + key);
      }
      parent.splice(idx, 1);
    } else if (parent && typeof parent === 'object' && Object.prototype.hasOwnProperty.call(parent, key)) {
      delete parent[key];
    } else {
      throw new Error('Cannot remove missing path "' + path + '"');
    }
    return doc;
  }

  if (op === 'replace') {
    if (!Object.prototype.hasOwnProperty.call(operation, 'value')) {
      throw new Error('replace operation requires "value"');
    }
    if (tokens.length === 0) return deepClone(value);
    const parent = getByPointer(doc, tokens.slice(0, -1));
    const key = tokens[tokens.length - 1];
    if (Array.isArray(parent)) {
      const idx = Number(key);
      if (!Number.isInteger(idx) || idx < 0 || idx >= parent.length) {
        throw new Error('Invalid array replace index: ' + key);
      }
      parent[idx] = deepClone(value);
    } else if (parent && typeof parent === 'object' && Object.prototype.hasOwnProperty.call(parent, key)) {
      parent[key] = deepClone(value);
    } else {
      throw new Error('Cannot replace missing path "' + path + '"');
    }
    return doc;
  }

  if (op === 'copy') {
    const fromTokens = parsePointer(from);
    const copied = deepClone(getByPointer(doc, fromTokens));
    return applyOperation(doc, { op: 'add', path, value: copied });
  }

  if (op === 'move') {
    const fromTokens = parsePointer(from);
    const moved = deepClone(getByPointer(doc, fromTokens));
    const afterRemove = applyOperation(doc, { op: 'remove', path: from });
    return applyOperation(afterRemove, { op: 'add', path, value: moved });
  }

  throw new Error('Unsupported RFC 6902 op: ' + op);
}

function applyPatch(document, patch) {
  if (!Array.isArray(patch)) {
    throw new Error('Patch must be a JSON array of RFC 6902 operations');
  }
  let current = deepClone(document);
  for (let i = 0; i < patch.length; i++) {
    try {
      current = applyOperation(current, patch[i]);
    } catch (err) {
      return { ok: false, error: err.message, failedIndex: i };
    }
  }
  return { ok: true, result: current, appliedCount: patch.length };
}

const HTML_PAGE = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>JSON Patch Lab — RFC 6902 Diff &amp; Apply</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #192234;
      --border: #263248;
      --text: #e6edf7;
      --muted: #93a4bd;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --add: #10b981;
      --rem: #ef4444;
      --rep: #f59e0b;
      --radius: 10px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f8;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #2563eb;
      --accent-hover: #1d4ed8;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .wrap {
      width: 100%;
      max-width: 1120px;
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 16px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }
    .brand h1 {
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
    }
    .brand p {
      margin: 2px 0 0;
      font-size: 0.875rem;
      color: var(--muted);
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    button, select {
      font-family: inherit;
      font-size: 0.85rem;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      padding: 8px 12px;
      cursor: pointer;
      max-width: 100%;
    }
    button:hover, select:hover { border-color: var(--accent); }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #fff;
      font-weight: 600;
    }
    button.primary:hover { background: var(--accent-hover); }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr;
      gap: 14px;
      margin-bottom: 14px;
    }
    @media (min-width: 768px) {
      .grid-2 { grid-template-columns: 1fr 1fr; }
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 12px;
      min-width: 0;
    }
    .card-head {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .card-head h2 {
      margin: 0;
      font-size: 0.92rem;
      font-weight: 600;
    }
    textarea {
      width: 100%;
      min-height: 210px;
      resize: vertical;
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-family: var(--mono);
      font-size: 0.82rem;
      line-height: 1.45;
    }
    textarea:focus { outline: 2px solid var(--accent); border-color: transparent; }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 14px;
    }
    .stats {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 14px;
    }
    .pill {
      font-size: 0.78rem;
      font-family: var(--mono);
      padding: 4px 10px;
      border-radius: 999px;
      background: var(--surface);
      border: 1px solid var(--border);
    }
    .pill.add { border-color: var(--add); color: var(--add); }
    .pill.rem { border-color: var(--rem); color: var(--rem); }
    .pill.rep { border-color: var(--rep); color: var(--rep); }
    .status {
      font-size: 0.85rem;
      padding: 10px 12px;
      border-radius: 8px;
      margin-bottom: 14px;
      display: none;
      word-break: break-word;
    }
    .status.ok { display: block; background: rgba(16,185,129,0.12); border: 1px solid var(--add); color: var(--text); }
    .status.err { display: block; background: rgba(239,68,68,0.12); border: 1px solid var(--rem); color: var(--text); }
    pre {
      margin: 0;
      padding: 10px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      font-family: var(--mono);
      font-size: 0.8rem;
      white-space: pre-wrap;
      word-break: break-word;
      overflow-wrap: anywhere;
      min-height: 120px;
      max-height: 320px;
      overflow-y: auto;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>JSON Patch Lab</h1>
        <p>RFC 6902 diff generator, reverse rollback builder &amp; patch validator</p>
      </div>
      <div class="toolbar">
        <select id="presetSelect" aria-label="Load preset">
          <option value="api">Preset: API Config</option>
          <option value="user">Preset: User Profile</option>
          <option value="k8s">Preset: Deploy Manifest</option>
        </select>
        <button id="themeBtn" type="button">Toggle Theme</button>
      </div>
    </header>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>Source JSON</h2>
          <button id="fmtSourceBtn" type="button">Format</button>
        </div>
        <textarea id="sourceInput" spellcheck="false" aria-label="Source JSON"></textarea>
      </div>
      <div class="card">
        <div class="card-head">
          <h2>Target JSON</h2>
          <button id="fmtTargetBtn" type="button">Format</button>
        </div>
        <textarea id="targetInput" spellcheck="false" aria-label="Target JSON"></textarea>
      </div>
    </div>

    <div class="actions">
      <button id="diffBtn" class="primary" type="button">Compute RFC 6902 Patch</button>
      <button id="applyBtn" type="button">Apply Patch to Source</button>
      <button id="swapBtn" type="button">Swap Source / Target</button>
      <button id="copyPatchBtn" type="button">Copy Patch</button>
    </div>

    <div id="statusBox" class="status" role="status"></div>

    <div class="stats" id="statsBar">
      <span class="pill">Ops: <strong id="statTotal">0</strong></span>
      <span class="pill add">+add: <strong id="statAdd">0</strong></span>
      <span class="pill rem">-remove: <strong id="statRem">0</strong></span>
      <span class="pill rep">~replace: <strong id="statRep">0</strong></span>
      <span class="pill">Bytes: <strong id="statBytes">0</strong></span>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>RFC 6902 Patch (Editable)</h2>
        </div>
        <textarea id="patchInput" spellcheck="false" aria-label="RFC 6902 Patch"></textarea>
      </div>
      <div class="card">
        <div class="card-head">
          <h2 id="rightPanelTitle">Reverse Rollback Patch</h2>
        </div>
        <pre id="rightOutput">Run "Compute RFC 6902 Patch" or "Apply Patch to Source" to inspect output.</pre>
      </div>
    </div>
  </div>

  <script>
    const PRESETS = {
      api: {
        source: {
          service: 'billing-api',
          version: '2.1.0',
          rateLimit: { rpm: 600, burst: 50 },
          features: ['invoicing', 'webhooks'],
          deprecatedFlag: true
        },
        target: {
          service: 'billing-api',
          version: '2.2.0',
          rateLimit: { rpm: 1200, burst: 50 },
          features: ['invoicing', 'webhooks', 'usage-meters'],
          tlsMinVersion: '1.3'
        }
      },
      user: {
        source: {
          id: 'usr_9481',
          role: 'member',
          prefs: { theme: 'light', alerts: true },
          tags: ['beta', 'legacy']
        },
        target: {
          id: 'usr_9481',
          role: 'admin',
          prefs: { theme: 'dark', alerts: true, digest: 'weekly' },
          tags: ['beta']
        }
      },
      k8s: {
        source: {
          kind: 'Deployment',
          replicas: 2,
          image: 'registry.local/worker:1.4.0',
          env: { LOG_LEVEL: 'info', TIMEOUT_MS: 3000 }
        },
        target: {
          kind: 'Deployment',
          replicas: 4,
          image: 'registry.local/worker:1.5.2',
          env: { LOG_LEVEL: 'warn', TIMEOUT_MS: 3000, RETRY_MAX: 3 }
        }
      }
    };

    const sourceInput = document.getElementById('sourceInput');
    const targetInput = document.getElementById('targetInput');
    const patchInput = document.getElementById('patchInput');
    const rightOutput = document.getElementById('rightOutput');
    const rightPanelTitle = document.getElementById('rightPanelTitle');
    const statusBox = document.getElementById('statusBox');
    const presetSelect = document.getElementById('presetSelect');

    function setStatus(msg, isError) {
      statusBox.textContent = msg;
      statusBox.className = 'status ' + (isError ? 'err' : 'ok');
    }

    function loadPreset(key) {
      const p = PRESETS[key] || PRESETS.api;
      sourceInput.value = JSON.stringify(p.source, null, 2);
      targetInput.value = JSON.stringify(p.target, null, 2);
      computePatch();
    }

    function updateStats(stats) {
      document.getElementById('statTotal').textContent = stats.total;
      document.getElementById('statAdd').textContent = stats.added;
      document.getElementById('statRem').textContent = stats.removed;
      document.getElementById('statRep').textContent = stats.replaced;
      document.getElementById('statBytes').textContent = stats.patchBytes;
    }

    async function computePatch() {
      let source, target;
      try {
        source = JSON.parse(sourceInput.value);
        target = JSON.parse(targetInput.value);
      } catch (e) {
        setStatus('JSON parse error: ' + e.message, true);
        return;
      }
      try {
        const res = await fetch('/api/diff', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ source, target })
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          setStatus(data.error || 'Failed to compute diff', true);
          return;
        }
        patchInput.value = JSON.stringify(data.patch, null, 2);
        rightPanelTitle.textContent = 'Reverse Rollback Patch';
        rightOutput.textContent = JSON.stringify(data.reversePatch, null, 2);
        updateStats(data.stats);
        setStatus('Computed ' + data.stats.total + ' RFC 6902 operation(s) and reverse rollback patch.', false);
      } catch (e) {
        setStatus('Request failed: ' + e.message, true);
      }
    }

    async function applyCurrentPatch() {
      let documentObj, patchArr;
      try {
        documentObj = JSON.parse(sourceInput.value);
        patchArr = JSON.parse(patchInput.value);
      } catch (e) {
        setStatus('JSON parse error: ' + e.message, true);
        return;
      }
      try {
        const res = await fetch('/api/apply', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ document: documentObj, patch: patchArr })
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          const idxInfo = data.failedIndex !== undefined ? ' (op #' + data.failedIndex + ')' : '';
          setStatus('Patch failed' + idxInfo + ': ' + (data.error || 'Unknown error'), true);
          return;
        }
        rightPanelTitle.textContent = 'Patched Result Document';
        rightOutput.textContent = JSON.stringify(data.result, null, 2);
        setStatus('Applied ' + data.appliedCount + ' operation(s) cleanly.', false);
      } catch (e) {
        setStatus('Request failed: ' + e.message, true);
      }
    }

    document.getElementById('diffBtn').addEventListener('click', computePatch);
    document.getElementById('applyBtn').addEventListener('click', applyCurrentPatch);
    document.getElementById('swapBtn').addEventListener('click', () => {
      const tmp = sourceInput.value;
      sourceInput.value = targetInput.value;
      targetInput.value = tmp;
      computePatch();
    });
    document.getElementById('copyPatchBtn').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(patchInput.value);
        setStatus('Copied RFC 6902 patch to clipboard.', false);
      } catch (_) {
        setStatus('Clipboard unavailable; select and copy manually.', true);
      }
    });
    document.getElementById('fmtSourceBtn').addEventListener('click', () => {
      try { sourceInput.value = JSON.stringify(JSON.parse(sourceInput.value), null, 2); }
      catch (e) { setStatus('Source JSON invalid: ' + e.message, true); }
    });
    document.getElementById('fmtTargetBtn').addEventListener('click', () => {
      try { targetInput.value = JSON.stringify(JSON.parse(targetInput.value), null, 2); }
      catch (e) { setStatus('Target JSON invalid: ' + e.message, true); }
    });
    presetSelect.addEventListener('change', (e) => loadPreset(e.target.value));
    document.getElementById('themeBtn').addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next);
    });

    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
      document.documentElement.setAttribute('data-theme', 'light');
    }
    loadPreset('api');
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === '/health' && request.method === 'GET') {
      return jsonResponse({ ok: true });
    }

    if (url.pathname === '/' && request.method === 'GET') {
      return new Response(HTML_PAGE, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    if (url.pathname === '/api/diff' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON request body' }, 400);
      }
      if (!body || !Object.prototype.hasOwnProperty.call(body, 'source') || !Object.prototype.hasOwnProperty.call(body, 'target')) {
        return jsonResponse({ ok: false, error: 'Request must include "source" and "target" fields' }, 400);
      }
      const patch = computeDiff(body.source, body.target);
      const reversePatch = computeDiff(body.target, body.source);
      let added = 0, removed = 0, replaced = 0;
      for (const op of patch) {
        if (op.op === 'add') added++;
        else if (op.op === 'remove') removed++;
        else if (op.op === 'replace') replaced++;
      }
      const patchBytes = new TextEncoder().encode(JSON.stringify(patch)).length;
      return jsonResponse({
        ok: true,
        patch,
        reversePatch,
        stats: { total: patch.length, added, removed, replaced, patchBytes }
      });
    }

    if (url.pathname === '/api/apply' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON request body' }, 400);
      }
      if (!body || !Object.prototype.hasOwnProperty.call(body, 'document') || !Array.isArray(body.patch)) {
        return jsonResponse({ ok: false, error: 'Request must include "document" and a "patch" array' }, 400);
      }
      const applied = applyPatch(body.document, body.patch);
      return jsonResponse(applied, applied.ok ? 200 : 422);
    }

    return jsonResponse({ ok: false, error: 'Not Found' }, 404);
  }
};