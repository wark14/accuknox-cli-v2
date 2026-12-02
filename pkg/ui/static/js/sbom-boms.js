// SBOM result cards: one card per SBOM when several are created, each with its own
// coverage, output, CERT-In values, download, publish and report. Plus batch actions.

// CERT-In fields an SBOM can override. Keys match the enrichment parameters.
const BOM_FIELDS = [
  ['supplierName', 'Supplier name'],
  ['componentDescription', 'Description'],
  ['componentOrigin', 'Origin'],
  ['criticality', 'Criticality'],
  ['releaseDate', 'Release date'],
  ['eolDate', 'EOL date'],
  ['patchStatus', 'Patch status'],
  ['usageRestrictions', 'Usage restrictions'],
  ['notes', 'Notes'],
];
window._sbomOverrides = window._sbomOverrides || {};

function bomEl(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

/* Tag an SBOM is known by (matches the backend's provenance tag). */
function overrideTagFor(id) {
  if (pickMode() !== 'projects') return id;
  const [path, sid] = splitItemKey(id);
  return (path === '.' ? 'root' : path) + '-' + sid;   // same tag the backend uses
}

function pickLabelFor(id) {
  if (pickMode() === 'projects') {
    const [path, sid] = splitItemKey(id);
    const pj = projectOf(path);
    const t = pj && (pj.techs || []).find(x => x.id === sid);
    return (path === '.' ? 'Project at the root' : path) + ' · ' + (t ? t.label : sid);
  }
  return stackLabelOf(id);
}

/* One block per selected technology or project, with its own CERT-In fields. */
function renderOverrideEditors(ids) {
  const host = document.getElementById('sbom-override-host');
  if (!host) return;
  host.innerHTML = '';
  if (!ids.length) return;
  host.appendChild(bomEl('div', 'ovr-title', 'CERT-In values for each SBOM (optional). Blank fields use the shared CERT-In section below.'));
  for (const id of ids) {
    const tag = overrideTagFor(id);
    const det = bomEl('details', 'ovr-item');
    det.appendChild(bomEl('summary', null, pickLabelFor(id)));
    const grid = bomEl('div', 'ovr-grid');
    for (const [key, label] of BOM_FIELDS) {
      const wrap = bomEl('label', 'ovr-field');
      wrap.appendChild(bomEl('span', null, label));
      const inp = document.createElement('input');
      inp.type = 'text';
      inp.value = (window._sbomOverrides[tag] || {})[key] || '';
      inp.addEventListener('input', () => {
        const o = window._sbomOverrides[tag] = window._sbomOverrides[tag] || {};
        o[key] = inp.value;
      });
      wrap.appendChild(inp);
      grid.appendChild(wrap);
    }
    det.appendChild(grid);
    host.appendChild(det);
  }
}

/* CERT-In overrides to send with the scan, for the picked items only. */
function overridesFor(ids) {
  const out = {};
  for (const id of ids) {
    const tag = overrideTagFor(id);
    const o = window._sbomOverrides[tag];
    if (o && Object.values(o).some(v => v)) out[tag] = o;
  }
  return out;
}

function downloadBomText(text, name) {
  const blob = new Blob([text || ''], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name || 'sbom.json';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

async function publishOneBom(b) {
  const res = await fetch('/api/sbom/publish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bom: b.result, filename: b.fileName || '' }),
  });
  const data = await res.json();
  if (data.error) throw new Error(data.error);
  return data;
}

/* Several SBOMs: the batch bar, then one collapsible card per SBOM. */
/* Shows the first lines of an SBOM. The whole file is in the download; the
   preview stops at a fixed number of lines so the page stays responsive. */
const PREVIEW_LINES = 100;
function cropPreview(text) {
  const lines = (text || '').split('\n');
  if (lines.length <= PREVIEW_LINES) return text || '';
  return lines.slice(0, PREVIEW_LINES).join('\n') +
    '\n… ' + (lines.length - PREVIEW_LINES) + ' more lines. Download the file for the full SBOM.';
}

function renderBomChoice(boms, batchCoverage, batchDetect) {
  window._sbomBoms = boms;
  const out = document.getElementById('sbom-out-wrap');
  hideSingleOutput(true);
  let host = document.getElementById('sbom-cards');
  if (!host) {
    host = bomEl('div', 'sbom-cards');
    host.id = 'sbom-cards';
    out.parentNode.insertBefore(host, out);
  }
  host.innerHTML = '';
  const bar = bomEl('div', 'bom-batch');
  bar.appendChild(bomEl('strong', null, boms.length + ' SBOMs created'));
  const pubAll = bomEl('button', 'bom-btn', 'Publish all');
  pubAll.type = 'button';
  pubAll.addEventListener('click', async () => {
    pubAll.disabled = true;
    let ok = 0;
    for (let i = 0; i < boms.length; i++) {
      pubAll.textContent = 'Publishing ' + (i + 1) + ' of ' + boms.length + '…';
      try { await publishOneBom(boms[i]); ok++; } catch (e) { /* counted below */ }
    }
    pubAll.textContent = 'Published ' + ok + ' of ' + boms.length;
    setTimeout(() => { pubAll.textContent = 'Publish all'; pubAll.disabled = false; }, 4000);
  });
  const dlAll = bomEl('button', 'bom-btn', 'Download all');
  dlAll.type = 'button';
  dlAll.addEventListener('click', () => boms.forEach(b => downloadBomText(b.result, b.fileName)));
  const oneReport = bomEl('button', 'bom-btn', 'View report');
  oneReport.type = 'button';
  oneReport.title = 'One report for all the SBOMs in this batch';
  oneReport.addEventListener('click', () => openCoverageReport(batchCoverage, batchDetect, {
    path: v('sbom-source') || '.', mode: v('sbom-mode') || 'auto', format: v('sbom-format') || 'cyclonedx-json',
    stack: null, count: boms.reduce((n, b) => n + (b.count || 0), 0), valid: boms.every(b => b.valid !== false),
    layout: 'separate', at: new Date().toISOString() }));
  bar.append(pubAll, dlAll, oneReport);
  if (boms[0].pubKey || boms[0].batchPubKey) bar.appendChild(bomEl('span', 'bom-note', 'Signed with one key for the whole batch'));
  host.appendChild(bar);
  boms.forEach((b, i) => host.appendChild(bomCard(b, i)));
}

function bomCard(b, i) {
  const card = bomEl('details', 'bom-card');
  card.open = i === 0;
  const sm = bomEl('summary');
  sm.appendChild(bomEl('span', 'bom-idx', 'SBOM ' + (i + 1)));
  sm.appendChild(bomEl('span', 'bom-name', b.fileName || 'sbom'));
  sm.appendChild(bomEl('span', 'bom-meta', (b.count || 0) + ' components · ' + (b.valid === false ? 'invalid' : 'valid')));
  card.appendChild(sm);
  const body = bomEl('div', 'bom-body');
  body.appendChild(bomEl('div', 'bom-tech', 'Technology: ' + (b.stack ? b.stack.label : '—') + (b.signed ? ' · signed' : '')));
  const cov = bomEl('div', 'bom-cov');
  body.appendChild(cov);
  renderCoverage(b.coverage, cov);
  const actions = bomEl('div', 'bom-actions');
  const mk = (label, fn) => { const x = bomEl('button', 'bom-btn', label); x.type = 'button'; x.addEventListener('click', fn); return x; };
  actions.appendChild(mk('Download', () => downloadBomText(b.result, b.fileName)));
  actions.appendChild(mk('Copy', () => navigator.clipboard && navigator.clipboard.writeText(b.result || '')));
  actions.appendChild(mk('Publish', async (e) => {
    const btn = e.currentTarget; btn.disabled = true; btn.textContent = 'Publishing…';
    try { await publishOneBom(b); btn.textContent = 'Published'; }
    catch (err) { btn.textContent = 'Failed: ' + err.message; }
    setTimeout(() => { btn.textContent = 'Publish'; btn.disabled = false; }, 4000);
  }));
  body.appendChild(actions);
  const text = b.result || '';
  const pre = bomEl('pre', 'bom-pre', cropPreview(text));
  body.appendChild(pre);
  card.appendChild(body);
  return card;
}

function hideSingleOutput(hide) {
  for (const id of ['sbom-out-wrap', 'sbom-coverage', 'sbom-publish-wrap']) {
    const e = document.getElementById(id);
    if (e) e.style.display = hide ? 'none' : '';
  }
}

function removeBomChoice() {
  const host = document.getElementById('sbom-cards');
  if (host) host.innerHTML = '';
  window._sbomBoms = null;
  hideSingleOutput(false);
}
