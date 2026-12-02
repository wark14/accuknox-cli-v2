// Coverage widget for the Software BOM page: summary, and the report opener.
/* ---- SBOM coverage: a summary widget under the output, and a detail view it opens ---- */
const COV_NA_WHEN_MISSING = ['Patch status', 'Notes', 'Usage restrictions', 'Criticality', 'Release date',
  'EOL date', 'Description', 'Origin', 'Supplier', 'License'];
const COV_ICON = '<svg viewBox="0 0 24 24" width="56" height="56" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="3.5" width="17" height="17" rx="3"/><path d="M7.5 9h9M7.5 12.5h9M7.5 16h5.5"/><circle cx="18" cy="18" r="3.2" fill="currentColor" stroke="none"/></svg>';

function covEl(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function covPct(n, d) { return d ? Math.round((n / d) * 100) : 0; }
function covBar(p, small) {
  const track = covEl('div', 'cov-bar-track' + (small ? ' cov-small' : ''));
  const fill = covEl('div', 'cov-bar-fill');
  fill.style.width = p + '%';
  track.appendChild(fill);
  return track;
}
function covHashNeed() {
  const det = window._sbomDetect || {};
  const dom = (det.stacks || []).find(st => st.dominant) || null;
  if (!dom) return 'No stack detected';
  const hs = dom.hashSource || {};
  const locks = (dom.files || []).filter(f => /lock/i.test(f)).join(', ');
  const req = hs.note || ('Verified against ' + (locks || 'no lock file') + '.');
  return hs.check ? req + '\n\nHow to validate: ' + hs.check : req;
}
function covStats(cov) {
  const items = cov.certIn || [];
  const derived = items.filter(i => i.group === 'derived');
  const per = cov.perComponent || [];
  const compTotal = cov.components * (cov.fields ? cov.fields.length : 0);
  const compFilled = (cov.fields || []).reduce((a, f) => a + f.filled, 0);
  return {
    derivedFilled: derived.filter(i => i.present).length,
    derivedTotal: derived.length,
    derivedPct: covPct(derived.filter(i => i.present).length, derived.length),
    compFilled, compTotal,
    fieldPct: covPct(compFilled, compTotal),
    components: cov.components,
    gaps: per.filter(c => (c.missing || []).length > 0).length,
    noHash: per.filter(c => (c.missing || []).includes('hashes')).length,
  };
}

/* Summary widget: high-level numbers, and a large button that opens the detail view. */
function renderCoverage(cov, target) {
  const wrap = document.getElementById('sbom-out-wrap');
  let box = target || document.getElementById('sbom-coverage');
  if (!box) {
    if (!wrap) return;
    box = covEl('div', 'cov-wrap');
    box.id = 'sbom-coverage';
    wrap.parentNode.insertBefore(box, wrap.nextSibling);
  }
  box.innerHTML = '';
  if (!target) window._sbomCoverage = cov || null;
  if (!cov) { box.style.display = 'none'; return; }
  box.style.display = '';
  const s = covStats(cov);

  const head = covEl('div', 'cov-head');
  const titles = covEl('div');
  titles.appendChild(covEl('div', 'cov-title', 'SBOM coverage'));
  titles.appendChild(covEl('div', 'cov-sub', 'How complete this SBOM is. Open the details for every component, file and CERT-In field.'));
  head.appendChild(titles);
  const open = covEl('button', 'cov-open');
  open.type = 'button';
  open.title = 'Open the detailed coverage view';
  open.setAttribute('aria-label', 'Open the detailed coverage view');
  open.innerHTML = COV_ICON + '<span>View details</span>';
  open.addEventListener('click', () => openCoverageReport(cov, window._sbomReportDetect, window._sbomMeta));
  head.appendChild(open);
  box.appendChild(head);

  const tiles = covEl('div', 'cov-tiles');
  const tile = (num, label, sub, info) => {
    const t = covEl('div', 'cov-tile');
    t.appendChild(covEl('div', 'cov-tile-num', num));
    t.appendChild(covEl('div', 'cov-tile-label', label));
    const sb = covEl('div', 'cov-tile-sub', sub);
    if (info) {
      const i = covEl('span', 'cov-info tip', 'i');
      i.setAttribute('tabindex', '0');
      i.setAttribute('role', 'note');
      i.setAttribute('aria-label', info);
      i.setAttribute('data-tip', info);
      sb.appendChild(i);
    }
    t.appendChild(sb);
    return t;
  };
  tiles.appendChild(tile(s.derivedPct + '%', 'Derived CERT-In fields', s.derivedFilled + ' of ' + s.derivedTotal + ' filled by the scan'));
  tiles.appendChild(tile(s.fieldPct + '%', 'Component fields', s.compFilled + ' of ' + s.compTotal + ' values present'));
  tiles.appendChild(tile(String(s.components), 'Components', s.gaps + ' with missing fields'));
  tiles.appendChild(tile(String(s.noHash), 'Without a verified hash', 'of ' + s.components + ' components', covHashNeed()));
  box.appendChild(tiles);

  const bar = covEl('div', 'cov-bar-row');
  bar.appendChild(covEl('div', 'cov-bar-label', 'All component fields'));
  bar.appendChild(covBar(s.fieldPct));
  bar.appendChild(covEl('div', 'cov-bar-pct', s.fieldPct + '%'));
  box.appendChild(bar);
}

/* Opens the coverage report in a new tab. The report page announces itself once
   it has loaded, and the data is then sent to it directly. */
function openCoverageReport(covArg, detectArg, metaArg) {
  const cov = covArg || window._sbomCoverage;
  if (!cov) return;
  const payload = { coverage: cov, detect: detectArg || window._sbomReportDetect || window._sbomDetect || {}, meta: metaArg || window._sbomMeta || {} };
  const w = window.open(location.origin + '/report.html', '_blank');
  if (!w) { alert('Allow pop-ups for this page to open the coverage report.'); return; }
  const onMsg = (e) => {
    if (e.source !== w || e.origin !== location.origin || !e.data || e.data.type !== 'knoxctl-report-ready') return;
    w.postMessage({ type: 'knoxctl-report', payload }, location.origin);
    window.removeEventListener('message', onMsg);
  };
  window.addEventListener('message', onMsg);
}

