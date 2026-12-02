// Technology and project picker, and the detected-technology panel for the Software BOM page.
/* ---- technology selection for the SBOM ---- */
function selectedStackIds() {
  return Array.from(document.querySelectorAll('#sbom-stack-picks input[type=checkbox]:checked')).map(i => i.value);
}
function layoutChoice() {
  return document.querySelector('input[name="sbom-layout"]:checked')?.value || '';
}
function dominantStackId() {
  const d = ((window._sbomDetect || {}).stacks || []).find(st => st.dominant);
  return d ? d.id : null;
}
function stackLabelOf(id) {
  const st = ((window._sbomDetect || {}).stacks || []).find(s => s.id === id);
  return st ? st.label : id;
}
/* The picker lists projects when the folder holds more than one, and stacks otherwise. */
function pickMode() { return window._sbomPickMode || 'stacks'; }
/* Items are the technologies inside each project. A key is "path|stackId". */
function itemKey(path, id) { return path + '|' + id; }
function splitItemKey(key) { const i = key.indexOf('|'); return i < 0 ? [key, ''] : [key.slice(0, i), key.slice(i + 1)]; }
function allItemKeys() {
  const out = [];
  for (const p of ((window._sbomDetect || {}).projects || [])) {
    for (const t of (p.techs || [])) out.push(itemKey(p.path, t.id));
  }
  return out;
}
function renderPicks(data) {
  const projects = data.projects || [];
  window._sbomPickMode = projects.length > 1 ? 'projects' : 'stacks';
  const head = document.querySelector('#sbom-stack-wrap > label');
  if (head && head.firstChild) head.firstChild.textContent = pickMode() === 'projects' ? 'Technologies to scan, by project ' : 'Technologies to scan ';
  if (pickMode() === 'projects') renderItemPicks(projects);
  else renderStackPicks(data.stacks || []);
  renderOverrideEditors(selectedStackIds());
}
function projectOf(path) {
  return ((window._sbomDetect || {}).projects || []).find(p => p.path === path) || null;
}
/* One group per project, with a checkbox for each technology in it. All are selected by default;
   a choice the user made is kept while the folder is detected again. */
function renderItemPicks(projects) {
  const wrap = document.getElementById('sbom-stack-wrap');
  const box = document.getElementById('sbom-stack-picks');
  if (!wrap || !box) return;
  const all = allItemKeys();
  const prev = window._sbomPicked || new Set();
  let picked = new Set(all.filter(k => prev.has(k)));
  if (!picked.size) picked = new Set(all);
  window._sbomPicked = picked;
  box.innerHTML = '';
  for (const p of projects) {
    const group = document.createElement('div');
    group.className = 'item-group';
    const gh = document.createElement('div');
    gh.className = 'item-group-head';
    gh.textContent = (p.path === '.' ? 'Project at the root' : p.path) + ' · ' + p.files + ' files';
    group.appendChild(gh);
    const row = document.createElement('div');
    row.className = 'stack-picks';
    for (const t of (p.techs || [])) {
      const key = itemKey(p.path, t.id);
      const lab = document.createElement('label');
      lab.className = 'stack-pick' + (picked.has(key) ? ' on' : '');
      lab.dataset.main = t.dominant ? '1' : '0';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.value = key;
      cb.checked = picked.has(key);
      cb.addEventListener('change', onStackPickChange);
      const name = document.createElement('span');
      name.className = 'stack-pick-name';
      name.textContent = t.label;
      const meta = document.createElement('span');
      meta.className = 'stack-pick-meta';
      meta.textContent = (t.files || 0) + ' files' + (t.dominant ? ' · main' : '');
      lab.append(cb, name, meta);
      row.appendChild(lab);
    }
    group.appendChild(row);
    box.appendChild(group);
  }
  wrap.style.display = '';
  syncLayoutVisibility();
}
/* Shows one checkbox per detected stack. The main stack is preselected; a choice the
   user made is kept while the folder is detected again, as long as the stack is still there. */
function renderStackPicks(stacks) {
  const wrap = document.getElementById('sbom-stack-wrap');
  const box = document.getElementById('sbom-stack-picks');
  if (!wrap || !box) return;
  if (!stacks || !stacks.length) { wrap.style.display = 'none'; box.innerHTML = ''; return; }
  const prev = window._sbomPicked || new Set();
  let picked = new Set(stacks.filter(st => prev.has(st.id)).map(st => st.id));
  if (!picked.size) picked = new Set(stacks.filter(st => st.dominant).map(st => st.id));
  window._sbomPicked = picked;
  box.innerHTML = '';
  for (const st of stacks) {
    const lab = document.createElement('label');
    lab.className = 'stack-pick' + (picked.has(st.id) ? ' on' : '');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = st.id;
    cb.checked = picked.has(st.id);
    cb.addEventListener('change', onStackPickChange);
    const name = document.createElement('span');
    name.className = 'stack-pick-name';
    name.textContent = st.label;
    const meta = document.createElement('span');
    meta.className = 'stack-pick-meta';
    meta.textContent = (st.files || []).length + ' files' + (st.dominant ? ' · main' : '');
    lab.append(cb, name, meta);
    box.appendChild(lab);
  }
  wrap.style.display = '';
  syncLayoutVisibility();
}
function onStackPickChange() {
  window._sbomPicked = new Set(selectedStackIds());
  renderOverrideEditors(selectedStackIds());
  document.querySelectorAll('#sbom-stack-picks .stack-pick').forEach(l => l.classList.toggle('on', l.querySelector('input').checked));
  syncLayoutVisibility();
  renderActivePreview();
  paintPrereqs();
}

/* Stack ids that will be scanned: the picked stacks, or the technology of each picked item. */
function scannedStackIds() {
  const picked = selectedStackIds();
  if (pickMode() !== 'projects') return picked;
  return picked.map(key => splitItemKey(key)[1]).filter(Boolean);
}

/* Requirement colours: met is green; a missing requirement is red or amber only for a
   stack that will be scanned. Other stacks are neutral, because nothing they lack blocks this scan. */
/* Expand all / Collapse all for the technology cards. */
function setTechCardsOpen(open) {
  document.querySelectorAll('#sbom-tech-panel details.tech-card').forEach(c => { c.open = open; });
}

/* Copy text to the clipboard, with a fallback for pages where the API is blocked. */
function copyText(text, btn) {
  const done = () => {
    if (!btn) return;
    const label = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = label; }, 1200);
  };
  const fallback = () => {
    const t = document.createElement('textarea');
    t.value = text;
    document.body.appendChild(t);
    t.select();
    try { document.execCommand('copy'); done(); } catch (e) { /* copy not permitted */ }
    t.remove();
  };
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback);
  else fallback();
}

/* Technology cards follow the picker: a card is open and highlighted when its stack will be scanned. */
function paintTechCards() {
  const scanned = new Set(scannedStackIds());
  document.querySelectorAll('#sbom-tech-panel details.tech-card').forEach(card => {
    const sel = scanned.has(card.dataset.stack);
    card.classList.toggle('tech-card-selected', sel);
    const badge = card.querySelector('[data-role="scan-badge"]');
    if (badge) {
      badge.className = 'tech-badge ' + (sel ? 'badge-on' : 'badge-off');
      badge.textContent = sel ? 'Selected for scan' : 'Found, not scanned';
    }
  });
}

function paintPrereqs() {
  paintTechCards();
  const scanned = new Set(scannedStackIds());
  document.querySelectorAll('#sbom-tech-panel .tech-prereq').forEach(row => {
    const met = row.dataset.met === '1';
    const req = row.dataset.required === '1';
    const live = scanned.has(row.dataset.stack);
    let cls = 'idle';
    if (met) cls = 'ok';
    else if (live) cls = req ? 'miss' : 'warn';
    row.className = 'tech-prereq ' + cls;
  });
}
function selectAllStacks() {
  document.querySelectorAll('#sbom-stack-picks input').forEach(i => { i.checked = true; });
  onStackPickChange();
}
function selectDominantStack() {
  document.querySelectorAll('#sbom-stack-picks input').forEach(i => {
    const lab = i.closest('label');
    i.checked = pickMode() === 'projects' ? !!(lab && lab.dataset.main === '1') : i.value === dominantStackId();
  });
  onStackPickChange();
}
function onLayoutChange() {
  syncLayoutVisibility();
  renderActivePreview();
}
function syncLayoutVisibility() {
  const n = selectedStackIds().length;
  const wrap = document.getElementById('sbom-layout-wrap');
  if (wrap) wrap.style.display = n > 1 ? '' : 'none';
  const note = document.getElementById('sbom-layout-note');
  if (!note) return;
  const lay = layoutChoice();
  note.textContent = n <= 1 ? '' :
    lay === 'separate' ? n + ' SBOM files will be created, one per technology.' :
    lay === 'combined' ? 'One SBOM will be created that includes all ' + n + ' technologies.' :
    'Choose one before generating.';
}

let _detectTimer = null;
/* Requirements panel: reads the folder and shows stacks, files and prerequisites. */
function refreshSbomDetect() {
  clearTimeout(_detectTimer);
  _detectTimer = setTimeout(loadSbomDetect, 350);
}

async function loadSbomDetect() {
  const panel = document.getElementById('sbom-tech-panel');
  if (!panel) return;
  if ((v('sbom-mode') || 'auto') === 'legacy') { panel.style.display = 'none'; return; }
  const path = v('sbom-source') || '.';
  let data;
  try {
    const r = await fetch('/api/sbom/detect', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({path}),
    });
    data = await r.json();
  } catch (e) {
    data = {error: String(e)};
  }
  window._sbomDetect = data;
  renderPicks(data);
  renderActivePreview();
  panel.innerHTML = '';
  panel.style.display = '';
  const title = document.createElement('div');
  title.className = 'tech-title';
  title.appendChild(document.createTextNode('Detected technology'));
  const tools = document.createElement('span');
  tools.className = 'tech-tools';
  [['Expand all', true], ['Collapse all', false]].forEach(([label, open]) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'bom-btn';
    b.textContent = label;
    b.addEventListener('click', () => setTechCardsOpen(open));
    tools.appendChild(b);
  });
  title.appendChild(tools);
  panel.appendChild(title);

  const msg = (text, cls) => {
    const e = document.createElement('div');
    e.className = cls;
    e.textContent = text;
    panel.appendChild(e);
  };
  if (data.error) { msg(data.error, 'tech-warn'); return; }
  if (!data.stacks || data.stacks.length === 0) {
    msg('No supported manifest or lock file found in this folder.', 'tech-warn');
    return;
  }

  const dominant = data.stacks.find(st => st.dominant);
  const summary = document.createElement('div');
  summary.className = 'tech-summary';
  summary.textContent = data.stacks.length + (data.stacks.length === 1 ? ' stack' : ' stacks') + ' found' +
    (dominant ? ' · ' + dominant.label + ' is scanned' : '');
  panel.appendChild(summary);

  for (const st of data.stacks) {
    const card = document.createElement('details');
    card.className = 'tech-card' + (st.dominant ? ' tech-card-selected' : '');
    card.dataset.stack = st.id;
    card.open = false;   // collapsed until the user opens it, even when selected

    const top = document.createElement('summary');
    top.className = 'tech-card-top';
    const name = document.createElement('span');
    name.className = 'tech-name';
    name.textContent = st.label;
    const badge = document.createElement('span');
    badge.className = 'tech-badge ' + (st.dominant ? 'badge-on' : 'badge-off');
    badge.dataset.role = 'scan-badge';
    badge.textContent = st.dominant ? 'Selected for scan' : 'Found, not scanned';
    const eng = document.createElement('span');
    eng.className = 'tech-chip';
    eng.textContent = (v('sbom-mode') === 'full') ? 'all engines' : 'engine: ' + st.engine;
    top.appendChild(name);
    top.appendChild(badge);
    top.appendChild(eng);
    card.appendChild(top);

    // Files found: collapsed by default, in a scrollable box, with a copy button.
    const files = st.files || [];
    const fbox = document.createElement('details');
    fbox.className = 'tech-files-box';
    const fsum = document.createElement('summary');
    fsum.textContent = 'Files found (' + files.length + ')';
    fbox.appendChild(fsum);
    const fbar = document.createElement('div');
    fbar.className = 'tech-files-bar';
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'bom-btn';
    copy.textContent = 'Copy list';
    copy.addEventListener('click', () => copyText(files.join('\n'), copy));
    fbar.appendChild(copy);
    fbox.appendChild(fbar);
    const scroll = document.createElement('div');
    scroll.className = 'tech-files-scroll';
    for (const f of files) {
      const c = document.createElement('div');
      c.className = 'tech-file-row';
      c.textContent = f;
      scroll.appendChild(c);
    }
    fbox.appendChild(scroll);
    card.appendChild(fbox);

    if ((st.prereqs || []).length) {
      const pl = document.createElement('div');
      pl.className = 'tech-label';
      pl.textContent = 'Prerequisites';
      card.appendChild(pl);
    }
    for (const p of (st.prereqs || [])) {
      const row = document.createElement('div');
      row.dataset.stack = st.id;
      row.dataset.met = p.met ? '1' : '0';
      row.dataset.required = p.required ? '1' : '0';
      row.className = 'tech-prereq';
      const dot = document.createElement('span');
      dot.className = 'tech-dot';
      dot.textContent = p.met ? '✓' : (p.required ? '✗' : '!');
      const body = document.createElement('div');
      const pn = document.createElement('div');
      pn.className = 'tech-prereq-name';
      pn.textContent = p.name;
      const req = document.createElement('span');
      req.className = 'tech-req';
      req.textContent = p.required ? 'required' : 'recommended';
      pn.appendChild(req);
      const pd = document.createElement('div');
      pd.className = 'tech-prereq-detail';
      pd.textContent = p.detail;
      body.appendChild(pn);
      body.appendChild(pd);
      if (!p.met && p.missing) {
        const miss = document.createElement('div');
        miss.className = 'tech-missing';
        miss.textContent = 'If missing: ' + p.missing;
        body.appendChild(miss);
      }
      if (!p.met && p.command) {
        const cmd = document.createElement('code');
        cmd.className = 'tech-cmd';
        cmd.textContent = p.command;
        body.appendChild(cmd);
      }
      row.appendChild(dot);
      row.appendChild(body);
      card.appendChild(row);
    }

    const hs = st.hashSource || {};
    const hn = document.createElement('div');
    hn.className = 'tech-hash';
    const hl = document.createElement('span');
    hl.className = 'tech-label';
    hl.textContent = 'Hashes';
    hn.appendChild(hl);
    hn.appendChild(document.createTextNode(' ' + ((hs.verified && hs.file)
      ? 'from ' + hs.file + ' (' + hs.algorithm + ')'
      : (hs.note || 'not available for this stack'))));
    card.appendChild(hn);
    panel.appendChild(card);
  }
  paintPrereqs();
}
