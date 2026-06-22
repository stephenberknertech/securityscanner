/* Berkner Tech Security Scanner - report renderer (browser only) */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});

  // Set to the current report's restore function while a report is on screen, else null.
  let activeRestore = null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function scoreColor(score) {
    if (score === null || score === undefined) return 'var(--bt-muted)';
    const hue = Math.max(0, Math.min(120, (score - 30) * (120 / 60))); // 30 to 0 red, 90+ to 120 green
    return 'hsl(' + Math.round(hue) + ' 70% 45%)';
  }

  function gaugeSvg(score, grade, size) {
    size = size || 220;
    const r = 88, c = 2 * Math.PI * r;
    const frac = Math.max(0, Math.min(100, score)) / 100;
    const color = scoreColor(score);
    return '<svg viewBox="0 0 220 220" width="' + size + '" height="' + size + '" role="img" aria-label="Overall score ' + score + ' out of 100">' +
      '<circle cx="110" cy="110" r="' + r + '" fill="none" stroke="var(--bt-track)" stroke-width="16"/>' +
      '<circle cx="110" cy="110" r="' + r + '" fill="none" stroke="' + color + '" stroke-width="16" stroke-linecap="round" ' +
        'stroke-dasharray="' + (c * frac).toFixed(1) + ' ' + c.toFixed(1) + '" transform="rotate(-90 110 110)" class="bt-gauge-arc"/>' +
      '<text x="110" y="103" text-anchor="middle" class="bt-gauge-score">' + score + '</text>' +
      '<text x="110" y="132" text-anchor="middle" class="bt-gauge-sub">/ 100</text>' +
      '<text x="110" y="160" text-anchor="middle" class="bt-gauge-grade" fill="' + color + '">' + esc(grade) + '</text>' +
      '</svg>';
  }

  const SEV_META = {
    critical: { label: 'Critical', cls: 'sev-critical' },
    high: { label: 'High', cls: 'sev-high' },
    medium: { label: 'Medium', cls: 'sev-medium' },
    low: { label: 'Low', cls: 'sev-low' },
    info: { label: 'Info', cls: 'sev-info' },
  };
  const STATUS_META = {
    pass: { icon: '✓', label: 'Pass', cls: 'st-pass' },
    partial: { icon: '◐', label: 'Partial', cls: 'st-partial' },
    fail: { icon: '✗', label: 'Gap', cls: 'st-fail' },
    na: { icon: '-', label: 'N/A', cls: 'st-na' },
  };

  function sevChips(counts, compact) {
    return ['critical', 'high', 'medium', 'low', 'info'].map(s => {
      const n = counts[s] || 0;
      if (compact && !n) return '';
      return '<span class="bt-chip ' + SEV_META[s].cls + (n ? '' : ' empty') + '">' + n + ' ' + SEV_META[s].label + '</span>';
    }).join('');
  }

  function frameworkOf(ref) {
    if (!ref) return 'Other';
    const r = String(ref);
    if (/CRA|2024\/2847/i.test(r)) return 'EU Cyber Resilience Act';
    if (/RED|2014\/53|18031|2022\/30/i.test(r)) return 'EU RED 3.3 / EN 18031';
    if (/Data Act|2023\/2854/i.test(r)) return 'EU Data Act';
    if (/GDPR|2016\/679/i.test(r)) return 'EU GDPR';
    if (/NIS2|NIS 2|2022\/2555/i.test(r)) return 'EU NIS2';
    if (/DORA|2022\/2554/i.test(r)) return 'EU DORA';
    if (/MISRA/i.test(r)) return 'MISRA C/C++';
    if (/FIPS|SP 800|NIST/i.test(r)) return 'FIPS 140-3 / NIST';
    if (/303 645|ETSI/i.test(r)) return 'ETSI EN 303 645 (IoT)';
    if (/MASVS|OWASP/i.test(r)) return 'OWASP';
    if (/RFC|ISO|SSDF|CIS|SLSA/i.test(r)) return 'Industry Baseline';
    return 'Other';
  }

  function criterionRow(c) {
    const st = STATUS_META[c.status] || STATUS_META.fail;
    return '<div class="bt-crit ' + st.cls + '">' +
      '<span class="bt-crit-icon" aria-label="' + st.label + '">' + st.icon + '</span>' +
      '<div class="bt-crit-body">' +
        '<div class="bt-crit-label">' + esc(c.label) + (c.reference ? ' <span class="bt-ref">' + esc(c.reference) + '</span>' : '') + '</div>' +
        (c.evidence ? '<div class="bt-crit-evidence">' + esc(c.evidence) + '</div>' : '') +
        (c.recommendation && c.status !== 'pass' && c.status !== 'na' ? '<div class="bt-crit-reco">Recommended: ' + esc(c.recommendation) + '</div>' : '') +
      '</div></div>';
  }

  function findingRow(f) {
    const sev = SEV_META[f.severity] || SEV_META.info;
    const loc = f.file ? esc(f.file) + (f.line ? ':' + f.line : '') : 'repository';
    return '<details class="bt-finding">' +
      '<summary><span class="bt-chip ' + sev.cls + '">' + sev.label + '</span>' +
      '<span class="bt-finding-title">' + esc(f.title) + '</span>' +
      '<span class="bt-finding-loc">' + loc + (f.suppressedCount ? ' (+' + f.suppressedCount + ' more)' : '') + '</span></summary>' +
      '<div class="bt-finding-detail">' +
        (f.excerpt ? '<pre class="bt-excerpt"><code>' + esc(f.excerpt) + '</code></pre>' : '') +
        (f.remediation ? '<p class="bt-remediation"><strong>Remediation:</strong> ' + esc(f.remediation) + '</p>' : '') +
        '<p class="bt-tags">' +
          (f.cwe ? '<span class="bt-tag">' + esc(f.cwe) + '</span>' : '') +
          (f.compliance || []).map(c => '<span class="bt-tag">' + esc(c) + '</span>').join('') +
          '<span class="bt-tag bt-tag-rule">' + esc(f.ruleId) + '</span>' +
        '</p>' +
      '</div></details>';
  }

  function categoryCard(cat) {
    if (!cat.applicable) {
      const why = cat.inScope === false
        ? { tag: 'Not Selected', exp: 'Excluded from this scan\'s scope. Re-run with this framework selected to score it.' }
        : { tag: 'Not Applicable', exp: 'No matching technology detected in this repository.' };
      return '<div class="bt-cat bt-cat-na"><div class="bt-cat-head">' +
        '<h3>' + esc(cat.label) + '</h3><span class="bt-cat-score-na">' + why.tag + '</span></div>' +
        '<p class="bt-cat-naexp">' + why.exp + '</p></div>';
    }
    const color = scoreColor(cat.score);
    const counts = cat.counts;
    const nFind = cat.findings.filter(f => f.severity !== 'info').length;
    const passed = cat.criteria.filter(c => c.status === 'pass').length;
    const usable = cat.criteria.filter(c => c.status !== 'na').length;
    return '<div class="bt-cat">' +
      '<div class="bt-cat-head"><h3>' + esc(cat.label) + '</h3>' +
        '<span class="bt-cat-grade" style="color:' + color + '">' + esc(cat.grade) + '</span>' +
        '<span class="bt-cat-score" style="color:' + color + '">' + cat.score + '</span></div>' +
      '<div class="bt-bar"><div class="bt-bar-fill" style="width:' + cat.score + '%;background:' + color + '"></div></div>' +
      '<div class="bt-cat-meta">' +
        (usable ? '<span>' + passed + '/' + usable + ' criteria met</span>' : '') +
        (nFind ? '<span>' + nFind + ' finding' + (nFind === 1 ? '' : 's') + '</span>' : '<span>no findings</span>') +
      '</div>' +
      (cat.findings.length || cat.criteria.length ?
        '<details class="bt-cat-detail"><summary>Details</summary>' +
          (cat.criteria.length ? '<div class="bt-crit-list">' + cat.criteria.map(criterionRow).join('') + '</div>' : '') +
          (cat.findings.length ? '<div class="bt-finding-list">' + cat.findings.map(findingRow).join('') + '</div>' : '') +
        '</details>' : '') +
      '</div>';
  }

  function complianceMatrix(criteria) {
    const groups = new Map();
    for (const c of criteria) {
      const fw = frameworkOf(c.reference);
      if (!groups.has(fw)) groups.set(fw, []);
      groups.get(fw).push(c);
    }
    const order = ['EU Cyber Resilience Act', 'EU RED 3.3 / EN 18031', 'EU Data Act', 'EU GDPR', 'EU NIS2', 'EU DORA', 'MISRA C/C++', 'FIPS 140-3 / NIST', 'ETSI EN 303 645 (IoT)', 'OWASP', 'Industry Baseline', 'Other'];
    let html = '';
    for (const fw of order) {
      const items = groups.get(fw);
      if (!items || !items.length) continue;
      const pass = items.filter(i => i.status === 'pass').length;
      const partial = items.filter(i => i.status === 'partial').length;
      const fail = items.filter(i => i.status === 'fail').length;
      const na = items.filter(i => i.status === 'na').length;
      html += '<details class="bt-fw"><summary><span class="bt-fw-name">' + esc(fw) + '</span>' +
        '<span class="bt-fw-stats"><span class="st-pass">' + pass + ' met</span>, <span class="st-partial">' + partial + ' partial</span>, <span class="st-fail">' + fail + ' gaps</span>' + (na ? ', <span class="st-na">' + na + ' n/a</span>' : '') + '</span></summary>' +
        '<div class="bt-crit-list">' + items.map(criterionRow).join('') + '</div></details>';
    }
    return html || '<p class="bt-dim">No compliance criteria evaluated.</p>';
  }

  function depsTable(osv, deps) {
    if (!deps || !deps.length) return '<p class="bt-dim">No declared dependencies detected (no supported manifest files found).</p>';
    let rows = '';
    if (osv && osv.available && osv.results) {
      for (const r of osv.results) {
        const worst = r.vulns.slice().sort((a, b) => (b.score || 0) - (a.score || 0))[0];
        rows += '<tr><td><code>' + esc(r.dep.name) + '</code></td><td>' + esc(r.dep.version || '?') + '</td>' +
          '<td>' + esc(r.dep.ecosystem) + '</td><td>' + r.vulns.length + '</td>' +
          '<td><span class="bt-chip ' + SEV_META[worst && worst.severity || 'medium'].cls + '">' + esc((worst && (worst.cve || worst.id)) || '-') + (worst && worst.score ? ' (' + worst.score.toFixed(1) + ')' : '') + '</span></td>' +
          '<td>' + esc((r.vulns.map(v => v.fixed).filter(Boolean).sort().pop()) || 'latest') + '</td></tr>';
      }
    }
    const vulnCount = osv && osv.results ? osv.results.length : 0;
    const status = !osv ? '<p class="bt-dim">Live CVE lookup was not run (the Known CVEs scope was off, or the lookup was unavailable). Offline known-bad version heuristics still applied.</p>'
      : '<p class="bt-dim">' + (osv.queried || 0) + ' dependencies checked against the <a href="https://osv.dev" target="_blank" rel="noopener">OSV.dev</a> vulnerability database. ' +
        (vulnCount ? '<strong class="st-fail">' + vulnCount + ' have known vulnerabilities</strong> (see the Known CVEs section below).' : '<strong class="st-pass">No known-vulnerable versions were found.</strong>') + '</p>';
    const sbomNote = '<p class="bt-dim">Export a full software bill of materials with the <strong>SBOM (CycloneDX)</strong> and <strong>SBOM (SPDX)</strong> buttons at the top of the report.</p>';
    const table = rows ?
      '<div class="bt-table-wrap"><table class="bt-table"><thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Advisories</th><th>Worst</th><th>Fix In</th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '';
    return status + table + sbomNote;
  }

  function list(items, ordered) {
    if (!items || !items.length) return '';
    const tag = ordered ? 'ol' : 'ul';
    return '<' + tag + '>' + items.map(i => '<li>' + esc(i) + '</li>').join('') + '</' + tag + '>';
  }

  function reproBlock(r) {
    if (!r) return '';
    let html = '<div class="bt-repro">' +
      '<h5>How to Reproduce and Verify' + (r.kind === 'generic' ? ' (general approach for this weakness class)' : '') + '</h5>' +
      '<div class="bt-note"><strong>Authorized testing only.</strong> ' + esc(r.responsibleUse) + '</div>';
    if (r.prerequisites && r.prerequisites.length) html += '<p class="bt-poc-label">Preconditions</p>' + list(r.prerequisites, false);
    if (r.steps && r.steps.length) html += '<p class="bt-poc-label">Steps</p>' + list(r.steps, true);
    for (const p of r.poc || []) {
      html += '<p class="bt-poc-label">' + esc(p.label) + '</p><pre class="bt-poc"><code>' + esc(p.code) + '</code></pre>';
    }
    if (r.verify && r.verify.length) html += '<p class="bt-poc-label">Confirmation</p>' + list(r.verify, false);
    if (r.remediation) html += '<p class="bt-remediation"><strong>Fix:</strong> ' + esc(r.remediation) + '</p>';
    if (r.references && r.references.length) {
      html += '<p class="bt-cve-refs">References: ' + r.references.map(u => '<a href="' + esc(u) + '" target="_blank" rel="noopener">' + esc(u.replace(/^https?:\/\//, '')) + '</a>').join(', ') + '</p>';
    }
    return html + '</div>';
  }

  function cveItem(entry) {
    const sev = SEV_META[entry.severity] || SEV_META.medium;
    const pkgLabel = entry.dep ? (entry.dep.name + (entry.dep.version ? ' ' + entry.dep.version : '')) : (entry.pkg || '');
    const repro = g.BTScan.repro ? g.BTScan.repro.forVuln(entry, entry.dep) : null;
    const meta = [];
    if (typeof entry.score === 'number') meta.push('<b>CVSS</b> ' + entry.score.toFixed(1));
    if (entry.cwes && entry.cwes.length) meta.push('<b>' + entry.cwes.map(esc).join(', ') + '</b>');
    if (entry.published) meta.push('<b>Published</b> ' + esc(String(entry.published).slice(0, 10)));
    if (entry.fixed) meta.push('<b>Fixed In</b> ' + esc(entry.fixed));
    if (entry.dep && entry.dep.file) meta.push('<b>Manifest</b> ' + esc(entry.dep.file));
    const osvLink = entry.id && /^(CVE|GHSA|OSV|PYSEC|RUSTSEC|GO)-/i.test(entry.id) ? 'https://osv.dev/vulnerability/' + esc(entry.id) : null;
    return '<details class="bt-cve">' +
      '<summary>' +
        '<span class="bt-chip ' + sev.cls + '">' + sev.label + '</span>' +
        '<span class="bt-cve-id">' + esc(entry.cve || entry.id) + '</span>' +
        (pkgLabel ? '<span class="bt-cve-pkg">' + esc(pkgLabel) + '</span>' : '') +
        (entry.summary && !entry.dep ? '' : (entry.summary ? '<span class="bt-cve-title">' + esc(entry.summary) + '</span>' : '')) +
      '</summary>' +
      '<div class="bt-cve-body">' +
        (meta.length ? '<div class="bt-cve-meta">' + meta.join('') + '</div>' : '') +
        (entry.summary ? '<p class="bt-remediation">' + esc(entry.summary) + '</p>' : '') +
        (osvLink ? '<p class="bt-cve-refs"><a href="' + osvLink + '" target="_blank" rel="noopener">View on OSV.dev</a></p>' : '') +
        reproBlock(repro) +
      '</div></details>';
  }

  function collectCves(osv, findings) {
    const entries = [];
    const seen = {};
    if (osv && osv.results) {
      for (const r of osv.results) {
        for (const v of r.vulns) {
          const key = (v.cve || v.id || '').toUpperCase();
          if (!key || seen[key]) continue;
          seen[key] = true;
          entries.push({
            id: v.id, cve: v.cve, aliases: v.aliases, severity: v.severity, score: v.score,
            cwes: v.cwes, summary: v.summary, references: v.references, fixed: v.fixed,
            published: v.published, cvssVector: v.cvssVector,
            dep: { name: r.dep.name, version: r.dep.version, ecosystem: r.dep.ecosystem, file: r.dep.file },
          });
        }
      }
    }
    // offline-derived (when OSV is unavailable, or to cover known-bad versions the heuristics caught)
    if (g.BTScan.repro) {
      for (const e of g.BTScan.repro.extractFromFindings(findings || [])) {
        const key = (e.cve || '').toUpperCase();
        if (!key || seen[key]) continue;
        seen[key] = true;
        entries.push(e);
      }
    }
    const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    entries.sort((a, b) => (rank[a.severity] || 5) - (rank[b.severity] || 5) || (b.score || 0) - (a.score || 0));
    return entries;
  }

  function knownCvesSection(osv, deps, findings) {
    const entries = collectCves(osv, findings);
    if (!entries.length) {
      if (osv && osv.available) return '<p class="bt-dim st-pass">No known CVEs matched the declared dependencies.</p>';
      if (!deps || !deps.length) return '<p class="bt-dim">No declared dependencies were found to check for CVEs.</p>';
      return '<p class="bt-dim">Live CVE lookup was not run for this scan (the Known CVEs scope was off, or the lookup was unavailable).</p>';
    }
    const reproducible = entries.filter(e => g.BTScan.repro && g.BTScan.repro.hasEntry([e.cve, e.id].concat(e.aliases || []))).length;
    const intro = '<p class="bt-dim">' + entries.length + ' known ' + (entries.length === 1 ? 'vulnerability' : 'vulnerabilities') +
      ' affecting declared dependencies' + (reproducible ? ', ' + reproducible + ' with a documented reproduction outline' : '') +
      '. Expand each for details and a verification approach.</p>';
    return intro + entries.map(cveItem).join('');
  }

  function download(filename, text, type) {
    const blob = new Blob([text], { type: type || 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 100);
  }

  BT.report = {
    _last: null,
    render(mount, data) {
      BT.report._last = data;
      const { results, repo, profilesInfo, deps, osv, stats } = data;
      const o = results.overall;
      const date = new Date().toISOString().slice(0, 10);

      const profileChips = (profilesInfo.detected.length ? profilesInfo.detected.map(p =>
        '<span class="bt-profile" title="' + esc(p.evidence) + '">' + esc(p.label) + '</span>').join('') :
        '<span class="bt-profile">General Software</span>') +
        profilesInfo.languages.slice(0, 6).map(l => '<span class="bt-profile bt-profile-lang">' + esc(l) + '</span>').join('');

      const scopeLabels = (g.BTScan.scoring.SCOPES || []).filter(s => (results.scopes || []).includes(s.id)).map(s => s.label);
      const scopeChips = scopeLabels.map(l => '<span class="bt-profile bt-profile-scope">' + esc(l) + '</span>').join('');

      const errNote = results.errors && results.errors.length ?
        '<p class="bt-dim">' + results.errors.length + ' rule(s) errored and were skipped: ' + esc(results.errors.map(e => e.rule).join(', ')) + '</p>' : '';

      mount.innerHTML =
        '<section class="bt-summary">' +
          '<div class="bt-gauge-wrap">' + gaugeSvg(o.score, o.grade) +
            '<div class="bt-risk">Risk Level: <strong style="color:' + scoreColor(o.score) + '">' + esc(o.risk) + '</strong></div></div>' +
          '<div class="bt-summary-body">' +
            '<h2><a href="' + esc(repo.htmlUrl) + '" target="_blank" rel="noopener">' + esc(repo.fullName) + '</a>' +
              '<span class="bt-branch">@ ' + esc(repo.branch) + (repo.subdir ? '/' + esc(repo.subdir) : '') + '</span></h2>' +
            (repo.description ? '<p class="bt-desc">' + esc(repo.description) + '</p>' : '') +
            '<div class="bt-profiles">' + profileChips + '</div>' +
            (scopeChips ? '<div class="bt-profiles"><span class="bt-scope-label">Scope:</span>' + scopeChips + '</div>' : '') +
            '<div class="bt-sevrow">' + sevChips(o.counts) + '</div>' +
            '<p class="bt-scanstats">' + (repo.provider ? esc(repo.provider) + '. ' : '') + 'Scanned ' + stats.downloaded + ' of ' + stats.treeFiles + ' files (' + (stats.bytes / 1024 / 1024).toFixed(1) + ' MB), ' +
              (deps ? deps.length + ' dependencies' : '0 dependencies') + ', ' + o.applicableCategories + ' of ' + o.totalCategories + ' rubric categories applicable, ' + date + '</p>' +
            '<div class="bt-actions no-print">' +
              '<button type="button" id="bt-back" class="bt-btn bt-btn-ghost bt-btn-back" aria-label="Back to the scanner">' +
                '<svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M10 3 5 8l5 5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
                'Run Another Report</button>' +
              '<button type="button" id="bt-export-html" class="bt-btn">Download Report (HTML)</button>' +
              '<button type="button" id="bt-export-json" class="bt-btn">Download Data (JSON)</button>' +
              (deps && deps.length ? '<button type="button" id="bt-sbom-cdx" class="bt-btn">SBOM (CycloneDX)</button>' +
                '<button type="button" id="bt-sbom-spdx" class="bt-btn">SBOM (SPDX)</button>' : '') +
              '<button type="button" id="bt-print" class="bt-btn">Print / PDF</button>' +
            '</div>' +
          '</div>' +
        '</section>' +
        '<section class="bt-section"><h2 class="bt-h2">Scoring Rubric</h2><div class="bt-cats">' +
          results.categories.map(categoryCard).join('') + '</div>' + errNote + '</section>' +
        '<section class="bt-section"><h2 class="bt-h2">Regulatory and Standards Alignment</h2>' + complianceMatrix(results.criteria) + '</section>' +
        '<section class="bt-section"><h2 class="bt-h2">Dependencies and SBOM</h2>' + depsTable(osv, deps) + '</section>' +
        '<section class="bt-section"><h2 class="bt-h2">Known CVEs and Reproduction</h2>' + knownCvesSection(osv, deps, results.findings) + '</section>' +
        '<section class="bt-section bt-method"><h2 class="bt-h2">Methodology and Limitations</h2>' +
          '<p>This automated assessment runs ' + (results.ruleCount || 'several hundred') + ' static heuristic checks entirely in your browser: secret detection, CWE-mapped code patterns, cryptography and FIPS 140-3 alignment, embedded and hardware hardening, cloud and IaC configuration, mobile platform security, supply-chain hygiene, and readiness checklists for the EU Cyber Resilience Act, the Radio Equipment Directive Art. 3.3 (EN 18031), and the EU Data Act. Declared dependencies are checked against the OSV.dev vulnerability database, and a software bill of materials can be exported in CycloneDX and SPDX formats.</p>' +
          '<p><strong>Limitations:</strong> This is an initial, automated assessment. Static pattern analysis cannot confirm exploitability, evaluate runtime behavior, or replace a manual penetration test, a formal code audit, or a notified-body conformity assessment. It is not a substitute for a review by a qualified security professional. Compliance criteria are documentation-readiness indicators, not legal advice or certification. The reproduction outlines describe how to verify public, already-disclosed CVEs on systems you are authorized to test; they are not exploit tooling. Findings can include false positives and false negatives, so verify before acting.</p>' +
          '<p><strong>Disclaimer:</strong> This report is provided on an "as is" basis without warranties of any kind. By accessing, using, or otherwise interacting with this tool in any way, you accept this waiver, you release and waive any and all claims against Berkner Tech, and you agree to defend, indemnify, and hold harmless Berkner Tech and its owners, employees, and affiliates from any and all liability, claims, losses, or damages arising out of or relating to your use of the tool or your reliance on its results, to the fullest extent permitted by law.</p>' +
          '<p class="bt-dim">Report generated client-side by the Berkner Tech Security Scanner. No code leaves your browser; only the chosen hosting provider and OSV.dev are contacted.</p>' +
        '</section>';

      // wire actions
      const btnH = mount.querySelector('#bt-export-html');
      const btnJ = mount.querySelector('#bt-export-json');
      const btnP = mount.querySelector('#bt-print');
      if (btnH) btnH.addEventListener('click', () => {
        const clone = document.documentElement.cloneNode(true);
        clone.querySelectorAll('script, .no-export, .no-print').forEach(n => n.remove());
        const input = clone.querySelector('#bt-input');
        if (input) input.remove();
        download('security-assessment-' + repo.name + '-' + date + '.html', '<!DOCTYPE html>\n' + clone.outerHTML, 'text/html');
      });
      if (btnJ) btnJ.addEventListener('click', () => {
        const out = {
          generated: new Date().toISOString(), repo, profiles: profilesInfo.detected, stats,
          scopes: results.scopes || null,
          overall: o, categories: results.categories.map(c => ({ id: c.id, label: c.label, applicable: c.applicable, inScope: c.inScope, score: c.score, grade: c.grade, counts: c.counts })),
          criteria: results.criteria, findings: results.findings, dependencies: deps,
          osv: osv ? { queried: osv.queried, vulnerable: osv.vulnerable } : null,
        };
        download('security-assessment-' + repo.name + '-' + date + '.json', JSON.stringify(out, null, 2), 'application/json');
      });
      const btnCdx = mount.querySelector('#bt-sbom-cdx');
      const btnSpdx = mount.querySelector('#bt-sbom-spdx');
      if (btnCdx && g.BTScan.sbom) btnCdx.addEventListener('click', () => {
        const bom = g.BTScan.sbom.cycloneDX(repo, deps, osv);
        download('sbom-' + repo.name + '-' + date + '.cdx.json', JSON.stringify(bom, null, 2), 'application/json');
      });
      if (btnSpdx && g.BTScan.sbom) btnSpdx.addEventListener('click', () => {
        const doc = g.BTScan.sbom.spdx(repo, deps);
        download('sbom-' + repo.name + '-' + date + '.spdx.json', JSON.stringify(doc, null, 2), 'application/json');
      });
      if (btnP) btnP.addEventListener('click', () => window.print());

      // Return to the scanner form. The report pushes one history entry when it renders, so the
      // browser or device Back button returns here too (handled by the popstate listener below).
      const doRestore = () => {
        const input = document.querySelector('#bt-input');
        if (input) { input.style.display = ''; }
        mount.innerHTML = '';
        (input || mount).scrollIntoView({ behavior: 'smooth', block: 'start' });
      };
      // The on-page buttons go through history.back() so they behave exactly like the browser
      // Back button; popstate then performs the actual restore. This keeps one consistent path.
      const goBack = () => { if (activeRestore) { try { history.back(); return; } catch (e) {} } doRestore(); };
      const btnBack = mount.querySelector('#bt-back');
      if (btnBack) btnBack.addEventListener('click', goBack);

      try {
        history.pushState({ btss: 'report' }, '');
        activeRestore = doRestore;
      } catch (e) { activeRestore = null; }
    },
  };

  // A single popstate listener maps the browser/device Back button to "Run Another Report"
  // whenever a report is on screen.
  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('popstate', function () {
      if (activeRestore) { var fn = activeRestore; activeRestore = null; fn(); }
    });
  }
})(globalThis);
