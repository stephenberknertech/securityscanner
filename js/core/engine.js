/* Berkner Tech Security Scanner - rule engine (runs in browser and Node, no DOM/network) */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const VENDOR_RE = /(^|\/)(node_modules|bower_components|vendor|third[-_]?party|external|deps|\.git|dist|build|out|bin|obj|target|coverage|__pycache__|\.venv|venv|site-packages|Pods|Carthage)(\/|$)/i;
  const MINIFIED_RE = /(\.min\.(js|css)|\.map|-min\.js)$/i;
  const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
  const MAX_LINE_LEN = 4096;
  const MAX_MATCHES_PER_LINE = 5;
  const MAX_MULTILINE_MATCHES = 20;

  function extOf(path) {
    const base = path.split('/').pop();
    const i = base.lastIndexOf('.');
    return i >= 0 ? base.slice(i + 1).toLowerCase() : '';
  }

  function globToRegex(glob) {
    // '**' => any path, '*' => any segment chars, '?' => one char
    let re = '';
    for (let i = 0; i < glob.length; i++) {
      const c = glob[i];
      if (c === '*') {
        if (glob[i + 1] === '*') { re += '.*'; i++; if (glob[i + 1] === '/') i++; }
        else re += '[^/]*';
      } else if (c === '?') re += '[^/]';
      else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
    return new RegExp('^' + re + '$', 'i');
  }

  function makeContext({ tree, files, repo, profiles, deps, osv }) {
    tree = tree || [];
    const fileMap = files instanceof Map ? files : new Map(Object.entries(files || {}));
    // normalize file records
    for (const [path, f] of fileMap) {
      if (typeof f === 'string') fileMap.set(path, { path, content: f });
    }
    for (const f of fileMap.values()) {
      f.path = f.path || '';
      f.content = typeof f.content === 'string' ? f.content : '';
      f.lines = f.lines || f.content.split(/\r\n|\r|\n/);
      f.ext = f.ext || extOf(f.path);
      f.vendored = f.vendored !== undefined ? f.vendored : (VENDOR_RE.test(f.path) || MINIFIED_RE.test(f.path));
    }
    const lowerIndex = new Map();
    for (const path of fileMap.keys()) lowerIndex.set(path.toLowerCase(), path);
    const treePaths = tree.map(t => t.path);

    const helpers = {
      basename(path) { return String(path || '').split('/').pop(); },
      find(pattern) {
        if (pattern instanceof RegExp) return treePaths.filter(p => pattern.test(p));
        const s = String(pattern);
        if (s.includes('/')) {
          const re = globToRegex(s);
          return treePaths.filter(p => re.test(p));
        }
        const re = globToRegex(s);
        return treePaths.filter(p => re.test(helpers.basename(p)));
      },
      read(path) {
        if (fileMap.has(path)) return fileMap.get(path).content;
        const real = lowerIndex.get(String(path).toLowerCase());
        return real ? fileMap.get(real).content : null;
      },
      grep(re, opts) {
        opts = opts || {};
        const max = opts.max || 200;
        const out = [];
        for (const f of fileMap.values()) {
          if (f.vendored && !opts.includeVendored) continue;
          if (opts.paths && !opts.paths.test(f.path)) continue;
          for (let i = 0; i < f.lines.length; i++) {
            const line = f.lines[i];
            if (line.length > MAX_LINE_LEN) continue;
            re.lastIndex = 0;
            const m = re.exec(line);
            if (m) {
              out.push({ path: f.path, line: i + 1, text: line.trim().slice(0, 300), match: m[0] });
              if (out.length >= max) return out;
            }
          }
        }
        return out;
      },
      anyContent(re, paths) { return helpers.grep(re, { paths, max: 1 }).length > 0; },
    };

    return {
      repo: repo || {},
      profiles: profiles instanceof Set ? profiles : new Set(profiles || []),
      tree, files: fileMap, deps: deps || [], osv: osv || null,
      findings: [], helpers, errors: [],
    };
  }

  function profileGateOk(rule, ctx) {
    if (!rule.profiles || !rule.profiles.length) return true;
    return rule.profiles.some(p => ctx.profiles.has(p));
  }

  // FIPS-specific rules that should only run when the 'fips' scope is selected,
  // and supply-chain criteria that belong to the 'cves' scope rather than hygiene.
  const FIPS_ONLY_RULES = new Set(['CRY-C05']);
  const CVE_SCOPE_CRITERIA = new Set(['SUP-C04', 'SUP-C05']);

  function scopeGateOk(rule, scopeSet) {
    const catDef = BT.scoring.CATEGORIES.find(c => c.id === rule.category);
    if (!catDef) return true;
    if (!BT.scoring.categoryInScope(catDef, scopeSet)) return false;
    if (FIPS_ONLY_RULES.has(rule.id)) return scopeSet.has('fips');
    if (rule.category === 'supply-chain') {
      // findings = known-vulnerable versions (CVE scope); criteria = hygiene (best practices),
      // except the criteria that summarize known-CVE state.
      if (rule.kind === 'finding') return scopeSet.has('cves');
      return CVE_SCOPE_CRITERIA.has(rule.id) ? scopeSet.has('cves') : scopeSet.has('best-practices');
    }
    if (rule.category === 'crypto' && !FIPS_ONLY_RULES.has(rule.id)) {
      return scopeSet.has('best-practices') || scopeSet.has('fips');
    }
    if (rule.category === 'vulnmgmt') {
      return scopeSet.has('best-practices') || scopeSet.has('cra');
    }
    return true;
  }

  function redactMatch(text, match) {
    if (!match || match.length < 8) return text.replace(match || '', '[redacted]');
    const masked = match.slice(0, 4) + '...' + match.slice(-2);
    return text.split(match).join(masked);
  }

  function buildFinding(rule, path, line, excerpt, message, match) {
    let ex = (excerpt || '').trim().slice(0, 240);
    if (rule.redact && match) ex = redactMatch(ex, match);
    return {
      ruleId: rule.id, title: message || rule.title, severity: rule.severity,
      category: rule.category, cwe: rule.cwe || null,
      compliance: rule.compliance || [], file: path || null, line: line || null,
      excerpt: ex || null, remediation: rule.remediation || null, suppressedCount: 0,
    };
  }

  function runFindingRule(rule, ctx, out) {
    const maxReports = rule.maxReports || 10;
    const reports = [];
    let suppressed = 0;
    const push = (path, line, excerpt, message, match) => {
      if (reports.length < maxReports) reports.push(buildFinding(rule, path, line, excerpt, message, match));
      else suppressed++;
    };

    if (typeof rule.repoCheck === 'function') {
      const res = rule.repoCheck(ctx) || [];
      for (const r of res) push(r.path, r.line, r.excerpt, r.message);
    } else {
      for (const f of ctx.files.values()) {
        if (f.vendored && !rule.includeVendored) continue;
        if (rule.filePattern && !rule.filePattern.test(f.path)) continue;
        if (rule.excludePattern && rule.excludePattern.test(f.path)) continue;
        if (typeof rule.check === 'function') {
          const res = rule.check(f, ctx) || [];
          for (const r of res) push(f.path, r.line, r.excerpt || (r.line ? f.lines[r.line - 1] : ''), r.message);
        } else if (rule.pattern) {
          if (rule.multiline) {
            const re = new RegExp(rule.pattern.source, rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g');
            let m, count = 0, offsets = null;
            while ((m = re.exec(f.content)) && count++ < MAX_MULTILINE_MATCHES) {
              if (!offsets) { // lazy line-offset index
                offsets = [0];
                for (let i = 0; i < f.content.length; i++) if (f.content[i] === '\n') offsets.push(i + 1);
              }
              let lo = 0, hi = offsets.length - 1;
              while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (offsets[mid] <= m.index) lo = mid; else hi = mid - 1; }
              push(f.path, lo + 1, (f.lines[lo] || m[0]), null, m[0]);
              if (m.index === re.lastIndex) re.lastIndex++;
            }
          } else {
            for (let i = 0; i < f.lines.length; i++) {
              const line = f.lines[i];
              if (line.length > MAX_LINE_LEN) continue;
              const re = new RegExp(rule.pattern.source, rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g');
              let m, n = 0;
              while ((m = re.exec(line)) && n++ < MAX_MATCHES_PER_LINE) {
                push(f.path, i + 1, line, null, m[0]);
                if (m.index === re.lastIndex) re.lastIndex++;
              }
            }
          }
        }
      }
    }
    if (suppressed > 0 && reports.length) reports[reports.length - 1].suppressedCount = suppressed;
    for (const r of reports) out.push(r);
  }

  function listAllRules() {
    const all = [];
    for (const key of Object.keys(BT.rules)) {
      const pack = BT.rules[key];
      if (Array.isArray(pack)) for (const r of pack) all.push(r);
    }
    return all;
  }

  BT.engine = {
    makeContext,
    listAllRules,
    run(input) {
      const ctx = makeContext(input);
      const rules = listAllRules();
      const onProgress = input.onProgress || function () {};
      const scopeSet = BT.scoring.scopeSet(input.scopes);

      // Phase 1: finding rules
      const findings = [];
      const findingRules = rules.filter(r => r.kind === 'finding');
      findingRules.forEach((rule, i) => {
        if (!profileGateOk(rule, ctx) || !scopeGateOk(rule, scopeSet)) return;
        try { runFindingRule(rule, ctx, findings); }
        catch (e) { ctx.errors.push({ rule: rule.id, error: String(e && e.message || e) }); }
        onProgress('scan', (i + 1) / findingRules.length);
      });
      if (Array.isArray(input.extraFindings)) for (const f of input.extraFindings) findings.push(f);
      const sevRank = s => SEVERITIES.indexOf(s);
      findings.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || String(a.file).localeCompare(String(b.file)));
      ctx.findings = findings;

      // Phase 2: criterion rules
      const criteria = [];
      for (const rule of rules.filter(r => r.kind === 'criterion')) {
        if (!profileGateOk(rule, ctx) || !scopeGateOk(rule, scopeSet)) continue;
        let res;
        try { res = rule.evaluate(ctx) || { status: 'fail', evidence: 'Criterion returned no result.' }; }
        catch (e) {
          ctx.errors.push({ rule: rule.id, error: String(e && e.message || e) });
          res = { status: 'fail', evidence: 'Criterion evaluation error.' };
        }
        criteria.push({
          id: rule.id, category: rule.category, label: rule.label,
          weight: rule.weight || 2, reference: rule.reference || null,
          status: ['pass', 'partial', 'fail', 'na'].includes(res.status) ? res.status : 'fail',
          evidence: res.evidence || null, recommendation: res.recommendation || null,
        });
      }

      // Phase 3: scoring
      const scored = BT.scoring.score({ findings, criteria, profiles: ctx.profiles, scopes: scopeSet });
      return Object.assign({ findings, criteria, errors: ctx.errors, profiles: Array.from(ctx.profiles) }, scored);
    },
  };
})(globalThis);
