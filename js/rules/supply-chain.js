/* Berkner Tech Security Scanner - supply chain & known-vulnerability hygiene rule pack
 *
 * Offline heuristics only: the app queries OSV.dev live at runtime; this pack
 * encodes (a) a curated set of headline known-bad version ranges that work with
 * no network, and (b) the hygiene criteria (lockfiles, pinning, action pinning,
 * registry hygiene) that make CVE monitoring possible at all.
 */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const CAT = 'supply-chain';
  const CRA_NOVULN = 'CRA (EU) 2024/2847 Annex I Part I(2)(a): made available without known exploitable vulnerabilities';
  const CRA_IDENT = 'CRA (EU) 2024/2847 Annex I Part II(1): identify and document components and vulnerabilities';
  const CRA_INTEG = 'CRA (EU) 2024/2847 Annex I Part I(2)(f): protect integrity of software and configuration';
  const VENDORED_RE = /(^|\/)(node_modules|bower_components|vendor|third[-_]?party|external|deps|\.git|dist|build|out|target|Pods|Carthage|site-packages|\.venv|venv|__pycache__)(\/|$)/i;

  // Ecosystem matchers - tolerant of how the dependency parser labels things.
  const ECO_NPM = /^(npm|node|javascript|yarn|pnpm|bower)$/i;
  const ECO_PYPI = /^(pypi|pip|python)$/i;
  const ECO_MAVEN = /^(maven|gradle|java)$/i;
  const ECO_GEM = /^(rubygems|gem|ruby|bundler)$/i;

  // ---- Tolerant version comparator ----
  // Compares dot-separated numeric segments. Strips leading range operators and
  // a leading "v"; missing segments compare as 0; non-numeric suffixes (-rc1,
  // .Final, b2) are ignored for ordering; null/undefined compare as equal.
  function verSegs(v) {
    const s = String(v).trim().replace(/^[=^~<>!\s]+/, '').replace(/^[vV]/, '');
    const out = [];
    const parts = s.split('.');
    for (let i = 0; i < parts.length; i++) {
      const m = /^\d+/.exec(parts[i].trim());
      out.push(m ? parseInt(m[0], 10) : 0);
    }
    return out;
  }
  function cmpVer(a, b) {
    if (a === null || a === undefined || b === null || b === undefined) return 0;
    const pa = verSegs(a), pb = verSegs(b);
    const n = Math.max(pa.length, pb.length);
    for (let i = 0; i < n; i++) {
      const x = i < pa.length ? pa[i] : 0;
      const y = i < pb.length ? pb[i] : 0;
      if (x < y) return -1;
      if (x > y) return 1;
    }
    return 0;
  }

  // Version string usable for comparison? (skip null / wildcard / branch refs)
  function assessableVersion(d) {
    if (!d || d.version === null || d.version === undefined) return null;
    const v = String(d.version).trim();
    return v && /\d/.test(v) ? v : null;
  }

  function nonVendored(paths) {
    const out = [];
    for (const p of paths || []) if (!VENDORED_RE.test(p)) out.push(p);
    return out;
  }

  // ---- Factory: offline known-vulnerable dependency rule ----
  // o = { id, severity, title, msg, eco, name, ranges:[{min?,below?}], unless?,
  //       cwe?, refs:[..], remediation }
  // Matches ctx.deps entries whose version (treated as a floor when exact=false)
  // falls inside any vulnerable range and outside every "unless" (backport-fix) range.
  function vulnDep(o) {
    return {
      kind: 'finding', id: o.id, category: CAT, severity: o.severity,
      title: o.title, cwe: o.cwe || 'CWE-1395',
      compliance: (o.refs || []).concat([CRA_NOVULN, CRA_IDENT]),
      remediation: o.remediation,
      repoCheck(ctx) {
        const out = [];
        try {
          const deps = ctx && Array.isArray(ctx.deps) ? ctx.deps : [];
          for (const d of deps) {
            if (!d || !d.name) continue;
            const ver = assessableVersion(d);
            if (!ver) continue; // null/unresolvable versions are counted by SUP-023
            if (!o.eco.test(String(d.ecosystem || ''))) continue;
            if (!o.name.test(String(d.name))) continue;
            let hit = false;
            for (const r of o.ranges) {
              if (r.min !== undefined && cmpVer(ver, r.min) < 0) continue;
              if (r.below !== undefined && cmpVer(ver, r.below) >= 0) continue;
              hit = true; break;
            }
            if (hit && o.unless) {
              for (const r of o.unless) {
                const geMin = r.min === undefined || cmpVer(ver, r.min) >= 0;
                const ltMax = r.below === undefined || cmpVer(ver, r.below) < 0;
                if (geMin && ltMax) { hit = false; break; }
              }
            }
            if (!hit) continue;
            const floorNote = d.exact === true ? '' : ' (declared range floor, a lockfile may resolve higher)';
            out.push({
              path: d.file || null,
              message: o.msg + ': ' + d.name + '@' + ver + floorNote,
              excerpt: d.name + ' ' + ver + (d.file ? ', declared in ' + d.file : ''),
            });
          }
        } catch (e) { /* must never throw */ }
        return out;
      },
    };
  }

  // ---- Criterion helpers ----
  const LOCK_ECOSYSTEMS = [
    {
      id: 'npm', label: 'package.json',
      manifest: /(^|\/)package\.json$/i,
      locks: /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$/i,
      lockName: 'package-lock.json / yarn.lock / pnpm-lock.yaml',
    },
    {
      id: 'python', label: 'requirements/pyproject',
      manifest: /(^|\/)(requirements[^\/]*\.txt|pyproject\.toml|Pipfile|setup\.py)$/i,
      locks: /(^|\/)(poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock|requirements[^\/]*\.lock)$/i,
      lockName: 'poetry.lock / uv.lock / Pipfile.lock (or fully ==-pinned requirements)',
    },
    {
      id: 'cargo', label: 'Cargo.toml',
      manifest: /(^|\/)Cargo\.toml$/i,
      locks: /(^|\/)Cargo\.lock$/i,
      lockName: 'Cargo.lock',
    },
    {
      id: 'go', label: 'go.mod',
      manifest: /(^|\/)go\.mod$/i,
      locks: /(^|\/)go\.sum$/i,
      lockName: 'go.sum',
    },
    {
      id: 'rubygems', label: 'Gemfile',
      manifest: /(^|\/)Gemfile$/i,
      locks: /(^|\/)Gemfile\.lock$/i,
      lockName: 'Gemfile.lock',
    },
    {
      id: 'composer', label: 'composer.json',
      manifest: /(^|\/)composer\.json$/i,
      locks: /(^|\/)composer\.lock$/i,
      lockName: 'composer.lock',
    },
  ];

  // All dependency lines in a requirements*.txt pinned with == (or a hash/URL pin)?
  function requirementsFullyPinned(content) {
    if (!content) return false;
    let sawDep = false;
    const lines = String(content).split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.charAt(0) === '#' || line.charAt(0) === '-') continue; // skip options/-r includes
      sawDep = true;
      if (!/==|@\s*\S|\.whl\b/.test(line)) return false;
    }
    return sawDep;
  }

  function pythonPinnedFallback(ctx, manifests) {
    try {
      let sawReq = false;
      for (const p of manifests) {
        if (!/requirements[^\/]*\.txt$/i.test(p)) {
          // pyproject/Pipfile/setup.py that actually declares deps needs a real lockfile
          const c = ctx.helpers.read(p);
          if (c === null) return false; // not downloaded - assume it declares deps
          if (/\[project\]|\[tool\.poetry\]|install_requires|\[packages\]/i.test(c)) return false;
          continue; // tool-config-only pyproject etc. - ignore
        }
        const c = ctx.helpers.read(p);
        if (c === null) return false;
        if (!requirementsFullyPinned(c)) return false;
        sawReq = true;
      }
      return sawReq;
    } catch (e) { return false; }
  }

  function npmManifestsDeclareDeps(ctx, manifests) {
    try {
      let readable = 0;
      for (const p of manifests) {
        const c = ctx.helpers.read(p);
        if (c === null) continue;
        readable++;
        if (/"(dependencies|devDependencies|optionalDependencies)"\s*:\s*\{\s*"/.test(c)) return true;
      }
      return readable === 0; // unreadable => assume it declares deps (conservative)
    } catch (e) { return true; }
  }

  function goModRequiresNothing(ctx, manifests) {
    try {
      for (const p of manifests) {
        const c = ctx.helpers.read(p);
        if (c === null || /(^|\n)\s*require[\s(]/.test(c)) return false;
      }
      return manifests.length > 0;
    } catch (e) { return false; }
  }

  // Shared by SUP-C01/SUP-C02: which detected ecosystems have lock coverage?
  function lockfileCoverage(ctx) {
    const H = ctx && ctx.helpers;
    if (!H || typeof H.find !== 'function') return null;
    const cov = { present: [], covered: [], missing: [], missingLockNames: [] };
    for (const eco of LOCK_ECOSYSTEMS) {
      const manifests = nonVendored(H.find(eco.manifest));
      if (!manifests.length) continue;
      cov.present.push(eco.label);
      let ok = nonVendored(H.find(eco.locks)).length > 0;
      if (!ok && eco.id === 'python') ok = pythonPinnedFallback(ctx, manifests);
      if (!ok && eco.id === 'go') ok = goModRequiresNothing(ctx, manifests);
      if (!ok && eco.id === 'npm') ok = !npmManifestsDeclareDeps(ctx, manifests);
      if (ok) cov.covered.push(eco.label);
      else { cov.missing.push(eco.label); cov.missingLockNames.push(eco.lockName); }
    }
    return cov;
  }

  const DEP_VULN_ID_RE = /^SUP-0(0[1-9]|1[0-9]|2[0-2])$/; // SUP-001..SUP-022

  BT.rules.supplyChain = [

    // =====================================================================
    // Findings - offline known-vulnerable version heuristics (ctx.deps)
    // =====================================================================

    // ---- Java / Maven ----
    vulnDep({
      id: 'SUP-001', severity: 'critical',
      title: 'log4j-core vulnerable to Log4Shell (CVE-2021-44228)',
      msg: 'log4j-core in the Log4Shell range: unauthenticated JNDI-lookup RCE',
      eco: ECO_MAVEN, name: /(^|[:\/])log4j-core$/i,
      ranges: [{ min: '2.0', below: '2.17.1' }],
      unless: [{ min: '2.3.1', below: '2.4' }, { min: '2.12.2', below: '2.13' }], // backport-fix releases
      refs: ['CVE-2021-44228 (Log4Shell)', 'CVE-2021-45046', 'CVE-2021-45105'],
      remediation: 'Upgrade org.apache.logging.log4j:log4j-core to 2.17.1 or later (latest 2.x). Removing the JndiLookup class is only a stopgap, so schedule the version bump.',
    }),
    vulnDep({
      id: 'SUP-002', severity: 'high',
      title: 'Spring Framework vulnerable to Spring4Shell (CVE-2022-22965)',
      msg: 'spring-core/spring-beans in the Spring4Shell range: class-loader manipulation RCE on JDK 9+',
      eco: ECO_MAVEN, name: /(^|[:\/])spring-(core|beans)$/i,
      ranges: [{ min: '5.0', below: '5.3.18' }],
      unless: [{ min: '5.2.20', below: '5.3' }], // fixed 5.2.x backport
      refs: ['CVE-2022-22965 (Spring4Shell)'],
      remediation: 'Upgrade Spring Framework to 5.3.18+ (or Spring Boot 2.6.6+/2.5.12+); current 6.x is preferred since 5.3 left OSS support in 2024.',
    }),
    vulnDep({
      id: 'SUP-003', severity: 'high',
      title: 'Apache Struts 2 vulnerable to file-upload RCE (CVE-2023-50164)',
      msg: 'struts2-core below the fixed release: path-traversal file upload enabling RCE',
      eco: ECO_MAVEN, name: /(^|[:\/])struts2-core$/i,
      ranges: [{ below: '2.5.33' }, { min: '6.0', below: '6.3.0.2' }],
      refs: ['CVE-2023-50164', 'CVE-2017-5638 (Equifax breach vector, affects <2.3.32/<2.5.10.1)'],
      remediation: 'Upgrade org.apache.struts:struts2-core to 2.5.33 or 6.3.0.2+ (prefer the 6.x line). Struts has a long history of weaponized RCEs, so keep it on the latest release.',
    }),
    vulnDep({
      id: 'SUP-004', severity: 'high',
      title: 'commons-collections deserialization gadget (CVE-2015-7501)',
      msg: 'commons-collections with exploitable InvokerTransformer gadget chain',
      eco: ECO_MAVEN, name: /(^|[:\/])commons-collections$/i,
      ranges: [{ below: '3.2.2' }],
      refs: ['CVE-2015-7501', 'CVE-2015-6420'],
      remediation: 'Upgrade to commons-collections 3.2.2 (disables unsafe functor deserialization) or migrate to org.apache.commons:commons-collections4 4.1+.',
    }),
    vulnDep({
      id: 'SUP-005', severity: 'medium',
      title: 'jackson-databind denial-of-service via deep nesting (CVE-2022-42003)',
      msg: 'jackson-databind below 2.13.4: resource-exhaustion DoS via deeply nested wrapper arrays',
      eco: ECO_MAVEN, name: /(^|[:\/])jackson-databind$/i,
      ranges: [{ below: '2.13.4' }],
      refs: ['CVE-2022-42003', 'CVE-2022-42004'],
      remediation: 'Upgrade com.fasterxml.jackson.core:jackson-databind to 2.14+ (or at minimum 2.13.4.2). Older lines also carry a long tail of polymorphic-deserialization CVEs.',
    }),

    // ---- JavaScript / npm ----
    vulnDep({
      id: 'SUP-006', severity: 'medium',
      title: 'lodash prototype pollution / template injection (CVE-2021-23337)',
      msg: 'lodash below 4.17.21: command injection via template() and prototype pollution via zipObjectDeep',
      eco: ECO_NPM, name: /^lodash(-es)?$/i,
      ranges: [{ below: '4.17.21' }],
      refs: ['CVE-2021-23337', 'CVE-2020-8203'],
      remediation: 'Upgrade lodash to 4.17.21 (npm install lodash@^4.17.21), or replace single-function uses with native equivalents to shrink the attack surface.',
    }),
    vulnDep({
      id: 'SUP-007', severity: 'medium',
      title: 'jQuery cross-site scripting via htmlPrefilter (CVE-2020-11022)',
      msg: 'jquery below 3.5.0: XSS when passing HTML from untrusted sources to DOM manipulation methods',
      eco: ECO_NPM, name: /^jquery$/i,
      ranges: [{ below: '3.5.0' }],
      refs: ['CVE-2020-11022', 'CVE-2020-11023'],
      remediation: 'Upgrade jQuery to 3.5.0 or later (current 3.7.x); audit any code that feeds user-controlled strings into $(...), .html() or .append().',
    }),
    vulnDep({
      id: 'SUP-008', severity: 'medium',
      title: 'minimist prototype pollution (CVE-2021-44906)',
      msg: 'minimist below 1.2.6: prototype pollution through crafted CLI arguments',
      eco: ECO_NPM, name: /^minimist$/i,
      ranges: [{ below: '1.2.6' }],
      refs: ['CVE-2021-44906', 'CVE-2020-7598'],
      remediation: 'Upgrade minimist to 1.2.6+, or move to Node\'s built-in util.parseArgs (Node 18+) and drop the dependency entirely.',
    }),
    vulnDep({
      id: 'SUP-009', severity: 'medium',
      title: 'axios regular-expression denial of service (CVE-2021-3749)',
      msg: 'axios below 0.21.4: ReDoS via crafted input to the trim routine',
      eco: ECO_NPM, name: /^axios$/i,
      ranges: [{ below: '0.21.4' }],
      refs: ['CVE-2021-3749', 'CVE-2020-28168 (SSRF via redirect, <0.21.1)'],
      remediation: 'Upgrade axios to the 1.x line (npm install axios@^1); 0.x also misses later SSRF and CSRF-token hardening fixes.',
    }),
    vulnDep({
      id: 'SUP-010', severity: 'medium',
      title: 'node-fetch leaks credentials on cross-origin redirect (CVE-2022-0235)',
      msg: 'node-fetch below 2.6.7 (or 3.x below 3.1.1): forwards Authorization/Cookie headers to third-party hosts on redirect',
      eco: ECO_NPM, name: /^node-fetch$/i,
      ranges: [{ below: '2.6.7' }, { min: '3.0', below: '3.1.1' }],
      refs: ['CVE-2022-0235'],
      remediation: 'Upgrade node-fetch to 2.6.7+/3.1.1+, or use the native global fetch available since Node 18 and remove the dependency.',
    }),
    vulnDep({
      id: 'SUP-011', severity: 'medium', cwe: 'CWE-1104',
      title: 'Express 3.x or earlier: end-of-life web framework',
      msg: 'express below 4.0: the 3.x line has been unsupported since 2015 and receives no security fixes',
      eco: ECO_NPM, name: /^express$/i,
      ranges: [{ below: '4.0.0' }],
      refs: ['CWE-1104 (unmaintained third-party component)', 'Express 4.x-only fixes e.g. CVE-2024-29041 (open redirect, fixed in 4.19.2)'],
      remediation: 'Migrate to Express 4.19.2+ or 5.x. EOL framework versions silently miss every new CVE fix (e.g. the 2024 open-redirect patch only landed in 4.x/5.x).',
    }),
    vulnDep({
      id: 'SUP-012', severity: 'low',
      title: 'moment.js ReDoS / path traversal (CVE-2022-31129)',
      msg: 'moment below 2.29.4: ReDoS in rfc2822 parsing and locale path traversal',
      eco: ECO_NPM, name: /^moment$/i,
      ranges: [{ below: '2.29.4' }],
      refs: ['CVE-2022-31129', 'CVE-2022-24785'],
      remediation: 'Upgrade moment to 2.29.4. Moment is officially in maintenance mode, so plan a migration to dayjs, luxon, date-fns, or the Temporal API.',
    }),
    vulnDep({
      id: 'SUP-013', severity: 'low',
      title: 'Bootstrap XSS in tooltip/popover (CVE-2019-8331)',
      msg: 'bootstrap below 4.3.1: XSS via the data-template attribute in tooltip/popover',
      eco: ECO_NPM, name: /^bootstrap$/i,
      ranges: [{ below: '4.3.1' }],
      unless: [{ min: '3.4.1', below: '4.0' }], // 3.4.1 carries the backported fix
      refs: ['CVE-2019-8331'],
      remediation: 'Upgrade Bootstrap to 4.3.1+ (preferably 5.x, which also drops the jQuery dependency); 3.x users need at least 3.4.1.',
    }),
    vulnDep({
      id: 'SUP-014', severity: 'medium', cwe: 'CWE-1104',
      title: 'AngularJS (Angular 1.x): end-of-life since December 2021',
      msg: 'AngularJS 1.x is EOL: known issues such as ReDoS and XSS bypasses will never be patched upstream',
      eco: ECO_NPM, name: /^angular(js)?$/i,
      ranges: [{ min: '1.0', below: '2.0' }],
      refs: ['CWE-1104 (unmaintained third-party component)', 'CVE-2024-21490 (unpatched ReDoS)', 'CVE-2022-25869 (XSS)'],
      remediation: 'Migrate off AngularJS (modern Angular, React, Vue) or purchase extended commercial support (e.g. HeroDevs XLTS) as an interim measure. Upstream ships no fixes since 1.8.3.',
    }),

    // ---- Python / PyPI ----
    vulnDep({
      id: 'SUP-015', severity: 'medium', cwe: 'CWE-1104',
      title: 'Django release line out of security support (pre-3.2)',
      msg: 'Django below 3.2: every branch before 3.2 LTS is past end of extended support and gets no security patches',
      eco: ECO_PYPI, name: /^django$/i,
      ranges: [{ below: '3.2' }],
      refs: ['CWE-1104 (unmaintained third-party component)', 'CVE-2022-28346 (SQL injection, fixed only in supported branches)'],
      remediation: 'Upgrade to a supported Django LTS (4.2 or 5.x). Unsupported branches accumulate unpatched SQL-injection and DoS CVEs with every Django security release.',
    }),
    vulnDep({
      id: 'SUP-016', severity: 'medium',
      title: 'Flask 0.x denial of service via large JSON (CVE-2019-1010083)',
      msg: 'Flask below 1.0: unbounded memory consumption when parsing large JSON bodies, and the 0.x line is unmaintained',
      eco: ECO_PYPI, name: /^flask$/i,
      ranges: [{ below: '1.0' }],
      refs: ['CVE-2019-1010083', 'CWE-1104'],
      remediation: 'Upgrade Flask to a current release (2.3+/3.x); the jump from 0.x mostly requires only import and config updates.',
    }),
    vulnDep({
      id: 'SUP-017', severity: 'medium',
      title: 'requests leaks credentials on redirect (CVE-2018-18074)',
      msg: 'requests below 2.20.0: Authorization header forwarded when redirected from HTTPS to HTTP',
      eco: ECO_PYPI, name: /^requests$/i,
      ranges: [{ below: '2.20.0' }],
      refs: ['CVE-2018-18074'],
      remediation: 'Upgrade requests to the current release (>=2.32.4, which also fixes the 2024 verify-bypass CVE-2024-35195 and the .netrc credential leak CVE-2024-47081).',
    }),
    vulnDep({
      id: 'SUP-018', severity: 'high',
      title: 'PyYAML arbitrary code execution via full_load (CVE-2020-14343)',
      msg: 'PyYAML below 5.4: python/object tags execute arbitrary code even through full_load/FullLoader',
      eco: ECO_PYPI, name: /^pyyaml$/i,
      ranges: [{ below: '5.4' }],
      refs: ['CVE-2020-14343', 'CVE-2020-1747'],
      remediation: 'Upgrade PyYAML to 5.4+ (current 6.x) and use yaml.safe_load()/SafeLoader everywhere untrusted YAML is parsed.',
    }),
    vulnDep({
      id: 'SUP-019', severity: 'medium',
      title: 'urllib3 ReDoS in proxy URL handling (CVE-2021-33503)',
      msg: 'urllib3 below 1.26.5: catastrophic-backtracking denial of service when parsing URLs with many @ characters',
      eco: ECO_PYPI, name: /^urllib3$/i,
      ranges: [{ below: '1.26.5' }],
      refs: ['CVE-2021-33503'],
      remediation: 'Upgrade urllib3 to 1.26.19+ or the 2.x line; older 1.25/1.24 releases also miss CRLF-injection and cert-validation fixes.',
    }),
    vulnDep({
      id: 'SUP-020', severity: 'medium',
      title: 'Pillow code execution via ImageMath.eval (CVE-2022-22817)',
      msg: 'Pillow below 9.0: ImageMath.eval allows evaluation of arbitrary expressions; image decoders carry further buffer-over-read CVEs',
      eco: ECO_PYPI, name: /^pillow$/i,
      ranges: [{ below: '9.0' }],
      refs: ['CVE-2022-22817', 'CVE-2021-34552 (buffer overflow, <8.3.0)'],
      remediation: 'Upgrade Pillow to a current release (10.x+). Image parsing libraries process attacker-supplied bytes, so keep them on the newest version.',
    }),
    vulnDep({
      id: 'SUP-021', severity: 'medium',
      title: 'python-cryptography Bleichenbacher timing oracle (CVE-2020-25659)',
      msg: 'cryptography below 3.2: RSA PKCS#1 v1.5 decryption vulnerable to a Bleichenbacher timing attack',
      eco: ECO_PYPI, name: /^cryptography$/i,
      ranges: [{ below: '3.2' }],
      refs: ['CVE-2020-25659'],
      remediation: 'Upgrade the cryptography package to a current release (42+); old versions also bundle vulnerable OpenSSL builds in their wheels.',
    }),

    // ---- Ruby / RubyGems ----
    vulnDep({
      id: 'SUP-022', severity: 'medium', cwe: 'CWE-1104',
      title: 'Ruby on Rails release line out of security support (pre-6.1)',
      msg: 'rails below 6.1: branches before 6.1 receive no severe-security-fix support from the Rails core team',
      eco: ECO_GEM, name: /^rails$/i,
      ranges: [{ below: '6.1' }],
      refs: ['CWE-1104 (unmaintained third-party component)', 'CVE-2023-22795 (ReDoS, fixed only in supported branches)'],
      remediation: 'Upgrade to a supported Rails line (7.1+/8.x). Rails security advisories are patched only on maintained branches, so EOL apps fall behind with every advisory.',
    }),

    // ---- Aggregate visibility into what could NOT be assessed ----
    {
      kind: 'finding', id: 'SUP-023', category: CAT, severity: 'info',
      title: 'Dependencies with unresolvable versions (offline CVE checks skipped)',
      compliance: [CRA_IDENT],
      repoCheck(ctx) {
        try {
          const deps = ctx && Array.isArray(ctx.deps) ? ctx.deps : [];
          if (!deps.length) return [];
          const unresolved = [];
          for (const d of deps) {
            if (d && d.name && !assessableVersion(d)) unresolved.push(d);
          }
          if (!unresolved.length) return [];
          const sample = unresolved.slice(0, 5).map(d => String(d.name)).join(', ');
          return [{
            path: unresolved[0].file || null,
            message: unresolved.length + ' of ' + deps.length + ' declared dependencies have no resolvable version (wildcard, branch ref, or unspecified); offline known-CVE heuristics could not assess them',
            excerpt: 'e.g. ' + sample,
          }];
        } catch (e) { return []; }
      },
      remediation: 'Pin these dependencies to explicit versions or commit a lockfile so that vulnerability scanners (and OSV.dev queries) can resolve what is actually installed.',
    },

    // =====================================================================
    // Findings - supply-chain hygiene patterns in manifests
    // =====================================================================
    {
      kind: 'finding', id: 'SUP-024', category: CAT, severity: 'medium',
      title: 'Dependency or registry fetched over an insecure transport (http:// or git://)',
      cwe: 'CWE-494',
      compliance: [CRA_INTEG, CRA_IDENT],
      filePattern: /(^|\/)(package\.json|requirements[^\/]*\.txt|Pipfile|pyproject\.toml|Gemfile|go\.mod|Cargo\.toml|composer\.json|\.npmrc|\.gitmodules)$/i,
      check(file) {
        const out = [];
        try {
          const path = (file && file.path) || '';
          const base = path.split('/').pop().toLowerCase();
          const lines = file && Array.isArray(file.lines) ? file.lines : [];
          if (base === 'package.json') {
            // Parse the JSON so metadata fields (repository, homepage, bugs - where
            // legacy git:// URLs are extremely common and harmless) never misfire.
            // Only specs npm actually installs from are flagged.
            let pkg = null;
            try { pkg = JSON.parse((file && file.content) || ''); } catch (e) { return out; }
            if (!pkg || typeof pkg !== 'object') return out;
            const insecure = [];
            const SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'resolutions', 'overrides'];
            for (const s of SECTIONS) {
              const obj = pkg[s];
              if (!obj || typeof obj !== 'object') continue;
              for (const k of Object.keys(obj)) {
                const v = obj[k];
                if (typeof v === 'string' && /^(?:git\+http|git|http):\/\//i.test(v)) insecure.push({ label: s + '.' + k, spec: v });
              }
            }
            const reg = pkg.publishConfig && pkg.publishConfig.registry;
            if (typeof reg === 'string' && /^http:\/\//i.test(reg)) insecure.push({ label: 'publishConfig.registry', spec: reg });
            for (const item of insecure) {
              let lineNo;
              for (let i = 0; i < lines.length; i++) {
                if (lines[i].indexOf(item.spec) !== -1) { lineNo = i + 1; break; }
              }
              out.push({
                line: lineNo,
                excerpt: (item.label + ': ' + item.spec).slice(0, 200),
                message: 'Dependency fetched over an insecure transport: ' + item.label + ' = ' + item.spec.slice(0, 120),
              });
            }
            return out;
          }
          const insecureRe = /git\+http:\/\/|\bgit:\/\/[^\s"')]{4,}|\bhttp:\/\/(?!localhost\b|127\.0\.0\.1)[^\s"')]+\.(?:git|tgz|tar\.gz|whl|zip)\b|\b(?:registry|url|git)\s*=\s*["']?http:\/\/(?!localhost\b|127\.0\.0\.1)|"url"\s*:\s*"http:\/\/(?!localhost\b|127\.0\.0\.1)|\bsource\s+["']http:\/\/(?!localhost\b|127\.0\.0\.1)|(?:--index-url|--extra-index-url|(?:^|\s)-i)\s+http:\/\/(?!localhost\b|127\.0\.0\.1)/i;
          for (let i = 0; i < lines.length; i++) {
            const raw = lines[i];
            if (raw.length > 2000) continue;
            const t = raw.trim();
            if (!t || t.charAt(0) === '#' || t.charAt(0) === ';' || t.indexOf('//') === 0) continue; // comments
            if (insecureRe.test(raw)) out.push({ line: i + 1, excerpt: t.slice(0, 200) });
          }
        } catch (e) { /* must never throw */ }
        return out;
      },
      remediation: 'Fetch dependencies only over authenticated TLS: switch git+http:// and git:// URLs to https:// (or SSH), use https registries/indexes, and pin git dependencies to a full commit hash so a network attacker cannot substitute code.',
    },
    {
      kind: 'finding', id: 'SUP-025', category: CAT, severity: 'high',
      title: 'npm install lifecycle script downloads or pipes remote code',
      cwe: 'CWE-829',
      compliance: [CRA_INTEG, CRA_NOVULN],
      filePattern: /(^|\/)package\.json$/i,
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|fixtures?|examples?|samples?|mocks?)\//i,
      check(file) {
        const out = [];
        try {
          const lines = file && Array.isArray(file.lines) ? file.lines : [];
          const scriptRe = /"(?:(?:pre|post)?install|prepare|prepack)"\s*:\s*"([^"]*)"/;
          const dangerRe = /\bcurl\b|\bwget\b|\biwr\b|Invoke-WebRequest|\|\s*(?:sh|bash|iex)\b|\b(?:sh|bash)\s+-c\b/i;
          for (let i = 0; i < lines.length; i++) {
            if (lines[i].length > 2000) continue;
            const m = scriptRe.exec(lines[i]);
            if (!m) continue;
            if (dangerRe.test(m[1])) {
              out.push({
                line: i + 1,
                excerpt: lines[i].trim(),
                message: 'install lifecycle script fetches or pipes remote code: ' + m[1].slice(0, 120),
              });
            }
          }
        } catch (e) { /* must never throw */ }
        return out;
      },
      remediation: 'Remove curl/wget pipes from preinstall/install/postinstall scripts. Ship binaries as versioned, checksum-verified release assets (or use a postinstall downloader that validates a pinned SHA-256), and document the script so consumers can audit it. Install scripts are the primary execution vector in npm supply-chain attacks.',
    },
    {
      kind: 'finding', id: 'SUP-026', category: CAT, severity: 'low',
      title: 'Python 2 support declared: interpreter end-of-life since January 2020',
      cwe: 'CWE-1104',
      compliance: [CRA_NOVULN, 'CWE-1104 (unmaintained platform)'],
      filePattern: /\.(py|cfg|txt|yml|yaml|toml)$|(^|\/)(Pipfile|tox\.ini|\.python-version|runtime\.txt)$/i,
      excludePattern: /(^|\/)(test|tests|testdata|spec|specs|__tests__|fixtures?|examples?|samples?)\//i,
      pattern: /^#!.*\bpython2(\.\d+)?\b|\bpython_requires\s*[=:]\s*["'](?:[^"']*[=>~,\s])?2\.[0-7]\b|^python-2\.[0-7](\.\d+)?\s*$|^\s*python\s*:\s*["']?2\.[0-7]\b|Programming Language :: Python :: 2\b/,
      maxReports: 5,
      remediation: 'Drop Python 2 from supported environments and migrate to Python 3.10+. CPython 2.7 has received no security fixes since 2020, and its TLS/ssl stack no longer meets modern minimums.',
    },
    {
      kind: 'finding', id: 'SUP-027', category: CAT, severity: 'low',
      title: 'package.json engines.node permits end-of-life Node.js (<18)',
      cwe: 'CWE-1104',
      compliance: [CRA_NOVULN, 'CWE-1104 (unmaintained platform)'],
      filePattern: /(^|\/)package\.json$/i,
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|fixtures?|examples?|samples?|mocks?)\//i,
      check(file) {
        const out = [];
        try {
          let pkg = null;
          try { pkg = JSON.parse(file && file.content || ''); } catch (e) { return out; }
          const node = pkg && pkg.engines && pkg.engines.node;
          if (typeof node !== 'string') return out;
          const majors = [];
          const re = /(\d+)(?:\.\d+){0,2}/g;
          let m;
          while ((m = re.exec(node)) && majors.length < 10) majors.push(parseInt(m[1], 10));
          if (!majors.length) return out;
          const floor = Math.min.apply(null, majors);
          if (floor >= 18) return out;
          let lineNo = null;
          const lines = Array.isArray(file.lines) ? file.lines : [];
          for (let i = 0; i < lines.length; i++) {
            if (/"node"\s*:/.test(lines[i]) && lines[i].indexOf(node) !== -1) { lineNo = i + 1; break; }
          }
          out.push({
            line: lineNo || undefined,
            excerpt: '"engines": { "node": "' + node + '" }',
            message: 'engines.node "' + node + '" declares support for Node.js ' + floor + '.x, which is end-of-life',
          });
        } catch (e) { /* must never throw */ }
        return out;
      },
      remediation: 'Raise engines.node to a supported release line (>=20, preferably the active LTS 22.x). Node.js 16 and earlier are EOL, and 18.x left maintenance in April 2025, so they receive no OpenSSL or V8 security patches.',
    },

    // =====================================================================
    // Criteria - supply-chain hygiene rubric
    // =====================================================================
    {
      kind: 'criterion', id: 'SUP-C01', category: CAT, weight: 5,
      label: 'Lockfiles present for every detected manifest ecosystem',
      reference: CRA_IDENT + ' / NIST SSDF PO.3 / OpenSSF Scorecard: Pinned-Dependencies',
      evaluate(ctx) {
        try {
          const cov = lockfileCoverage(ctx);
          if (!cov) return { status: 'na', evidence: 'Repository tree unavailable.' };
          if (!cov.present.length) return { status: 'na', evidence: 'No dependency manifests detected in the repository.' };
          if (!cov.missing.length) return { status: 'pass', evidence: 'Lockfiles (or fully pinned manifests) cover all detected ecosystems: ' + cov.covered.join(', ') + '.' };
          const rec = 'Commit a lockfile for: ' + cov.missing.join(', ') + ' (' + cov.missingLockNames.join('; ') + '). Without one, every build resolves dependencies anew and is exposed to malicious version releases.';
          if (cov.covered.length) return { status: 'partial', evidence: 'Lockfiles cover ' + cov.covered.join(', ') + ' but are missing for ' + cov.missing.join(', ') + '.', recommendation: rec };
          return { status: 'fail', evidence: 'Manifests detected (' + cov.present.join(', ') + ') but no corresponding lockfiles committed.', recommendation: rec };
        } catch (e) { return { status: 'fail', evidence: 'Lockfile evaluation did not complete.', recommendation: 'Commit lockfiles for each package manager in use.' }; }
      },
    },
    {
      kind: 'criterion', id: 'SUP-C02', category: CAT, weight: 3,
      label: 'Dependency versions are pinned to exact releases',
      reference: CRA_IDENT + ' / NIST SSDF PW.4 / OpenSSF Scorecard: Pinned-Dependencies',
      evaluate(ctx) {
        try {
          const deps = ctx && Array.isArray(ctx.deps) ? ctx.deps : [];
          if (!deps.length) return { status: 'na', evidence: 'No declared dependencies parsed.' };
          let exact = 0;
          for (const d of deps) if (d && d.exact === true) exact++;
          const pct = Math.round((exact / deps.length) * 100);
          const ev = exact + ' of ' + deps.length + ' dependencies (' + pct + '%) pinned to an exact version.';
          if (pct >= 80) return { status: 'pass', evidence: ev };
          // Ranged declarations are standard practice when a lockfile fixes resolution -
          // do not penalise the lockfile-covered case.
          const cov = lockfileCoverage(ctx);
          if (cov && cov.present.length && !cov.missing.length) {
            return { status: 'pass', evidence: ev + ' Committed lockfiles cover every detected ecosystem, so the resolved dependency set is fixed despite ranged declarations.' };
          }
          if (pct >= 40) return { status: 'partial', evidence: ev, recommendation: 'Pin the remaining ranged dependencies (npm: save-exact; Python: ==; Maven: avoid version ranges) or rely on a committed lockfile to fix the resolved set.' };
          return { status: 'fail', evidence: ev, recommendation: 'Pin dependencies to exact versions and commit a lockfile. Broad ranges (^, ~, >=, *) silently pull in new upstream releases, the main delivery channel for hijacked packages.' };
        } catch (e) { return { status: 'fail', evidence: 'Pinning ratio could not be computed.', recommendation: 'Pin dependency versions and commit a lockfile.' }; }
      },
    },
    {
      kind: 'criterion', id: 'SUP-C03', category: CAT, weight: 2,
      label: 'GitHub Actions are pinned to immutable commit SHAs (aggregate)',
      reference: 'OpenSSF Scorecard: Pinned-Dependencies / SLSA v1.0 build integrity / ' + CRA_INTEG,
      evaluate(ctx) {
        try {
          const H = ctx && ctx.helpers;
          if (!H || typeof H.find !== 'function') return { status: 'na', evidence: 'Repository tree unavailable.' };
          const wfRe = /\.github\/workflows\/[^\/]+\.ya?ml$/i;
          if (!H.find(/(^|\/)\.github\/workflows\/[^\/]+\.ya?ml$/i).length) return { status: 'na', evidence: 'No GitHub Actions workflows detected.' };
          const hits = typeof H.grep === 'function' ? H.grep(/^\s*-?\s*uses:\s*\S/, { paths: wfRe, max: 400 }) : [];
          let total = 0, sha = 0, tagged = 0, floating = 0;
          const floatEx = [];
          for (const h of hits) {
            const m = /uses:\s*["']?([^\s"'#]+)/.exec(h.text || '');
            if (!m) continue;
            const ref = m[1];
            if (ref.indexOf('./') === 0) continue; // local composite action - pinned by definition
            total++;
            if (ref.indexOf('docker://') === 0) {
              if (/@sha256:[0-9a-f]{64}/i.test(ref)) sha++;
              else if (/:[A-Za-z0-9][\w.-]*$/.test(ref)) tagged++;
              else { floating++; if (floatEx.length < 3) floatEx.push(ref); }
              continue;
            }
            const at = ref.lastIndexOf('@');
            const tail = at >= 0 ? ref.slice(at + 1) : '';
            if (/^[0-9a-f]{40}$/i.test(tail)) sha++;
            else if (/^v?\d+(\.\d+){0,3}/.test(tail)) tagged++;
            else { floating++; if (floatEx.length < 3) floatEx.push(ref); }
          }
          if (!total) return { status: 'na', evidence: 'Workflows present but no external action references found (or workflow files were not downloaded).' };
          if (sha === total) return { status: 'pass', evidence: 'All ' + total + ' action references are pinned to full commit SHAs.' };
          if (!floating) return {
            status: 'partial',
            evidence: sha + ' of ' + total + ' action references SHA-pinned; ' + tagged + ' use mutable version tags.',
            recommendation: 'Pin every uses: reference to a full commit SHA with a trailing version comment. Tags can be re-pointed by a compromised maintainer (cf. the tj-actions/changed-files compromise, CVE-2025-30066).',
          };
          return {
            status: 'fail',
            evidence: floating + ' of ' + total + ' action references float on a branch or have no ref (e.g. ' + floatEx.join(', ') + ').',
            recommendation: 'Never reference actions by @master/@main or without a ref; pin to full commit SHAs so a pushed branch update cannot inject code into your build.',
          };
        } catch (e) { return { status: 'fail', evidence: 'Workflow pinning could not be evaluated.', recommendation: 'Pin GitHub Actions to full commit SHAs.' }; }
      },
    },
    {
      kind: 'criterion', id: 'SUP-C04', category: CAT, weight: 4,
      label: 'No known-vulnerable dependency versions (offline heuristic set)',
      reference: CRA_NOVULN + ' / CWE-1395',
      evaluate(ctx) {
        try {
          const deps = ctx && Array.isArray(ctx.deps) ? ctx.deps : [];
          if (!deps.length) return { status: 'na', evidence: 'No declared dependencies parsed; offline known-CVE heuristics had nothing to assess.' };
          const findings = ctx && Array.isArray(ctx.findings) ? ctx.findings : [];
          const hits = [];
          for (const f of findings) if (f && DEP_VULN_ID_RE.test(String(f.ruleId || ''))) hits.push(f);
          if (!hits.length) return { status: 'pass', evidence: deps.length + ' declared dependencies checked against the offline known-vulnerable set; no matches. (OSV.dev live results, when available, are reported separately.)' };
          let severe = 0;
          for (const f of hits) if (f.severity === 'critical' || f.severity === 'high') severe++;
          const ev = hits.length + ' known-vulnerable dependency version(s) matched offline heuristics' + (severe ? ', including ' + severe + ' critical/high (e.g. ' + hits[0].title + ')' : ' (medium/low only)') + '.';
          const rec = 'Apply the upgrade targets given in the SUP findings, then re-scan. Prioritize critical/high items, which are widely exploited, well-documented CVEs.';
          return severe ? { status: 'fail', evidence: ev, recommendation: rec } : { status: 'partial', evidence: ev, recommendation: rec };
        } catch (e) { return { status: 'fail', evidence: 'Known-vulnerability roll-up could not be computed.', recommendation: 'Review supply-chain findings and upgrade affected dependencies.' }; }
      },
    },
    {
      kind: 'criterion', id: 'SUP-C05', category: CAT, weight: 2,
      label: 'Dependencies declared in standard manifests so CVE monitoring is feasible',
      reference: CRA_IDENT + ' / NTIA SBOM minimum elements (component inventory)',
      evaluate(ctx) {
        try {
          const deps = ctx && Array.isArray(ctx.deps) ? ctx.deps : [];
          if (deps.length) return { status: 'pass', evidence: deps.length + ' dependencies declared across standard manifests, so automated CVE monitoring (OSV, Dependabot) can track them.' };
          const H = ctx && ctx.helpers;
          const tree = ctx && Array.isArray(ctx.tree) ? ctx.tree : [];
          const codeRe = /\.(c|cc|cpp|h|hpp|cs|java|kt|kts|swift|m|mm|go|rs|rb|php|py|js|jsx|ts|tsx|mjs|cjs|scala)$/i;
          let hasCode = false;
          for (const t of tree) {
            if (t && t.path && codeRe.test(t.path) && !VENDORED_RE.test(t.path)) { hasCode = true; break; }
          }
          if (!hasCode && H && typeof H.find === 'function') hasCode = nonVendored(H.find(codeRe)).length > 0;
          if (hasCode) return {
            status: 'partial',
            evidence: 'Source code present but no parseable dependency manifests, so third-party components are vendored, fetched ad hoc, or undeclared, and CVE monitoring cannot see them.',
            recommendation: 'Declare third-party components in a standard manifest (package.json, requirements.txt, go.mod, Cargo.toml, conan/vcpkg for C/C++) or publish an SBOM so vulnerability tooling has an inventory to monitor.',
          };
          return { status: 'na', evidence: 'No source code or dependency manifests detected (documentation/hardware-only repository).' };
        } catch (e) { return { status: 'fail', evidence: 'Manifest feasibility check did not complete.', recommendation: 'Declare dependencies in standard manifests.' }; }
      },
    },
    {
      kind: 'criterion', id: 'SUP-C06', category: CAT, weight: 1,
      label: 'npm registry hygiene (pinned registry / publishConfig against dependency confusion)',
      reference: 'CWE-427 (dependency confusion) / ' + CRA_INTEG,
      evaluate(ctx) {
        try {
          const H = ctx && ctx.helpers;
          if (!H || typeof H.find !== 'function') return { status: 'na', evidence: 'Repository tree unavailable.' };
          const pkgs = nonVendored(H.find(/(^|\/)package\.json$/i));
          if (!pkgs.length) return { status: 'na', evidence: 'No package.json detected; not an npm project.' };
          const npmrcPaths = nonVendored(H.find(/(^|\/)\.npmrc$/i));
          let registrySet = false, npmrcReadable = false;
          for (const p of npmrcPaths) {
            const c = typeof H.read === 'function' ? H.read(p) : null;
            if (c === null) continue;
            npmrcReadable = true;
            if (/(^|\n)\s*(@[\w.-]+:)?registry\s*=\s*https:\/\//i.test(c)) registrySet = true;
          }
          const publishCfg = typeof H.anyContent === 'function' && H.anyContent(/"publishConfig"\s*:/, /(^|\/)package\.json$/i);
          if (registrySet || publishCfg) {
            return { status: 'pass', evidence: registrySet ? '.npmrc pins the package registry over HTTPS' + (publishCfg ? ' and package.json sets publishConfig.' : '.') : 'package.json sets publishConfig, fixing the publish registry.' };
          }
          if (npmrcReadable || npmrcPaths.length) return {
            status: 'partial',
            evidence: '.npmrc present but it does not pin a registry, and no publishConfig found.',
            recommendation: 'Add an explicit registry= (and @scope:registry=) line to .npmrc and a publishConfig block to package.json so internal package names cannot be hijacked by a public look-alike (dependency confusion).',
          };
          // Absence is only a hardening gap: most public-registry projects have neither,
          // and an offline scan cannot tell whether internal package names are in play.
          return {
            status: 'partial',
            evidence: 'No .npmrc registry pin and no publishConfig in package.json (nothing indicates a private-registry setup, but registry resolution is unpinned).',
            recommendation: 'Commit an .npmrc that pins registry= (and scoped registries) over HTTPS, and set publishConfig in package.json. This is the primary defense against dependency-confusion attacks on internal package names.',
          };
        } catch (e) { return { status: 'fail', evidence: 'npm registry hygiene check did not complete.', recommendation: 'Pin the npm registry in .npmrc.' }; }
      },
    },
    {
      kind: 'criterion', id: 'SUP-C07', category: CAT, weight: 2,
      label: 'CI installs JavaScript dependencies reproducibly from the lockfile',
      reference: 'NIST SSDF PW.4 / SLSA v1.0 (hermetic, reproducible builds) / ' + CRA_INTEG,
      evaluate(ctx) {
        try {
          const H = ctx && ctx.helpers;
          if (!H || typeof H.find !== 'function' || typeof H.grep !== 'function') return { status: 'na', evidence: 'Repository tree unavailable.' };
          const wfRe = /\.github\/workflows\/[^\/]+\.ya?ml$/i;
          if (!H.find(/(^|\/)\.github\/workflows\/[^\/]+\.ya?ml$/i).length) return { status: 'na', evidence: 'No CI workflows detected.' };
          const lines = H.grep(/\b(npm|yarn|pnpm)\s+(ci\b|install\b|i\b|add\b)/, { paths: wfRe, max: 100 });
          if (!lines.length) return { status: 'na', evidence: 'CI present but does not install JavaScript dependencies.' };
          const berry = nonVendored(H.find(/(^|\/)\.yarnrc\.yml$/i)).length > 0; // Yarn 2+ defaults to --immutable in CI
          let good = 0, bad = 0;
          const badEx = [];
          for (const l of lines) {
            const t = String(l.text || '');
            if (t.trim().charAt(0) === '#') continue; // commented-out step
            if (/\s(-g|--global)\b/.test(t)) continue; // global tool install, not project deps
            const bypass = /--no-frozen-lockfile|--no-immutable/.test(t);
            if (!bypass && (/\bnpm\s+ci\b/.test(t) || /--frozen-lockfile|--immutable/.test(t) ||
                /\bpnpm\s+(install|i)\b/.test(t) || // pnpm enforces the lockfile by default in CI
                (berry && /\byarn\s+(install|i)\b/.test(t)))) good++;
            else { bad++; if (badEx.length < 2) badEx.push(t.trim().slice(0, 90)); }
          }
          if (!good && !bad) return { status: 'na', evidence: 'Only global tool installs found in CI.' };
          if (!bad) return { status: 'pass', evidence: 'CI installs dependencies with lockfile-enforcing commands (npm ci / --frozen-lockfile / --immutable).' };
          if (good) return {
            status: 'partial',
            evidence: bad + ' CI install step(s) bypass the lockfile (e.g. "' + badEx.join('", "') + '") while ' + good + ' enforce it.',
            recommendation: 'Replace npm install / bare yarn install in CI with npm ci or --frozen-lockfile/--immutable so builds use exactly the audited dependency set.',
          };
          return {
            status: 'fail',
            evidence: 'All ' + bad + ' CI install step(s) resolve dependencies without enforcing the lockfile (e.g. "' + badEx.join('", "') + '").',
            recommendation: 'Use npm ci (or yarn --immutable / pnpm --frozen-lockfile) in CI. Otherwise the lockfile is decorative and each build can pull different, unvetted versions.',
          };
        } catch (e) { return { status: 'fail', evidence: 'CI install-command check did not complete.', recommendation: 'Use lockfile-enforcing install commands in CI.' }; }
      },
    },
  ];
})(globalThis);
