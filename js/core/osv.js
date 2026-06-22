/* Berkner Tech Security Scanner - dependency parsing + OSV.dev known-CVE lookup (free, no key) */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});

  const MAX_DEPS = 300;
  const MAX_VULN_DETAILS = 60;
  const DETAIL_CONCURRENCY = 6;

  // --- version range -> floor version ("^1.2.3" => "1.2.3", ">=2,<3" => "2", "1.x" => "1.0") ---
  function floorVersion(range) {
    if (!range || typeof range !== 'string') return null;
    let r = range.trim();
    if (/^(\*|latest|x)$/i.test(r)) return null;
    if (/^(workspace:|file:|link:|portal:|git|http|github:)/i.test(r)) return null;
    r = r.split('||')[0].trim();
    const m = r.match(/\d+(\.\d+)*([.-][A-Za-z0-9.]+)?/);
    if (!m) return null;
    return m[0].replace(/\.[xX*]/g, '.0');
  }

  function dep(ecosystem, name, version, file, exact) {
    return { ecosystem, name, version: version || null, file, exact: !!exact };
  }

  const PARSERS = [
    {
      match: /(^|\/)package\.json$/i,
      parse(content, path, out) {
        let pkg; try { pkg = JSON.parse(content); } catch (e) { return; }
        for (const key of ['dependencies', 'devDependencies']) {
          const deps = pkg[key] || {};
          for (const [name, range] of Object.entries(deps)) {
            if (typeof range !== 'string') continue;
            const exact = /^\d+(\.\d+)*$/.test(range.trim());
            out.push(dep('npm', name, floorVersion(range), path, exact));
          }
        }
      },
    },
    {
      match: /(^|\/)package-lock\.json$/i,
      parse(content, path, out) {
        let lock; try { lock = JSON.parse(content); } catch (e) { return; }
        const packages = lock.packages || {};
        for (const [key, info] of Object.entries(packages)) {
          if (!key || !info || !info.version) continue;
          const name = key.replace(/^.*node_modules\//, '');
          if (!name || name === key && key !== '' && !key.startsWith('node_modules')) continue;
          if (!name || /^[./]/.test(name)) continue;
          out.push(dep('npm', name, info.version, path, true));
        }
        if (!Object.keys(packages).length && lock.dependencies) {
          for (const [name, info] of Object.entries(lock.dependencies)) {
            if (info && info.version) out.push(dep('npm', name, info.version, path, true));
          }
        }
      },
    },
    {
      match: /(^|\/)yarn\.lock$/i,
      parse(content, path, out) {
        const re = /^"?([@A-Za-z0-9][^@\s",]*)@[^\n]*:\n(?:[^\n]*\n)*?\s+version[: ]+"?([^"\n]+)"?/gm;
        let m, n = 0;
        while ((m = re.exec(content)) && n++ < 2000) out.push(dep('npm', m[1], m[2].trim(), path, true));
      },
    },
    {
      match: /(^|\/)requirements[^/]*\.txt$/i,
      parse(content, path, out) {
        for (const raw of content.split('\n')) {
          const line = raw.trim();
          if (!line || line.startsWith('#') || line.startsWith('-')) continue;
          const m = line.match(/^([A-Za-z0-9_.-]+)\s*(\[[^\]]*\])?\s*(==|>=|~=|>|<=)?\s*([0-9][A-Za-z0-9_.*-]*)?/);
          if (m && m[1]) out.push(dep('PyPI', m[1].toLowerCase(), m[4] ? floorVersion(m[4]) : null, path, m[3] === '=='));
        }
      },
    },
    {
      match: /(^|\/)pyproject\.toml$/i,
      parse(content, path, out) {
        // [project] dependencies = ["pkg>=1.2", ...]
        const arr = content.match(/dependencies\s*=\s*\[([\s\S]*?)\]/);
        if (arr) {
          const strs = arr[1].match(/["']([^"']+)["']/g) || [];
          for (const s of strs) {
            const m = s.slice(1, -1).match(/^([A-Za-z0-9_.-]+)\s*(\[[^\]]*\])?\s*(==|>=|~=)?\s*([0-9][A-Za-z0-9_.*-]*)?/);
            if (m && m[1]) out.push(dep('PyPI', m[1].toLowerCase(), m[4] ? floorVersion(m[4]) : null, path, m[3] === '=='));
          }
        }
        // [tool.poetry.dependencies] pkg = "^1.2"
        const poetry = content.match(/\[tool\.poetry\.dependencies\]([\s\S]*?)(\n\[|$)/);
        if (poetry) {
          const re = /^([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/gm;
          let m;
          while ((m = re.exec(poetry[1]))) {
            if (m[1].toLowerCase() === 'python') continue;
            out.push(dep('PyPI', m[1].toLowerCase(), floorVersion(m[2]), path, /^\d/.test(m[2].trim())));
          }
        }
      },
    },
    {
      match: /(^|\/)go\.mod$/i,
      parse(content, path, out) {
        const re = /^\s*([A-Za-z0-9._\/-]+\.[A-Za-z]{2,}[A-Za-z0-9._\/-]*)\s+v([0-9][A-Za-z0-9.+-]*)/gm;
        let m, n = 0;
        while ((m = re.exec(content)) && n++ < 500) {
          if (/^(module|go|toolchain)\b/.test(m[0].trim())) continue;
          out.push(dep('Go', m[1], m[2], path, true));
        }
      },
    },
    {
      match: /(^|\/)Cargo\.toml$/i,
      parse(content, path, out) {
        const sect = content.match(/\[(?:dev-|build-)?dependencies\]([\s\S]*?)(\n\[|$)/g) || [];
        for (const block of sect) {
          const re = /^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")/gm;
          let m;
          while ((m = re.exec(block))) out.push(dep('crates.io', m[1], floorVersion(m[2] || m[3]), path, false));
        }
      },
    },
    {
      match: /(^|\/)Cargo\.lock$/i,
      parse(content, path, out) {
        const re = /\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/g;
        let m, n = 0;
        while ((m = re.exec(content)) && n++ < 1000) out.push(dep('crates.io', m[1], m[2], path, true));
      },
    },
    {
      match: /(^|\/)pom\.xml$/i,
      parse(content, path, out) {
        const re = /<dependency>\s*<groupId>([^<$]+)<\/groupId>\s*<artifactId>([^<$]+)<\/artifactId>\s*(?:<version>([^<$]+)<\/version>)?/g;
        let m, n = 0;
        while ((m = re.exec(content)) && n++ < 300) {
          out.push(dep('Maven', m[1].trim() + ':' + m[2].trim(), m[3] ? floorVersion(m[3]) : null, path, !!m[3]));
        }
      },
    },
    {
      match: /(^|\/)build\.gradle(\.kts)?$/i,
      parse(content, path, out) {
        const re = /(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation)\s*[( ]\s*["']([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([A-Za-z0-9._+-]+)["']/g;
        let m, n = 0;
        while ((m = re.exec(content)) && n++ < 300) {
          if (m[3].includes('$')) continue;
          out.push(dep('Maven', m[1] + ':' + m[2], floorVersion(m[3]), path, true));
        }
      },
    },
    {
      match: /(^|\/)composer\.json$/i,
      parse(content, path, out) {
        let pkg; try { pkg = JSON.parse(content); } catch (e) { return; }
        for (const key of ['require', 'require-dev']) {
          for (const [name, range] of Object.entries(pkg[key] || {})) {
            if (typeof range !== 'string' || !name.includes('/')) continue;
            out.push(dep('Packagist', name, floorVersion(range), path, /^\d+(\.\d+)*$/.test(range.trim())));
          }
        }
      },
    },
    {
      match: /(^|\/)Gemfile\.lock$/i,
      parse(content, path, out) {
        const re = /^\s{4}([A-Za-z0-9_-]+)\s\(([0-9][A-Za-z0-9.]*)\)/gm;
        let m, n = 0;
        while ((m = re.exec(content)) && n++ < 500) out.push(dep('RubyGems', m[1], m[2], path, true));
      },
    },
    {
      match: /(^|\/)Gemfile$/i,
      parse(content, path, out) {
        const re = /^\s*gem\s+["']([A-Za-z0-9_-]+)["']\s*(?:,\s*["']([^"']+)["'])?/gm;
        let m;
        while ((m = re.exec(content))) out.push(dep('RubyGems', m[1], m[2] ? floorVersion(m[2]) : null, path, false));
      },
    },
    {
      match: /\.csproj$/i,
      parse(content, path, out) {
        const re = /<PackageReference\s+Include="([^"]+)"\s+Version="([^"$]+)"/g;
        let m;
        while ((m = re.exec(content))) out.push(dep('NuGet', m[1], floorVersion(m[2]), path, true));
      },
    },
    {
      match: /(^|\/)pubspec\.ya?ml$/i,
      parse(content, path, out) {
        const sect = content.match(/^dependencies:\s*\n([\s\S]*?)(\n\w|$)/m);
        if (!sect) return;
        const re = /^\s{2}([A-Za-z0-9_]+):\s*["']?\^?([0-9][A-Za-z0-9.+-]*)/gm;
        let m;
        while ((m = re.exec(sect[1]))) out.push(dep('Pub', m[1], m[2], path, false));
      },
    },
  ];

  function parseDependencies(files) {
    const out = [];
    const fileMap = files instanceof Map ? files : new Map(Object.entries(files || {}));
    for (const [path, f] of fileMap) {
      const content = typeof f === 'string' ? f : (f && f.content) || '';
      if (!content) continue;
      for (const p of PARSERS) {
        if (p.match.test(path)) {
          try { p.parse(content, path, out); } catch (e) { /* tolerate malformed manifests */ }
        }
      }
    }
    // dedupe: prefer exact (lockfile) versions
    const byKey = new Map();
    for (const d of out) {
      if (!d.name) continue;
      const k = d.ecosystem + ':' + d.name.toLowerCase();
      const prev = byKey.get(k);
      if (!prev || (d.exact && !prev.exact) || (!prev.version && d.version)) byKey.set(k, d);
    }
    return Array.from(byKey.values()).slice(0, MAX_DEPS);
  }

  // --- minimal CVSS v3.x base score from vector string ---
  function cvssScore(vector) {
    if (!vector || !/^CVSS:3/.test(vector)) return null;
    const p = {};
    for (const part of vector.split('/').slice(1)) {
      const [k, v] = part.split(':');
      p[k] = v;
    }
    const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[p.AV];
    const AC = { L: 0.77, H: 0.44 }[p.AC];
    const UI = { N: 0.85, R: 0.62 }[p.UI];
    const scopeChanged = p.S === 'C';
    const PR = (scopeChanged ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 })[p.PR];
    const cia = { H: 0.56, L: 0.22, N: 0 };
    const C = cia[p.C], I = cia[p.I], A = cia[p.A];
    if ([AV, AC, UI, PR, C, I, A].some(x => x === undefined)) return null;
    const iss = 1 - (1 - C) * (1 - I) * (1 - A);
    const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
    const expl = 8.22 * AV * AC * PR * UI;
    if (impact <= 0) return 0;
    const raw = scopeChanged ? Math.min(1.08 * (impact + expl), 10) : Math.min(impact + expl, 10);
    return Math.ceil(raw * 10 - 1e-9) / 10;
  }

  function severityFromScore(score) {
    if (score === null || score === undefined) return 'medium';
    if (score >= 9) return 'critical';
    if (score >= 7) return 'high';
    if (score >= 4) return 'medium';
    return 'low';
  }

  function extractFixed(vuln, ecosystem, name) {
    try {
      for (const aff of vuln.affected || []) {
        if (!aff.package || aff.package.name.toLowerCase() !== name.toLowerCase()) continue;
        for (const range of aff.ranges || []) {
          for (const ev of range.events || []) if (ev.fixed) return ev.fixed;
        }
      }
    } catch (e) { /* tolerate */ }
    return null;
  }

  BT.osv = {
    parseDependencies,
    cvssScore,
    async query(deps, onProgress) {
      const progress = onProgress || function () {};
      const queryable = (deps || []).filter(d => d.version);
      if (!queryable.length) return { available: true, results: [], queried: 0, vulnerable: 0 };

      progress('osv', 0, 'Checking ' + queryable.length + ' dependencies against OSV.dev...');
      const res = await fetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ queries: queryable.map(d => ({ package: { ecosystem: d.ecosystem, name: d.name }, version: d.version })) }),
      });
      if (!res.ok) throw new Error('OSV.dev query failed (HTTP ' + res.status + ')');
      const batch = await res.json();

      const hits = [];
      (batch.results || []).forEach((r, i) => {
        if (r && r.vulns && r.vulns.length) hits.push({ dep: queryable[i], vulnIds: r.vulns.map(v => v.id) });
      });

      // fetch details for a capped set of vulns
      const wanted = [];
      const seen = new Set();
      for (const h of hits) {
        for (const id of h.vulnIds) {
          if (!seen.has(id) && wanted.length < MAX_VULN_DETAILS) { seen.add(id); wanted.push(id); }
        }
      }
      const details = new Map();
      let done = 0;
      const queue = wanted.slice();
      async function worker() {
        while (queue.length) {
          const id = queue.shift();
          try {
            const r = await fetch('https://api.osv.dev/v1/vulns/' + encodeURIComponent(id));
            if (r.ok) details.set(id, await r.json());
          } catch (e) { /* skip */ }
          done++;
          progress('osv', done / Math.max(1, wanted.length), 'Fetching advisory details... ' + done + '/' + wanted.length);
        }
      }
      await Promise.all(Array.from({ length: DETAIL_CONCURRENCY }, worker));

      const results = hits.map(h => ({
        dep: h.dep,
        vulns: h.vulnIds.map(id => {
          const v = details.get(id);
          if (!v) return { id, aliases: [], summary: null, score: null, severity: 'medium', fixed: null };
          let score = null;
          for (const s of v.severity || []) {
            const sc = cvssScore(s.score);
            if (sc !== null && (score === null || sc > score)) score = sc;
          }
          if (score === null && v.database_specific && v.database_specific.severity) {
            score = { CRITICAL: 9.5, HIGH: 8, MODERATE: 5, MEDIUM: 5, LOW: 2 }[String(v.database_specific.severity).toUpperCase()] || null;
          }
          const cve = (v.aliases || []).find(a => a.startsWith('CVE-'));
          let cwes = [];
          if (v.database_specific && Array.isArray(v.database_specific.cwe_ids)) cwes = v.database_specific.cwe_ids.slice();
          for (const aff of v.affected || []) {
            const ds = aff.database_specific;
            if (ds && Array.isArray(ds.cwe_ids)) for (const c of ds.cwe_ids) if (cwes.indexOf(c) === -1) cwes.push(c);
          }
          const refs = (v.references || []).map(r => r.url).filter(Boolean);
          const cvssVector = (v.severity || []).map(s => s.score).find(x => /^CVSS:3/.test(x)) || null;
          return {
            id, aliases: v.aliases || [], cve: cve || null,
            summary: v.summary || (v.details ? String(v.details).slice(0, 200) : null),
            details: v.details ? String(v.details).slice(0, 1200) : null,
            score, severity: severityFromScore(score), cvssVector,
            cwes, references: refs.slice(0, 8),
            published: v.published || null,
            fixed: extractFixed(v, h.dep.ecosystem, h.dep.name),
          };
        }),
      }));

      return { available: true, results, queried: queryable.length, vulnerable: results.length };
    },

    toFindings(osvData) {
      if (!osvData || !osvData.results) return [];
      const findings = [];
      for (const r of osvData.results) {
        const worst = r.vulns.reduce((w, v) => {
          const order = ['low', 'medium', 'high', 'critical'];
          return order.indexOf(v.severity) > order.indexOf(w) ? v.severity : w;
        }, 'low');
        const cves = r.vulns.map(v => v.cve || v.id).filter(Boolean).slice(0, 6);
        const fixed = r.vulns.map(v => v.fixed).filter(Boolean).sort().pop();
        findings.push({
          ruleId: 'OSV-LIVE', title: r.dep.name + ' ' + r.dep.version + ' has ' + r.vulns.length + ' known ' + (r.vulns.length === 1 ? 'vulnerability' : 'vulnerabilities') + ' (' + cves.join(', ') + ')',
          severity: worst, category: 'supply-chain', cwe: 'CWE-1395',
          compliance: ['CRA (EU) 2024/2847 Annex I Part I(2)(a): delivered without known exploitable vulnerabilities'],
          file: r.dep.file, line: null,
          excerpt: r.vulns.filter(v => v.summary).slice(0, 2).map(v => v.summary).join(' | ').slice(0, 240) || null,
          remediation: fixed ? 'Upgrade ' + r.dep.name + ' to ' + fixed + ' or later.' : 'Upgrade ' + r.dep.name + ' to the latest patched release.',
          suppressedCount: 0,
        });
      }
      return findings;
    },
  };
})(globalThis);
