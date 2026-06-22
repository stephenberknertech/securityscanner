/* Berkner Tech Security Scanner - SBOM generation (CycloneDX 1.5 and SPDX 2.3, browser + Node) */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  const TOOL = 'Berkner Tech Security Scanner';
  const TOOL_VERSION = '1.2.0';

  function uuid() {
    try { if (g.crypto && typeof g.crypto.randomUUID === 'function') return g.crypto.randomUUID(); } catch (e) { /* fall through */ }
    // RFC 4122-ish fallback without Math.random dependency on a single source
    let s = '';
    const hex = '0123456789abcdef';
    let seed = (Date.now ? Date.now() : 0) >>> 0;
    for (let i = 0; i < 32; i++) {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      s += hex[(seed >> 8) & 0xf];
      if (i === 7 || i === 11 || i === 15 || i === 19) s += '-';
    }
    return s.slice(0, 8) + '-' + s.slice(9, 13) + '-4' + s.slice(15, 18) + '-8' + s.slice(20, 23) + '-' + s.slice(24);
  }

  function enc(s) { return encodeURIComponent(String(s)); }

  // Package URL (purl) per ecosystem
  function purl(dep) {
    const v = dep.version ? '@' + enc(dep.version) : '';
    const name = dep.name || '';
    switch (dep.ecosystem) {
      case 'npm': return 'pkg:npm/' + name.replace(/^@/, '%40') + v;
      case 'PyPI': return 'pkg:pypi/' + name.toLowerCase().replace(/_/g, '-') + v;
      case 'Go': return 'pkg:golang/' + name + v;
      case 'crates.io': return 'pkg:cargo/' + name + v;
      case 'Maven': {
        const parts = name.split(':');
        return parts.length === 2 ? 'pkg:maven/' + parts[0] + '/' + parts[1] + v : 'pkg:maven/' + name + v;
      }
      case 'Packagist': return 'pkg:composer/' + name + v;
      case 'RubyGems': return 'pkg:gem/' + name + v;
      case 'NuGet': return 'pkg:nuget/' + name + v;
      case 'Pub': return 'pkg:pub/' + name + v;
      default: return 'pkg:generic/' + enc(name) + v;
    }
  }

  function spdxId(name, i) {
    return 'SPDXRef-Package-' + String(name).replace(/[^A-Za-z0-9.\-]/g, '-') + '-' + i;
  }

  function rootName(repo) { return (repo && (repo.name || repo.fullName)) || 'repository'; }

  BT.sbom = {
    TOOL, TOOL_VERSION, purl,

    // CycloneDX 1.5 JSON. opts: { timestamp, includeVulns }
    cycloneDX(repo, deps, osv, opts) {
      opts = opts || {};
      deps = deps || [];
      const timestamp = opts.timestamp || new Date().toISOString();
      const rootRef = 'root-component';
      const refOf = (d, i) => 'comp-' + i;

      const components = deps.map((d, i) => {
        const c = {
          'bom-ref': refOf(d, i),
          type: 'library',
          name: d.name,
          purl: purl(d),
        };
        if (d.version) c.version = d.version;
        c.properties = [
          { name: 'berkner:ecosystem', value: d.ecosystem || 'unknown' },
          { name: 'berkner:manifest', value: d.file || 'unknown' },
          { name: 'berkner:versionPinned', value: String(!!d.exact) },
        ];
        return c;
      });

      const bom = {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        serialNumber: 'urn:uuid:' + uuid(),
        version: 1,
        metadata: {
          timestamp,
          tools: [{ vendor: 'Berkner Tech', name: TOOL, version: TOOL_VERSION }],
          component: {
            'bom-ref': rootRef,
            type: 'application',
            name: rootName(repo),
            version: (repo && repo.branch) || 'unspecified',
          },
        },
        components,
      };
      if (repo && repo.htmlUrl) {
        bom.metadata.component.externalReferences = [{ type: 'vcs', url: repo.htmlUrl }];
      }

      // dependency graph: root depends on every component (flat; transitive data not available statically)
      bom.dependencies = [{ ref: rootRef, dependsOn: components.map(c => c['bom-ref']) }];

      if (opts.includeVulns !== false && osv && osv.results && osv.results.length) {
        const byKey = {};
        deps.forEach((d, i) => { byKey[(d.ecosystem || '') + ':' + (d.name || '').toLowerCase()] = refOf(d, i); });
        const vulns = [];
        for (const r of osv.results) {
          const ref = byKey[(r.dep.ecosystem || '') + ':' + (r.dep.name || '').toLowerCase()];
          for (const v of r.vulns) {
            const entry = {
              id: v.cve || v.id,
              source: { name: 'OSV', url: 'https://osv.dev/vulnerability/' + (v.id || '') },
            };
            if (v.cvssVector) {
              entry.ratings = [{ source: { name: 'OSV' }, method: 'CVSSv3', vector: v.cvssVector, severity: v.severity }];
              if (typeof v.score === 'number') entry.ratings[0].score = v.score;
            } else if (typeof v.score === 'number') {
              entry.ratings = [{ source: { name: 'OSV' }, score: v.score, severity: v.severity, method: 'other' }];
            }
            if (Array.isArray(v.cwes) && v.cwes.length) {
              entry.cwes = v.cwes.map(c => parseInt(String(c).replace(/\D/g, ''), 10)).filter(n => !isNaN(n));
            }
            if (v.summary) entry.description = v.summary;
            if (ref) entry.affects = [{ ref }];
            vulns.push(entry);
          }
        }
        if (vulns.length) bom.vulnerabilities = vulns;
      }
      return bom;
    },

    // SPDX 2.3 JSON. opts: { timestamp }
    spdx(repo, deps, opts) {
      opts = opts || {};
      deps = deps || [];
      const created = opts.timestamp || new Date().toISOString();
      const name = rootName(repo);
      const rootPkgId = 'SPDXRef-Package-root';

      const packages = [{
        SPDXID: rootPkgId,
        name,
        versionInfo: (repo && repo.branch) || 'NOASSERTION',
        downloadLocation: (repo && repo.htmlUrl) || 'NOASSERTION',
        filesAnalyzed: false,
        licenseConcluded: 'NOASSERTION',
        licenseDeclared: (repo && repo.license) || 'NOASSERTION',
        copyrightText: 'NOASSERTION',
      }];
      const relationships = [];

      deps.forEach((d, i) => {
        const id = spdxId(d.name, i);
        packages.push({
          SPDXID: id,
          name: d.name,
          versionInfo: d.version || 'NOASSERTION',
          downloadLocation: 'NOASSERTION',
          filesAnalyzed: false,
          licenseConcluded: 'NOASSERTION',
          licenseDeclared: 'NOASSERTION',
          copyrightText: 'NOASSERTION',
          supplier: 'NOASSERTION',
          externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: purl(d) }],
        });
        relationships.push({ spdxElementId: rootPkgId, relatedSpdxElement: id, relationshipType: 'DEPENDS_ON' });
      });

      return {
        spdxVersion: 'SPDX-2.3',
        dataLicense: 'CC0-1.0',
        SPDXID: 'SPDXRef-DOCUMENT',
        name: name + '-sbom',
        documentNamespace: 'https://berkner.tech/sbom/' + enc(name) + '-' + uuid(),
        creationInfo: {
          created,
          creators: ['Tool: ' + TOOL.replace(/\s+/g, '-') + '-' + TOOL_VERSION, 'Organization: Berkner Tech'],
        },
        documentDescribes: [rootPkgId],
        packages,
        relationships: [{ spdxElementId: 'SPDXRef-DOCUMENT', relatedSpdxElement: rootPkgId, relationshipType: 'DESCRIBES' }].concat(relationships),
      };
    },
  };
})(globalThis);
