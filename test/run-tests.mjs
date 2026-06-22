/* Integration test: run the full engine over test/fixtures and assert per-domain coverage.
   Usage: node test/run-tests.mjs */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve, relative, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const fixDir = join(here, 'fixtures');

// load core + all packs (same order as index.html)
const MODULES = [
  'js/core/scoring.js', 'js/core/engine.js', 'js/core/profiler.js', 'js/core/repo.js', 'js/core/osv.js', 'js/core/sbom.js', 'js/core/repro.js',
  'js/rules/secrets.js', 'js/rules/vulnmgmt.js', 'js/rules/crypto-fips.js', 'js/rules/code-patterns.js',
  'js/rules/embedded-hardware.js', 'js/rules/cloud-iac.js', 'js/rules/mobile.js',
  'js/rules/compliance-cra.js', 'js/rules/compliance-red.js', 'js/rules/compliance-dataact.js', 'js/rules/supply-chain.js',
  'js/rules/compliance-gdpr.js', 'js/rules/compliance-nis2.js', 'js/rules/compliance-dora.js', 'js/rules/code-misra.js',
];
for (const m of MODULES) await import(pathToFileURL(resolve(root, m)).href);
const BT = globalThis.BTScan;

// build ctx inputs from fixtures dir
function walk(dir, base, tree, files) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, base, tree, files);
    else {
      const rel = relative(base, full).split('\\').join('/');
      tree.push({ path: rel, size: st.size, type: 'blob' });
      files.set(rel, { path: rel, content: readFileSync(full, 'utf8') });
    }
  }
}
const tree = [], files = new Map();
walk(fixDir, fixDir, tree, files);

const repo = { owner: 'berkner', name: 'fixture', fullName: 'berkner/fixture', branch: 'main', description: 'fixture' };
const profilesInfo = BT.profiler.detect({ tree, files, repo });
const deps = BT.osv.parseDependencies(files);

const results = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null });

// ---------- assertions ----------
let failures = 0;
const ok = (cond, msg) => {
  if (cond) console.log('  PASS  ' + msg);
  else { failures++; console.log('  FAIL  ' + msg); }
};

console.log('\n--- profiles ---');
console.log('Detected: ' + results.profiles.join(', '));
for (const p of ['embedded', 'hardware', 'radio', 'android', 'ios', 'cloud', 'containers', 'backend', 'connected-product', 'native']) {
  ok(results.profiles.includes(p), 'profile detected: ' + p);
}

console.log('\n--- engine health ---');
ok(results.errors.length === 0, 'no rule errors' + (results.errors.length ? ' - ' + JSON.stringify(results.errors) : ''));

// cross-pack rule id uniqueness
const ids = new Set();
let dup = null;
for (const r of BT.engine.listAllRules()) {
  if (ids.has(r.id)) dup = r.id;
  ids.add(r.id);
}
ok(!dup, 'rule ids unique across packs' + (dup ? ' (duplicate: ' + dup + ')' : '') + ' - ' + ids.size + ' rules total');

console.log('\n--- category coverage (findings) ---');
const byCat = {};
for (const f of results.findings) (byCat[f.category] = byCat[f.category] || []).push(f);
const expectFindings = { secrets: 3, code: 4, crypto: 2, embedded: 3, cloud: 5, mobile: 3, 'supply-chain': 2, gdpr: 1, misra: 4 };
for (const [cat, min] of Object.entries(expectFindings)) {
  const n = (byCat[cat] || []).length;
  ok(n >= min, cat + ': ' + n + ' findings (expected >= ' + min + ')');
}

console.log('\n--- criteria coverage ---');
const critByCat = {};
for (const c of results.criteria) (critByCat[c.category] = critByCat[c.category] || []).push(c);
const expectCriteria = { vulnmgmt: 6, cra: 10, red: 5, 'data-act': 5, crypto: 3, embedded: 5, secrets: 2, gdpr: 10, nis2: 10, dora: 10, misra: 3 };
for (const [cat, min] of Object.entries(expectCriteria)) {
  const n = (critByCat[cat] || []).length;
  ok(n >= min, cat + ': ' + n + ' criteria evaluated (expected >= ' + min + ')');
}

console.log('\n--- planted-issue spot checks ---');
const findsIn = path => results.findings.filter(f => f.file === path);
for (const p of ['src/app.py', 'src/main.c', 'web/app.js', 'Dockerfile', 'infra/main.tf', 'k8s/deploy.yaml',
  'android/AndroidManifest.xml', 'ios/Info.plist', 'firmware/main.ino', '.env']) {
  ok(findsIn(p).length >= 1, 'findings reference ' + p + ' (' + findsIn(p).length + ')');
}
ok(results.findings.some(f => /AKIA/.test(f.title) || f.ruleId === 'SEC-001'), 'AWS key detected');
ok(results.findings.some(f => f.ruleId === 'SEC-018'), '.env commit detected');
ok(deps.length >= 4, 'dependencies parsed from package.json (' + deps.length + ')');
ok(results.findings.some(f => f.category === 'supply-chain' && /lodash|jquery|express|minimist/i.test(f.title)), 'offline known-vulnerable dependency flagged');

console.log('\n--- scoring sanity ---');
ok(typeof results.overall.score === 'number' && results.overall.score >= 0 && results.overall.score <= 100, 'overall score in range: ' + results.overall.score);
ok(!!results.overall.grade, 'grade assigned: ' + results.overall.grade);
ok(!!results.overall.risk, 'risk level assigned: ' + results.overall.risk);
ok(results.overall.score < 70, 'deliberately vulnerable fixture scores poorly (' + results.overall.score + ' < 70)');
const applicable = results.categories.filter(c => c.applicable);
ok(applicable.length === results.categories.length, 'all ' + results.categories.length + ' categories applicable for the multi-domain fixture (' + applicable.length + '/' + results.categories.length + ')');
for (const c of applicable) {
  if (!(typeof c.score === 'number' && c.score >= 0 && c.score <= 100)) { failures++; console.log('  FAIL  category score out of range: ' + c.id + ' = ' + c.score); }
}
try { JSON.stringify(results); ok(true, 'results JSON-serializable'); }
catch (e) { ok(false, 'results JSON-serializable: ' + e.message); }

console.log('\n--- rubric summary ---');
for (const c of results.categories) {
  const counts = c.counts;
  console.log('  ' + (c.applicable ? String(c.score).padStart(3) : ' - ') + '  ' + (c.grade || '  ') + '  ' + c.label +
    '  [' + counts.critical + 'c/' + counts.high + 'h/' + counts.medium + 'm/' + counts.low + 'l/' + counts.info + 'i]');
}
console.log('\nOverall: ' + results.overall.score + ' (' + results.overall.grade + ') - risk ' + results.overall.risk);
console.log('Findings: ' + results.findings.length + ' , Criteria: ' + results.criteria.length + ' , Rules: ' + ids.size);

// ---------- provider URL parsing ----------
console.log('\n--- provider URL parsing ---');
const P = u => BT.repo.parseRepoUrl(u);
const parseCases = [
  ['https://github.com/expressjs/cors', { provider: 'github', owner: 'expressjs', repo: 'cors' }],
  ['github.com/owner/repo.git', { provider: 'github', owner: 'owner', repo: 'repo' }],
  ['git@github.com:owner/repo.git', { provider: 'github', owner: 'owner', repo: 'repo' }],
  ['owner/repo', { provider: 'github', owner: 'owner', repo: 'repo' }],
  ['https://github.com/o/r/tree/dev/src/lib', { provider: 'github', branch: 'dev', subdir: 'src/lib' }],
  ['https://gitlab.com/gitlab-org/release-cli', { provider: 'gitlab', projectPath: 'gitlab-org/release-cli' }],
  ['https://gitlab.com/group/sub/project/-/tree/main/docs', { provider: 'gitlab', projectPath: 'group/sub/project', branch: 'main', subdir: 'docs' }],
  ['https://gitlab.example.io/team/app', { provider: 'gitlab', projectPath: 'team/app' }],
  ['https://bitbucket.org/atlassian/python-bitbucket', { provider: 'bitbucket', workspace: 'atlassian', repo: 'python-bitbucket' }],
  ['https://bitbucket.org/ws/repo/src/main/sub/dir', { provider: 'bitbucket', branch: 'main', subdir: 'sub/dir' }],
  ['https://dev.azure.com/myorg/MyProject/_git/MyRepo', { provider: 'azure', org: 'myorg', project: 'MyProject', repo: 'MyRepo' }],
  ['https://dev.azure.com/o/p/_git/r?version=GBdevelop', { provider: 'azure', branch: 'develop' }],
  ['https://myorg.visualstudio.com/Proj/_git/Repo', { provider: 'azure', org: 'myorg', project: 'Proj', repo: 'Repo' }],
  ['https://codeberg.org/forgejo/forgejo', { provider: 'gitea', owner: 'forgejo', repo: 'forgejo' }],
  ['https://codeberg.org/o/r/src/branch/main/sub', { provider: 'gitea', branch: 'main', subdir: 'sub' }],
  ['https://git.mycompany.dev/team/repo', { provider: 'auto' }],
];
for (const [url, expect] of parseCases) {
  const got = P(url);
  let pass = !!got;
  const diffs = [];
  if (got) {
    for (const [k, v] of Object.entries(expect)) {
      if (got[k] !== v) { pass = false; diffs.push(k + '=' + got[k] + ' (want ' + v + ')'); }
    }
  }
  ok(pass, url + (diffs.length ? ' - ' + diffs.join(', ') : ''));
}
ok(P('not a url at all') === null, 'garbage input returns null');
ok(P('https://github.com/onlyowner') === null, 'owner-only URL returns null');

// ---------- scope filtering ----------
console.log('\n--- scope filtering ---');
const bpOnly = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null, scopes: ['best-practices'] });
const byId = r => Object.fromEntries(r.categories.map(c => [c.id, c]));
let cats = byId(bpOnly);
ok(cats['cra'].applicable === false && cats['cra'].inScope === false, 'best-practices only: CRA excluded');
ok(cats['red'].applicable === false, 'best-practices only: RED excluded');
ok(cats['data-act'].applicable === false, 'best-practices only: Data Act excluded');
ok(cats['secrets'].applicable === true, 'best-practices only: secrets still scored');
ok(!bpOnly.findings.some(f => f.category === 'supply-chain' && f.severity !== 'info'), 'best-practices only: no known-CVE findings (CVE scope off)');
ok(!bpOnly.criteria.some(c => c.id === 'CRY-C05'), 'best-practices only: FIPS-module criterion excluded');
ok(bpOnly.criteria.some(c => c.category === 'supply-chain'), 'best-practices only: supply-chain hygiene criteria still run');

const cveOnly = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null, scopes: ['cves'] });
cats = byId(cveOnly);
ok(cats['secrets'].applicable === false, 'cves only: secrets excluded');
ok(cats['supply-chain'].applicable === true, 'cves only: supply-chain scored');
ok(cveOnly.findings.some(f => f.category === 'supply-chain'), 'cves only: known-vulnerable findings present');
ok(cveOnly.findings.every(f => f.category === 'supply-chain'), 'cves only: no findings outside supply-chain');

const fipsOnly = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null, scopes: ['fips'] });
cats = byId(fipsOnly);
ok(cats['crypto'].applicable === true, 'fips only: crypto scored');
ok(cats['code'].applicable === false, 'fips only: code excluded');
ok(fipsOnly.criteria.some(c => c.id === 'CRY-C05'), 'fips only: FIPS-module criterion included');

const euOnly = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null, scopes: ['cra', 'red', 'data-act'] });
cats = byId(euOnly);
ok(cats['cra'].applicable && cats['red'].applicable && cats['data-act'].applicable, 'EU scopes: CRA/RED/Data Act scored');
ok(cats['secrets'].applicable === false && cats['cloud'].applicable === false, 'EU scopes: best-practice categories excluded');
ok(typeof euOnly.overall.score === 'number' && euOnly.overall.score >= 0 && euOnly.overall.score <= 100, 'EU scopes: overall score valid (' + euOnly.overall.score + ')');

// default (no scopes arg) === all scopes
const defaultRun = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null });
ok(defaultRun.categories.filter(c => c.applicable).length === defaultRun.categories.length,
  'no scopes argument defaults to everything (' + defaultRun.categories.filter(c => c.applicable).length + '/' + defaultRun.categories.length + ' applicable)');
const gdprOnly = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null, scopes: ['gdpr'] });
const gcats = byId(gdprOnly);
ok(gcats['gdpr'].applicable === true, 'gdpr only: GDPR category scored');
ok(gcats['secrets'].applicable === false && gcats['nis2'].applicable === false, 'gdpr only: other categories excluded');
const misraOnly = BT.engine.run({ tree, files, repo, profiles: profilesInfo.set, deps, osv: null, scopes: ['misra'] });
ok(byId(misraOnly)['misra'].applicable === true, 'misra only: MISRA category scored (native C/C++ present)');
ok(misraOnly.findings.every(f => f.category === 'misra'), 'misra only: no findings outside misra');

// ---------- false-positive guard: a clean, well-maintained repo must score high ----------
console.log('\n--- clean-repo false-positive guard ---');
const cleanDir = join(here, 'fixtures-clean');
const cTree = [], cFiles = new Map();
walk(cleanDir, cleanDir, cTree, cFiles);
const cRepo = { owner: 'berkner', name: 'clean', fullName: 'berkner/clean', branch: 'main', description: 'clean fixture' };
const cProfiles = BT.profiler.detect({ tree: cTree, files: cFiles, repo: cRepo });
const cDeps = BT.osv.parseDependencies(cFiles);
// Scope to security best practices + CVEs: this guard checks that clean security code yields no
// false findings and scores well, not compliance-readiness (which a plain web service would not address).
const clean = BT.engine.run({ tree: cTree, files: cFiles, repo: cRepo, profiles: cProfiles.set, deps: cDeps, osv: null, scopes: ['best-practices', 'cves'] });

ok(clean.errors.length === 0, 'clean repo: no rule errors');
ok(clean.overall.counts.critical === 0, 'clean repo: zero critical findings (' + clean.overall.counts.critical + ')');
ok(clean.overall.counts.high === 0, 'clean repo: zero high findings' + (clean.overall.counts.high ? ' - ' + clean.findings.filter(f => f.severity === 'high').map(f => f.ruleId + '@' + f.file).join(', ') : ''));
ok(clean.overall.counts.medium <= 1, 'clean repo: at most one medium finding' + (clean.overall.counts.medium > 1 ? ' - ' + clean.findings.filter(f => f.severity === 'medium').map(f => f.ruleId + '@' + f.file).join(', ') : ''));
ok(clean.overall.score >= 75, 'clean repo scores well: ' + clean.overall.score + ' (' + clean.overall.grade + ') expected >= 75');
const inapplicable = clean.categories.filter(c => !c.applicable).map(c => c.id);
ok(['embedded', 'mobile', 'red', 'data-act', 'gdpr', 'nis2', 'dora', 'misra'].every(id => inapplicable.includes(id)), 'out-of-scope and non-matching categories correctly N/A for the Essentials web-service scan (' + inapplicable.join(', ') + ')');
if (clean.findings.length) {
  console.log('  clean-repo findings: ' + clean.findings.map(f => f.severity + ':' + f.ruleId + '@' + (f.file || 'repo')).join(', '));
}

// ---------- SBOM generation ----------
console.log('\n--- SBOM generation ---');
const sbomDeps = [
  { ecosystem: 'npm', name: 'express', version: '3.0.0', file: 'package.json', exact: true },
  { ecosystem: 'npm', name: '@scope/pkg', version: '1.2.3', file: 'package.json', exact: true },
  { ecosystem: 'PyPI', name: 'Requests', version: '2.10.0', file: 'requirements.txt', exact: true },
  { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1', file: 'pom.xml', exact: true },
  { ecosystem: 'Go', name: 'github.com/gin-gonic/gin', version: '1.6.0', file: 'go.mod', exact: true },
];
const TS = '2026-06-11T00:00:00Z';
const cdx = BT.sbom.cycloneDX({ name: 'fixture', branch: 'main', htmlUrl: 'https://github.com/x/fixture' }, sbomDeps, null, { timestamp: TS });
ok(cdx.bomFormat === 'CycloneDX' && cdx.specVersion === '1.5', 'CycloneDX: format/version header');
ok(/^urn:uuid:[0-9a-f-]{36}$/.test(cdx.serialNumber), 'CycloneDX: serialNumber is a urn:uuid');
ok(cdx.components.length === sbomDeps.length, 'CycloneDX: one component per dependency (' + cdx.components.length + ')');
ok(cdx.components.find(c => c.name === 'express').purl === 'pkg:npm/express@3.0.0', 'CycloneDX: npm purl');
ok(cdx.components.find(c => c.name === '@scope/pkg').purl === 'pkg:npm/%40scope/pkg@1.2.3', 'CycloneDX: scoped npm purl encodes @');
ok(cdx.components.find(c => c.name === 'Requests').purl === 'pkg:pypi/requests@2.10.0', 'CycloneDX: pypi purl normalized lowercase');
ok(cdx.components.find(c => /log4j/.test(c.name)).purl === 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'CycloneDX: maven purl group/artifact');
ok(cdx.dependencies && cdx.dependencies[0].dependsOn.length === sbomDeps.length, 'CycloneDX: dependency graph references all components');
try { JSON.parse(JSON.stringify(cdx)); ok(true, 'CycloneDX: serializes to JSON'); } catch (e) { ok(false, 'CycloneDX JSON: ' + e.message); }

const fakeOsv = { available: true, results: [{ dep: sbomDeps[3], vulns: [{ id: 'GHSA-jfh8-c2jp-5v3q', cve: 'CVE-2021-44228', severity: 'critical', score: 10, cwes: ['CWE-502'], summary: 'Log4Shell', cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', fixed: '2.17.1' }] }] };
const cdxV = BT.sbom.cycloneDX({ name: 'fixture' }, sbomDeps, fakeOsv, { timestamp: TS });
ok(cdxV.vulnerabilities && cdxV.vulnerabilities.length === 1, 'CycloneDX: vulnerabilities embedded from OSV');
ok(cdxV.vulnerabilities[0].id === 'CVE-2021-44228' && cdxV.vulnerabilities[0].affects[0].ref, 'CycloneDX: vulnerability references the affected component');

const spdx = BT.sbom.spdx({ name: 'fixture', branch: 'main', license: 'MIT' }, sbomDeps, { timestamp: TS });
ok(spdx.spdxVersion === 'SPDX-2.3' && spdx.SPDXID === 'SPDXRef-DOCUMENT', 'SPDX: version/doc id header');
ok(spdx.packages.length === sbomDeps.length + 1, 'SPDX: root + one package per dependency');
ok(spdx.packages.every(p => /^SPDXRef-[A-Za-z0-9.\-]+$/.test(p.SPDXID)), 'SPDX: all SPDXIDs are valid');
ok(spdx.relationships.some(r => r.relationshipType === 'DESCRIBES') && spdx.relationships.filter(r => r.relationshipType === 'DEPENDS_ON').length === sbomDeps.length, 'SPDX: DESCRIBES + DEPENDS_ON relationships');
ok(spdx.packages.find(p => p.name === 'org.apache.logging.log4j:log4j-core').externalRefs[0].referenceLocator === 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'SPDX: purl externalRef');
try { JSON.parse(JSON.stringify(spdx)); ok(true, 'SPDX: serializes to JSON'); } catch (e) { ok(false, 'SPDX JSON: ' + e.message); }

// ---------- CVE reproduction guidance ----------
console.log('\n--- CVE reproduction guidance ---');
const known = BT.repro.forVuln({ cve: 'CVE-2021-44228', id: 'GHSA-x', cwes: ['CWE-502'], fixed: '2.17.1' }, { name: 'log4j-core', version: '2.14.1' });
ok(known.kind === 'known' && /Log4Shell/i.test(known.title), 'repro: Log4Shell resolved from KB');
ok(known.poc.length >= 1 && /jndi/i.test(known.poc[0].code), 'repro: Log4Shell PoC string present');
ok(known.steps.length >= 2 && !!known.responsibleUse && known.references.length >= 1, 'repro: steps, responsible-use note, references present');
ok(BT.repro.forVuln({ id: 'GHSA-x', aliases: ['CVE-2021-45046'], cwes: [] }).kind === 'known', 'repro: alias CVE-2021-45046 maps to Log4Shell entry');
const generic = BT.repro.forVuln({ cve: 'CVE-2099-9999', cwes: ['CWE-89'], fixed: '9.9' }, { name: 'somepkg', version: '1.0' });
ok(generic.kind === 'generic' && /SQL injection/i.test(generic.title), 'repro: unknown CVE falls back to CWE-89 (SQLi) template');
ok(generic.steps.length >= 1 && generic.remediation.includes('9.9'), 'repro: generic template has steps + version-aware remediation');
ok(BT.repro.forVuln({ cve: 'CVE-2000-0001', cwes: [] }).title.length > 0, 'repro: no-CWE unknown CVE still returns generic guidance');
const extracted = BT.repro.extractFromFindings(results.findings);
ok(Array.isArray(extracted), 'repro: extractFromFindings returns an array (' + extracted.length + ' CVE ids from offline findings)');
ok(BT.repro.hasEntry(['CVE-2021-44228']) === true && BT.repro.hasEntry(['CVE-9999-0000']) === false, 'repro: hasEntry detects known vs unknown');

console.log('\n' + (failures ? 'FAIL - ' + failures + ' assertion(s) failed' : 'ALL TESTS PASSED'));
process.exit(failures ? 1 : 0);
