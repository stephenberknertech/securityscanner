/* Validates a rule pack against RULE-SPEC.md. Usage: node test/validate-pack.mjs js/rules/<pack>.js */
import { pathToFileURL } from 'node:url';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');

const CATEGORY_IDS = ['secrets', 'supply-chain', 'code', 'crypto', 'embedded', 'cloud', 'mobile', 'cra', 'red', 'data-act', 'vulnmgmt', 'gdpr', 'nis2', 'dora', 'misra'];
const PROFILE_IDS = ['embedded', 'hardware', 'radio', 'android', 'ios', 'web-frontend', 'backend', 'cloud', 'containers', 'desktop', 'connected-product', 'docs', 'native'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const STATUSES = ['pass', 'partial', 'fail', 'na'];

const packArg = process.argv[2];
if (!packArg) { console.error('Usage: node test/validate-pack.mjs js/rules/<pack>.js'); process.exit(2); }

await import(pathToFileURL(resolve(root, 'js/core/scoring.js')).href);
await import(pathToFileURL(resolve(root, 'js/core/engine.js')).href);

const before = new Set(Object.keys(globalThis.BTScan.rules));
await import(pathToFileURL(resolve(root, packArg)).href);
const added = Object.keys(globalThis.BTScan.rules).filter(k => !before.has(k));

const errors = [];
const warnings = [];
let findingCount = 0, criterionCount = 0;
const seenIds = new Set();

if (!added.length) errors.push('Pack did not register any namespace on BTScan.rules');

for (const ns of added) {
  const pack = globalThis.BTScan.rules[ns];
  if (!Array.isArray(pack)) { errors.push(`BTScan.rules.${ns} is not an array`); continue; }
  if (!pack.length) errors.push(`BTScan.rules.${ns} is empty`);
  for (const r of pack) {
    const where = r && r.id ? r.id : JSON.stringify(r).slice(0, 60);
    if (!r || typeof r !== 'object') { errors.push(`Non-object rule in ${ns}`); continue; }
    if (!r.id) errors.push(`Rule missing id: ${where}`);
    if (r.id && seenIds.has(r.id)) errors.push(`Duplicate rule id: ${r.id}`);
    if (r.id) seenIds.add(r.id);
    if (!CATEGORY_IDS.includes(r.category)) errors.push(`${where}: invalid category "${r.category}"`);
    if (r.profiles) {
      if (!Array.isArray(r.profiles)) errors.push(`${where}: profiles must be an array`);
      else for (const p of r.profiles) if (!PROFILE_IDS.includes(p)) errors.push(`${where}: unknown profile "${p}"`);
    }
    if (r.kind === 'finding') {
      findingCount++;
      if (!r.title) errors.push(`${where}: finding missing title`);
      if (!SEVERITIES.includes(r.severity)) errors.push(`${where}: invalid severity "${r.severity}"`);
      if (!r.remediation) warnings.push(`${where}: no remediation text`);
      const detectors = [r.pattern, r.check, r.repoCheck].filter(Boolean).length;
      if (detectors !== 1) errors.push(`${where}: finding must have exactly one of pattern/check/repoCheck (has ${detectors})`);
      if (r.pattern && !(r.pattern instanceof RegExp)) errors.push(`${where}: pattern must be a RegExp`);
      if (r.pattern instanceof RegExp) {
        // naive catastrophic-backtracking sniff: nested unbounded quantifiers
        if (/(\([^)]*[+*]\)[+*])|(\[[^\]]*\][+*]\s*){4,}[+*]/.test(r.pattern.source)) warnings.push(`${where}: pattern may backtrack badly - review`);
      }
      if (r.filePattern && !(r.filePattern instanceof RegExp)) errors.push(`${where}: filePattern must be a RegExp`);
      if (r.excludePattern && !(r.excludePattern instanceof RegExp)) errors.push(`${where}: excludePattern must be a RegExp`);
    } else if (r.kind === 'criterion') {
      criterionCount++;
      if (!r.label) errors.push(`${where}: criterion missing label`);
      if (typeof r.evaluate !== 'function') errors.push(`${where}: criterion missing evaluate()`);
      if (typeof r.weight !== 'number' || r.weight < 1 || r.weight > 5) errors.push(`${where}: weight must be 1..5`);
      if (!r.reference) warnings.push(`${where}: no compliance reference`);
    } else {
      errors.push(`${where}: kind must be 'finding' or 'criterion' (got "${r.kind}")`);
    }
  }
}

// Smoke-run: empty repo must not throw and criteria must return valid statuses
const emptyCtx = globalThis.BTScan.engine.makeContext({ tree: [], files: new Map(), repo: { name: 'empty' }, profiles: PROFILE_IDS });
for (const ns of added) {
  for (const r of globalThis.BTScan.rules[ns]) {
    try {
      if (r.kind === 'criterion') {
        const res = r.evaluate(emptyCtx);
        if (!res || !STATUSES.includes(res.status)) errors.push(`${r.id}: evaluate() returned invalid status on empty repo: ${res && res.status}`);
      } else if (typeof r.repoCheck === 'function') {
        const res = r.repoCheck(emptyCtx);
        if (!Array.isArray(res)) errors.push(`${r.id}: repoCheck must return an array`);
      } else if (typeof r.check === 'function') {
        const res = r.check({ path: 'x.txt', content: '', lines: [''], ext: 'txt', vendored: false }, emptyCtx);
        if (!Array.isArray(res)) errors.push(`${r.id}: check must return an array`);
      }
    } catch (e) {
      errors.push(`${r.id}: threw on empty repo - ${e.message}`);
    }
  }
}

console.log(`Pack: ${packArg}  namespaces: ${added.join(', ')}`);
console.log(`Rules: ${findingCount} finding, ${criterionCount} criterion`);
for (const w of warnings) console.log(`WARN  ${w}`);
for (const e of errors) console.log(`ERROR ${e}`);
console.log(errors.length ? `FAIL (${errors.length} errors)` : 'PASS');
process.exit(errors.length ? 1 : 0);
