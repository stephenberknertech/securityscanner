/* Berkner Tech Security Scanner - rubric scoring model (browser + Node) */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});

  // criteriaShare: how much of the category base score the criteria checklist controls.
  // Findings-driven categories (secrets, code, and so on) score mostly on actual cleanliness;
  // missing tooling criteria temper the score but cannot tank a clean repo to F. Compliance categories
  // are pure readiness gap analyses, so their criteria ARE the score.
  // scopes: which scan scopes activate the category. SCOPES lists the selectable scope ids.
  const SCOPES = [
    { id: 'best-practices', label: 'Security Best Practices' },
    { id: 'cves',           label: 'Known CVEs (Live OSV.dev)' },
    { id: 'cra',            label: 'EU Cyber Resilience Act' },
    { id: 'red',            label: 'EU RED 3.3 / EN 18031' },
    { id: 'data-act',       label: 'EU Data Act' },
    { id: 'gdpr',           label: 'EU GDPR (Data Protection)' },
    { id: 'nis2',           label: 'EU NIS2 (Cybersecurity)' },
    { id: 'dora',           label: 'EU DORA (Financial ICT)' },
    { id: 'fips',           label: 'FIPS 140-3 / NIST' },
    { id: 'misra',          label: 'MISRA C/C++ (Safety-Critical)' },
  ];
  const PRESETS = {
    enterprise: { label: 'Enterprise-Grade (All)', scopes: ['best-practices', 'cves', 'cra', 'red', 'data-act', 'gdpr', 'nis2', 'dora', 'fips', 'misra'] },
    eu:         { label: 'EU Market Readiness',    scopes: ['best-practices', 'cves', 'cra', 'red', 'data-act', 'gdpr', 'nis2', 'dora'] },
    federal:    { label: 'US Federal / FIPS',      scopes: ['best-practices', 'cves', 'fips'] },
    essentials: { label: 'Essentials',             scopes: ['best-practices', 'cves'] },
  };

  const CATEGORIES = [
    { id: 'secrets',      label: 'Secrets & Credential Hygiene',               weight: 14, always: true,  icon: 'key',   criteriaShare: 0.4,  scopes: ['best-practices'] },
    { id: 'supply-chain', label: 'Supply Chain & Known Vulnerabilities (CVE)', weight: 14, always: true,  icon: 'chain', criteriaShare: 0.45, scopes: ['best-practices', 'cves'] },
    { id: 'code',         label: 'Secure Coding Practices',                    weight: 14, always: true,  icon: 'code',  criteriaShare: 0.4,  scopes: ['best-practices'] },
    { id: 'crypto',       label: 'Cryptography & FIPS 140-3 Alignment',        weight: 10, always: true,  icon: 'lock',  criteriaShare: 0.4,  scopes: ['best-practices', 'fips'] },
    { id: 'embedded',     label: 'Hardware & Embedded Security',               weight: 10, profiles: ['embedded', 'hardware'], icon: 'chip', criteriaShare: 0.5, scopes: ['best-practices'] },
    { id: 'cloud',        label: 'Cloud & Infrastructure Security',            weight: 8,  profiles: ['cloud', 'containers', 'backend'], icon: 'cloud', criteriaShare: 0.4, scopes: ['best-practices'] },
    { id: 'mobile',       label: 'Mobile Application Security',                weight: 7,  profiles: ['android', 'ios'], icon: 'phone', criteriaShare: 0.4, scopes: ['best-practices'] },
    { id: 'cra',          label: 'EU Cyber Resilience Act Readiness',          weight: 8,  always: true,  icon: 'flag',  criteriaShare: 1, scopes: ['cra'] },
    { id: 'red',          label: 'EU RED Art. 3.3(d)(e)(f) Readiness',         weight: 5,  profiles: ['radio'], icon: 'wave', criteriaShare: 1, scopes: ['red'] },
    { id: 'data-act',     label: 'EU Data Act Readiness',                      weight: 4,  profiles: ['connected-product'], icon: 'data', criteriaShare: 1, scopes: ['data-act'] },
    { id: 'vulnmgmt',     label: 'Vulnerability Handling & Security Docs',     weight: 6,  always: true,  icon: 'shield', criteriaShare: 1, scopes: ['best-practices', 'cra'] },
    { id: 'gdpr',         label: 'EU GDPR Data Protection Readiness',          weight: 7,  always: true,  icon: 'shield', criteriaShare: 1, scopes: ['gdpr'] },
    { id: 'nis2',         label: 'EU NIS2 Cybersecurity Readiness',            weight: 6,  always: true,  icon: 'flag',   criteriaShare: 1, scopes: ['nis2'] },
    { id: 'dora',         label: 'EU DORA ICT Resilience Readiness',           weight: 5,  always: true,  icon: 'flag',   criteriaShare: 1, scopes: ['dora'] },
    { id: 'misra',        label: 'MISRA C/C++ Conformance',                    weight: 6,  profiles: ['native', 'embedded', 'hardware'], icon: 'code', criteriaShare: 0.5, scopes: ['misra'] },
  ];

  const SEV_POINTS = { critical: 20, high: 9, medium: 3.5, low: 1, info: 0 };
  const MAX_CATEGORY_PENALTY = 75;
  const PER_RULE_REPEAT_FACTOR = 0.4; // each repeat hit of the same rule adds 40% of base
  const PER_RULE_CAP_FACTOR = 2.5;    // a single rule can cost at most 2.5x its base points

  function grade(score) {
    if (score >= 97) return 'A+'; if (score >= 93) return 'A'; if (score >= 90) return 'A-';
    if (score >= 87) return 'B+'; if (score >= 83) return 'B'; if (score >= 80) return 'B-';
    if (score >= 77) return 'C+'; if (score >= 73) return 'C'; if (score >= 70) return 'C-';
    if (score >= 67) return 'D+'; if (score >= 60) return 'D';
    return 'F';
  }

  function riskLevel(score, counts) {
    let level;
    if (score >= 90) level = 'Low'; else if (score >= 75) level = 'Moderate';
    else if (score >= 60) level = 'Elevated'; else if (score >= 40) level = 'High';
    else level = 'Critical';
    // floor the risk on severe findings regardless of aggregate score
    const order = ['Low', 'Moderate', 'Elevated', 'High', 'Critical'];
    const floor = counts.critical > 0 ? 'High' : counts.high > 0 ? 'Elevated' : 'Low';
    return order[Math.max(order.indexOf(level), order.indexOf(floor))];
  }

  function severityCounts(findings) {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) if (c[f.severity] !== undefined) c[f.severity]++;
    return c;
  }

  function penaltyFor(findings) {
    // group by rule; diminishing returns per repeated rule hit
    const byRule = new Map();
    for (const f of findings) {
      if (f.severity === 'info') continue;
      const k = f.ruleId || f.title;
      if (!byRule.has(k)) byRule.set(k, { sev: f.severity, n: 0 });
      const e = byRule.get(k);
      e.n += 1 + (f.suppressedCount || 0);
    }
    let total = 0;
    for (const e of byRule.values()) {
      const base = SEV_POINTS[e.sev] || 0;
      const raw = base * (1 + PER_RULE_REPEAT_FACTOR * (e.n - 1));
      total += Math.min(raw, base * PER_RULE_CAP_FACTOR);
    }
    return Math.min(total, MAX_CATEGORY_PENALTY);
  }

  function criteriaBase(criteria) {
    const usable = criteria.filter(c => c.status !== 'na');
    if (!usable.length) return { base: 100, earned: 0, possible: 0 };
    let earned = 0, possible = 0;
    for (const c of usable) {
      possible += c.weight;
      if (c.status === 'pass') earned += c.weight;
      else if (c.status === 'partial') earned += c.weight / 2;
    }
    return { base: possible ? (earned / possible) * 100 : 100, earned, possible };
  }

  BT.scoring = {
    CATEGORIES, SCOPES, PRESETS, grade, riskLevel,
    scopeSet(scopes) {
      if (!scopes) return new Set(SCOPES.map(s => s.id)); // default: everything
      return scopes instanceof Set ? scopes : new Set(scopes);
    },
    categoryInScope(def, scopeSet) {
      return (def.scopes || []).some(s => scopeSet.has(s));
    },
    score({ findings, criteria, profiles, scopes }) {
      findings = findings || []; criteria = criteria || [];
      const profileSet = profiles instanceof Set ? profiles : new Set(profiles || []);
      const scopeSet = BT.scoring.scopeSet(scopes);
      const categories = CATEGORIES.map(def => {
        const inScope = BT.scoring.categoryInScope(def, scopeSet);
        const catFindings = findings.filter(f => f.category === def.id);
        const catCriteria = criteria.filter(c => c.category === def.id);
        const gated = !def.always && !(def.profiles || []).some(p => profileSet.has(p));
        // a gated category still scores if rules produced real signal for it
        const hasSignal = catFindings.some(f => f.severity !== 'info') ||
          catCriteria.some(c => c.status !== 'na');
        const applicable = inScope && (!gated || hasSignal);
        const counts = severityCounts(catFindings);
        const cb = criteriaBase(catCriteria);
        const penalty = penaltyFor(catFindings);
        const share = def.criteriaShare !== undefined ? def.criteriaShare : 1;
        const base = (1 - share) * 100 + share * cb.base;
        const score = applicable ? Math.max(0, Math.round(base - penalty)) : null;
        return {
          id: def.id, label: def.label, icon: def.icon, weight: def.weight,
          applicable, inScope, score, grade: applicable ? grade(score) : null,
          counts, criteria: catCriteria, findings: catFindings,
          criteriaEarned: cb.earned, criteriaPossible: cb.possible,
          penalty: Math.round(penalty),
        };
      });

      const active = categories.filter(c => c.applicable);
      const wSum = active.reduce((s, c) => s + c.weight, 0) || 1;
      const overallScore = Math.round(active.reduce((s, c) => s + c.score * c.weight, 0) / wSum);
      const counts = severityCounts(findings);
      return {
        categories,
        scopes: Array.from(scopeSet),
        overall: {
          score: overallScore,
          grade: grade(overallScore),
          risk: riskLevel(overallScore, counts),
          counts,
          applicableCategories: active.length,
          totalCategories: categories.length,
        },
      };
    },
  };
})(globalThis);
