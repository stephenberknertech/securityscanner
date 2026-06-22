/* Berkner Tech Security Scanner - EU Data Act (EU) 2023/2854 readiness rule pack.
 * The Data Act applies from 12 Sep 2025 to connected products and related services
 * placed on the EU market. These criteria assess whether a repository shows evidence
 * (code + documentation) of data-access-by-design, user/third-party data access,
 * machine-readable export, cloud switching support, and interoperability.
 * All criteria are gated on the `connected-product` profile (category `data-act`). */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const ART = n => 'Data Act (EU) 2023/2854 Art. ' + n;
  const PROFILES = ['connected-product'];

  const DOC_RE = /\.(md|markdown|rst|txt|adoc|asciidoc)$/i;
  // Doc files excluding licence/notice boilerplate, which routinely contains
  // "trade secrets", "third-party ..." etc. without being Data Act documentation.
  const DOC_NO_LEGAL_RE = /^(?!.*(licen[cs]e|notice|copying|eula|patents?|copyright)).*\.(md|markdown|rst|txt|adoc|asciidoc)$/i;
  const CODE_RE = /\.(js|jsx|ts|tsx|mjs|cjs|py|go|rb|java|kt|kts|cs|php|c|cc|cpp|h|hpp|rs|swift|scala|dart|ino)$/i;
  const CODE_CONF_RE = /\.(js|jsx|ts|tsx|mjs|cjs|py|go|rb|java|kt|kts|cs|php|c|cc|cpp|h|hpp|rs|swift|scala|dart|ino|ya?ml|json|toml|ini|conf|cfg|properties)$/i;
  const LOCK_RE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.ya?ml|Cargo\.lock|composer\.lock|poetry\.lock|Pipfile\.lock|go\.sum|Gemfile\.lock)$/i;

  // Defensive wrappers - evaluate() must never throw, even on a malformed ctx.
  function H(ctx) {
    const h = (ctx && ctx.helpers) || {};
    return {
      find(p) { try { return (h.find && h.find(p)) || []; } catch (e) { return []; } },
      grep(re, o) { try { return (h.grep && h.grep(re, o)) || []; } catch (e) { return []; } },
      any(re, paths) { try { return !!(h.anyContent && h.anyContent(re, paths)); } catch (e) { return false; } },
    };
  }
  function profileSet(ctx) {
    return (ctx && ctx.profiles && typeof ctx.profiles.has === 'function') ? ctx.profiles : { has: function () { return false; } };
  }
  function depMatch(ctx, re) {
    const list = Array.isArray(ctx && ctx.deps) ? ctx.deps : [];
    for (const d of list) { if (d && typeof d.name === 'string' && re.test(d.name)) return d.name; }
    return null;
  }
  function notLock(hits) { return hits.filter(x => x && !LOCK_RE.test(x.path || '')); }
  function at(hit) { return hit ? (hit.path + (hit.line ? ':' + hit.line : '')) : ''; }

  // ---- shared detectors -------------------------------------------------
  // Route string literal containing /export or /download (registration OR client call -
  // both indicate an export interface exists). Colon excluded from the class so
  // scheme-qualified URLs ("https://...") do not match; '.' excluded from the PREFIX class
  // so relative-module imports ("./export-utils") do not match; a negative lookahead
  // rejects static-asset/script paths ("/icons/download.svg", "scripts/download.py").
  function exportRouteHits(h) {
    return h.grep(/["'`][A-Za-z0-9_${}\/-]{0,60}\/(export|download|datadump)\b(?![A-Za-z0-9_.${}?&=\/-]{0,40}\.(svg|png|jpe?g|gif|webp|ico|css|scss|less|woff2?|ttf|eot|map|html?|js|jsx|ts|tsx|mjs|cjs|py|go|rb)\b)[A-Za-z0-9_.${}?&=\/-]{0,40}["'`]/i, { paths: CODE_RE, max: 5 });
  }
  // export/download/dump function in call/assignment/key context (camelCase or snake_case).
  function exportFnHits(h) {
    return h.grep(/\b(export|download|dump)_?(device_?data|sensor_?data|telemetry|measurements?|readings|history|user_?data|data)\b\s*[(=:]/i, { paths: CODE_RE, max: 5 });
  }
  function apiSpecFiles(h) {
    return h.find(/(^|\/)(openapi|swagger|asyncapi)[^\/]*\.(json|ya?ml)$/i)
      .concat(h.find(/\.(openapi|swagger|asyncapi)\.(json|ya?ml)$/i))
      .concat(h.find(/(^|\/)api([-_](reference|docs?|guide))?\.(md|rst|adoc)$/i))
      .concat(h.find(/(^|\/)docs?\/[^\/]*api[^\/]*\.(md|rst|adoc)$/i));
  }
  // Bare "REST API" is deliberately NOT matched - READMEs of API *consumers*
  // ("built on the OpenWeatherMap REST API") would misfire; require access-oriented terms.
  function accessDocMentioned(h) {
    return h.grep(/\b(data export|export (your|the|device|all) data|MQTT topics?|API (access|endpoints?|reference|documentation)|download (your|the) data)\b/i, { paths: DOC_RE, max: 3 });
  }

  BT.rules.complianceDataAct = [
    // ---- Art. 3(1): access to product data by design --------------------
    {
      kind: 'criterion', id: 'DA-01', category: 'data-act', weight: 5, profiles: PROFILES,
      label: 'Product data accessible by design (direct access, API or export)',
      reference: ART('3(1)') + ': connected products designed so product data is accessible to the user',
      evaluate(ctx) {
        const h = H(ctx);
        const routes = exportRouteHits(h);
        const fns = exportFnHits(h);
        const specs = apiSpecFiles(h);
        const docs = accessDocMentioned(h);
        const codeEv = routes.length ? ('export/download route ' + at(routes[0])) : (fns.length ? ('export function ' + at(fns[0])) : null);
        const docEv = specs.length ? ('API specification ' + specs[0]) : (docs.length ? ('data-access documentation ' + at(docs[0])) : null);
        if (codeEv && docEv) return { status: 'pass', evidence: 'Data access mechanism implemented and documented: ' + codeEv + '; ' + docEv + '.' };
        if (codeEv) return {
          status: 'partial', evidence: 'Export/access code found (' + codeEv + ') but no API documentation or user-facing access docs.',
          recommendation: 'Document the data access interface (e.g. OpenAPI spec for the /export endpoint, or MQTT topic reference) so users can actually exercise ' + ART('3(1)') + ' access by design.',
        };
        if (docEv) return {
          status: 'partial', evidence: 'Data access is described in documentation (' + docEv + ') but no implementing code was found in the scanned files.',
          recommendation: 'Implement the documented access path, for example an authenticated GET /api/v1/export endpoint returning JSON, or published MQTT topics, per ' + ART('3(1)') + '.',
        };
        return {
          status: 'fail', evidence: 'No data export/download endpoint, export function, API specification, or data-access documentation detected.',
          recommendation: 'Make product data accessible by design: add a documented, authenticated export/API interface (e.g. GET /api/v1/export returning JSON, or an MQTT topic per data stream). ' + ART('3(1)') + ' applies to connected products placed on the EU market after 12 Sep 2026 (the Data Act as a whole applies since 12 Sep 2025).',
        };
      },
    },
    // ---- Art. 3(2)-(3): pre-contractual transparency ---------------------
    {
      kind: 'criterion', id: 'DA-02', category: 'data-act', weight: 4, profiles: PROFILES,
      label: 'Documentation states what data the product generates (type, volume/frequency, storage, access)',
      reference: ART('3(2)-(3)') + ': pre-contractual information on product data',
      evaluate(ctx) {
        const h = H(ctx);
        const dims = [];
        const t = h.grep(/\b(data (types?|points?|fields?|generated|collected)|telemetry|sensor (data|readings|values)|measurement (data|types|values))\b/i, { paths: DOC_RE, max: 1 });
        if (t.length) dims.push('data types (' + at(t[0]) + ')');
        const f = h.grep(/\b(sampling (rate|interval|frequency)|update (interval|frequency|rate)|polling interval|reporting interval|data volume|every \d{1,6} ?(ms|milliseconds?|seconds?|secs?|minutes?|mins?|hours?)|\d{1,5} ?(Hz|kHz))\b/i, { paths: DOC_RE, max: 1 });
        if (f.length) dims.push('volume/frequency (' + at(f[0]) + ')');
        const s = h.grep(/\b(retention|retained for|storage (period|duration|location)|stored (locally|on[\s-]device|in the cloud|for \d)|data lifecycle|kept for \d)\b/i, { paths: DOC_RE, max: 1 });
        if (s.length) dims.push('storage/retention (' + at(s[0]) + ')');
        const a = h.grep(/\b(access (your|the|this|product) data|data (access|export)(?! layers?| objects?| patterns?)|how to (access|export|download|retrieve)|export (your|the) data)\b/i, { paths: DOC_RE, max: 1 });
        if (a.length) dims.push('access method (' + at(a[0]) + ')');
        if (dims.length >= 3) return { status: 'pass', evidence: 'Documentation covers ' + dims.length + '/4 transparency dimensions: ' + dims.join('; ') + '.' };
        if (dims.length >= 1) return {
          status: 'partial', evidence: 'Documentation covers only ' + dims.length + '/4 transparency dimensions: ' + dims.join('; ') + '.',
          recommendation: 'Extend user documentation to state the type and format of data the product generates, the expected volume and collection frequency, where/how long it is stored, and how the user retrieves it. This is required before contract conclusion by ' + ART('3(2)-(3)') + '.',
        };
        return {
          status: 'fail', evidence: 'No documentation describing what data the product generates, its volume/frequency, storage, or how to access it.',
          recommendation: 'Add a "Product data" section to the README or user manual covering: data types generated, collection frequency/volume, on-device vs. cloud storage and retention, and the access/export procedure. ' + ART('3(2)-(3)') + ' makes this mandatory pre-contractual information.',
        };
      },
    },
    // ---- Art. 4: user access without undue delay, free of charge --------
    {
      kind: 'criterion', id: 'DA-03', category: 'data-act', weight: 4, profiles: PROFILES,
      label: 'Authenticated mechanism for the user to retrieve their data (without undue delay, free of charge)',
      reference: ART('4(1)') + ': user right to access readily available data',
      evaluate(ctx) {
        const h = H(ctx);
        const auth = h.grep(/\b(login_required|auth_required|isAuthenticated|ensureAuthenticated|authenticate_user|passport\.authenticate|jwt\.verify|verify_jwt|verifyToken|verify_token|HTTPBearer|OAuth2PasswordBearer|PreAuthorize|auth[_-]?middleware|requireAuth|requires_auth|Authorize\])/i, { paths: CODE_RE, max: 3 });
        const routes = exportRouteHits(h);
        const fns = exportFnHits(h);
        const access = routes.length ? routes[0] : (fns.length ? fns[0] : null);
        if (auth.length && access) {
          return { status: 'pass', evidence: 'Data retrieval code (' + at(access) + ') and authentication enforcement (' + at(auth[0]) + ') both present.' };
        }
        if (access) return {
          status: 'partial', evidence: 'Data export/retrieval code found (' + at(access) + ') but no authentication/authorization enforcement detected in the codebase.',
          recommendation: 'Guard the data retrieval endpoint with the product\'s normal user authentication (session, OAuth or token). ' + ART('4(1)') + ' requires access for the user, which implies verifying it IS the user; keep it free of charge and without undue delay.',
        };
        if (auth.length) return {
          status: 'partial', evidence: 'Authentication code present (' + at(auth[0]) + ') but no data retrieval/export mechanism found for users.',
          recommendation: 'Add an authenticated data retrieval endpoint (e.g. GET /api/v1/export returning the user\'s readily available product data as JSON), free of charge, per ' + ART('4(1)') + '.',
        };
        return {
          status: 'fail', evidence: 'No authenticated user data retrieval mechanism detected (no export endpoint, no auth enforcement).',
          recommendation: 'Implement an authenticated, free-of-charge endpoint such as GET /api/v1/export that returns the user\'s product and related-service data without undue delay, per ' + ART('4(1)') + '.',
        };
      },
    },
    // ---- Art. 5: sharing with third parties at the user\'s request -------
    {
      kind: 'criterion', id: 'DA-04', category: 'data-act', weight: 3, profiles: PROFILES,
      label: 'Third-party data sharing supported (OAuth scopes, API tokens or delegated access)',
      reference: ART('5(1)') + ': user right to share data with third parties',
      evaluate(ctx) {
        const h = H(ctx);
        const oauth = notLock(h.grep(/\b(oauth2?|openid[\s_-]?connect|authorization_code|client_credentials|refresh_token)\b/i, { paths: CODE_CONF_RE, max: 5 }));
        // Require the api-key/api-token noun - bare "generateToken"/"createToken" is every
        // CSRF/session helper in existence and says nothing about delegated access.
        const tokens = h.grep(/\b(create|generate|issue|revoke|rotate)[_-]?api[_-]?(keys?|tokens?)\b/i, { paths: CODE_RE, max: 3 });
        const dep = depMatch(ctx, /oauth|openid|oidc|passport|authlib|doorkeeper|django-allauth|spring-security-oauth/i);
        // "third-party libraries/licenses/..." boilerplate must not count as sharing docs.
        const shareDoc = h.grep(/\b(third[\s-]part(y|ies)(?![\s-](librar|licen[cs]|depend|component|software|code|module|package|copyright))|data shar(e|ing)|share (your|their|device) data|delegated access)\b/i, { paths: DOC_NO_LEGAL_RE, max: 1 });
        const mech = oauth.length ? ('OAuth/OIDC code at ' + at(oauth[0])) : (tokens.length ? ('API token lifecycle code at ' + at(tokens[0])) : (dep ? ('OAuth dependency "' + dep + '"') : null));
        if (mech && shareDoc.length) return { status: 'pass', evidence: 'Delegated access mechanism (' + mech + ') and third-party sharing documentation (' + at(shareDoc[0]) + ') present.' };
        if (mech) return {
          status: 'partial', evidence: 'Delegated access mechanism present (' + mech + ') but third-party data sharing is not documented for users.',
          recommendation: 'Document how a user authorizes a third party (scoped OAuth grant or revocable API token) to receive their product data. ' + ART('5(1)') + ' obliges the data holder to make data available to a user-designated third party.',
        };
        if (shareDoc.length) return {
          status: 'partial', evidence: 'Third-party sharing mentioned in docs (' + at(shareDoc[0]) + ') but no OAuth/token mechanism found in code.',
          recommendation: 'Implement scoped, revocable delegated access (OAuth 2.0 authorization-code flow with data scopes, or per-third-party API tokens) to fulfill ' + ART('5(1)') + '.',
        };
        return {
          status: 'fail', evidence: 'No OAuth/OIDC integration, API token issuance, or third-party sharing documentation found.',
          recommendation: 'Add a delegated access mechanism (OAuth 2.0 with granular data scopes or user-generated revocable API tokens) and document the sharing flow, so users can route their data to third parties per ' + ART('5(1)') + ' (subject to the Art. 6 third-party obligations).',
        };
      },
    },
    // ---- Art. 4(1)/5(1): structured, machine-readable format ------------
    {
      kind: 'criterion', id: 'DA-05', category: 'data-act', weight: 3, profiles: PROFILES,
      label: 'Data export available in a structured, commonly used, machine-readable format (JSON/CSV)',
      reference: ART('4(1)') + ' / Art. 5(1): comprehensive, structured, machine-readable format',
      evaluate(ctx) {
        const h = H(ctx);
        const csv = h.grep(/\b(to_csv|csv\.writer|csv\.DictWriter|csv\.NewWriter|fputcsv|CsvWriter|writeRecords)\s*\(/i, { paths: CODE_RE, max: 3 });
        const attach = h.grep(/Content-Disposition[^\n]{0,30}attachment[^\n]{0,80}\.(csv|json|ndjson|xlsx)/i, { max: 3 });
        if (csv.length || attach.length) {
          return { status: 'pass', evidence: 'Machine-readable export capability: ' + (csv.length ? ('CSV serialization at ' + at(csv[0])) : ('file download response at ' + at(attach[0]))) + '.' };
        }
        // A CSV/spreadsheet library in the dependency list is weak evidence on its own -
        // these libraries are as often used to PARSE input as to export data (and pandas
        // is in virtually every Python repo), so dependency-only signal caps at partial.
        const dep = depMatch(ctx, /^(json2csv|csv-stringify|fast-csv|papaparse|csv-writer|exceljs|xlsx)$/i);
        const specs = apiSpecFiles(h);
        const fns = exportFnHits(h);
        if (dep || specs.length || fns.length) return {
          status: 'partial',
          evidence: dep ? ('CSV/spreadsheet library "' + dep + '" is a dependency, but no export call site or file-download response was found.')
            : specs.length ? ('JSON API specification present (' + specs[0] + ') but no dedicated CSV/JSON file export detected.')
            : ('Export function present (' + at(fns[0]) + ') but its output format could not be confirmed as structured/machine-readable.'),
          recommendation: 'Offer at least one documented structured export format (for example JSON from the API plus a CSV download for end users), as required by ' + ART('4(1)') + ' ("structured, commonly used and machine-readable format").',
        };
        return {
          status: 'fail', evidence: 'No JSON/CSV export code, export library, or API specification found.',
          recommendation: 'Implement data export as JSON (with a published schema) and/or CSV download. Proprietary or binary-only formats do not satisfy the "structured, commonly used and machine-readable" requirement of ' + ART('4(1)') + ' / Art. 5(1).',
        };
      },
    },
    // ---- Art. 4(1)/5(1): continuous / real-time access where feasible ----
    {
      kind: 'criterion', id: 'DA-06', category: 'data-act', weight: 2, profiles: PROFILES,
      label: 'Continuous/real-time data access offered where technically feasible (MQTT/WebSocket/streaming)',
      reference: ART('4(1)') + ' / Art. 5(1): where relevant and technically feasible, continuously and in real-time',
      evaluate(ctx) {
        const h = H(ctx);
        const code = notLock(h.grep(/\bmqtts?:\/\/|\bnew WebSocket\s*\(|text\/event-stream|\b(MqttClient|PubSubClient|mqtt_client|paho\.mqtt)\b|socket\.io|\bWebSocketServer\b/i, { paths: CODE_CONF_RE, max: 5 }));
        const dep = depMatch(ctx, /^(mqtt|async-mqtt|paho-mqtt|aiomqtt|gmqtt|ws|socket\.io|websockets|websocket-client|kafkajs|eventsource)$/i);
        // Bare "webhook" misfires on CONTRIBUTING/CI docs - require a data/event object nearby.
        const doc = h.grep(/\b(mqtt topics?|websocket api|server[\s-]sent events|real[\s-]?time (data|access|stream(ing)?)|live (data|stream)|webhooks?\b[^\n]{0,40}\b(data|events?|notifications?|telemetry))\b/i, { paths: DOC_RE, max: 1 });
        const impl = code.length ? ('streaming code at ' + at(code[0])) : (dep ? ('streaming dependency "' + dep + '"') : null);
        if (impl && doc.length) return { status: 'pass', evidence: 'Real-time channel implemented (' + impl + ') and documented (' + at(doc[0]) + ').' };
        if (impl) return {
          status: 'partial', evidence: 'Real-time/streaming transport present (' + impl + ') but not documented as a user-facing data access channel.',
          recommendation: 'Document the real-time access channel (MQTT topic structure, WebSocket endpoint, auth) so users can consume live product data per ' + ART('4(1)') + '.',
        };
        if (doc.length) return {
          status: 'partial', evidence: 'Real-time access described in docs (' + at(doc[0]) + ') but no streaming implementation found in the scanned files.',
          recommendation: 'Back the documented real-time access with an implementation (MQTT broker topics, WebSocket, or SSE feed) per ' + ART('4(1)') + '.',
        };
        return {
          status: 'fail', evidence: 'No MQTT/WebSocket/SSE/streaming capability or real-time access documentation detected.',
          recommendation: 'Where technically feasible, expose live product data via a streaming channel (e.g. per-device MQTT topics or an authenticated WebSocket/SSE endpoint). ' + ART('4(1)') + ' / Art. 5(1) call for continuous, real-time access where technically feasible.',
        };
      },
    },
    // ---- Art. 4(6)/5(9): trade secret handling --------------------------
    {
      kind: 'criterion', id: 'DA-07', category: 'data-act', weight: 1, profiles: PROFILES,
      label: 'Trade-secret identification and protection in shared data is documented',
      reference: ART('4(6)') + ' / Art. 5(9): trade secrets disclosed only with proportionate protective measures',
      evaluate(ctx) {
        const h = H(ctx);
        // Licence/EULA boilerplate ("contains trade secrets of Acme Corp") is excluded -
        // it asserts the VENDOR\'s secrets, not a policy for trade secrets in shared data.
        const ts = h.grep(/\btrade[\s-]secrets?\b/i, { paths: DOC_NO_LEGAL_RE, max: 1 });
        if (ts.length) return { status: 'pass', evidence: 'Trade-secret handling addressed in documentation (' + at(ts[0]) + ').' };
        const conf = h.grep(/\b(confidentiality|non[\s-]disclosure|NDA)\b[^\n]{0,120}\b(data|shar)/i, { paths: DOC_NO_LEGAL_RE, max: 1 });
        const conf2 = conf.length ? conf : h.grep(/\b(data|sharing)\b[^\n]{0,120}\b(confidentialit|non[\s-]disclosure|NDA)\b/i, { paths: DOC_NO_LEGAL_RE, max: 1 });
        if (conf2.length) return {
          status: 'partial', evidence: 'Confidentiality measures for data are mentioned (' + at(conf2[0]) + ') but trade secrets are not explicitly addressed.',
          recommendation: 'Explicitly document which shared data elements are trade secrets and the agreed protective measures (contractual confidentiality, technical controls). ' + ART('4(6)') + ' and Art. 5(9) only permit withholding where such measures fail.',
        };
        return {
          status: 'fail', evidence: 'No documentation on trade-secret identification or confidentiality measures for shared data.',
          recommendation: 'Add a short policy identifying trade secrets within product data and the protective measures (NDA terms, access controls) required before disclosure. Refusal to share is only lawful in narrow cases under ' + ART('4(6)') + ' / Art. 5(9), so document the process now.',
        };
      },
    },
    // ---- Art. 23-26: switching between data processing services ---------
    {
      kind: 'criterion', id: 'DA-08', category: 'data-act', weight: 2, profiles: PROFILES,
      label: 'Cloud switching supported: data egress/export and switching process documented',
      reference: ART('23-25') + ': removal of obstacles to switching between data processing services',
      evaluate(ctx) {
        const h = H(ctx);
        const prof = profileSet(ctx);
        if (!prof.has('backend') && !prof.has('cloud') && !prof.has('containers')) {
          return { status: 'na', evidence: 'No backend/cloud service component detected; switching obligations (Art. 23-26) target data processing services, not the device alone.' };
        }
        // "data migration" (DB schema migrations) and "exit process" (process termination)
        // are everyday engineering phrases - require provider/cloud-switching context.
        const sw = h.grep(/\b(data egress|egress (fees?|charges?|costs?|process)|switching (process|provider|charges?)|exit (plan|strategy)|cloud exit|off[\s-]?boarding|porting (process|data)|migrat(e|ion|ing) (to|from|between) (another|a different|other) (provider|cloud|vendor|service))\b/i, { paths: DOC_RE, max: 1 });
        if (sw.length) return { status: 'pass', evidence: 'Switching/egress process documented (' + at(sw[0]) + ').' };
        const bulk = h.grep(/\b(bulk|full|complete) (data )?(export|download)\b/i, { paths: DOC_RE, max: 1 });
        const code = exportRouteHits(h);
        if (bulk.length || code.length) return {
          status: 'partial',
          evidence: bulk.length ? ('Bulk export documented (' + at(bulk[0]) + ') but no switching/egress procedure.') : ('Export capability exists in code (' + at(code[0]) + ') but switching/egress is not documented.'),
          recommendation: 'Document the customer off-boarding path: how to extract all data and digital assets, in what formats, the maximum 30-day transition period, and switching charges (which Art. 29 withdraws entirely from 12 Jan 2027), per ' + ART('23-25') + '.',
        };
        return {
          status: 'fail', evidence: 'No data egress, migration, or provider-switching documentation found for the service component.',
          recommendation: 'Publish a switching/exit section: full data export procedure and formats, functional equivalence notes, notice and transition periods, and egress charges. These are required of data processing services by ' + ART('23-25') + ' (Art. 25 contractual terms; charges withdrawn by 12 Jan 2027 under Art. 29).',
        };
      },
    },
    // ---- Art. 33/35: interoperability and open formats -------------------
    {
      kind: 'criterion', id: 'DA-09', category: 'data-act', weight: 2, profiles: PROFILES,
      label: 'Interoperability: open, documented formats and machine-readable interface specifications',
      reference: ART('33') + ' / Art. 35: interoperability of data, harmonized standards and open specifications',
      evaluate(ctx) {
        const h = H(ctx);
        const prof = profileSet(ctx);
        if (!prof.has('backend') && !prof.has('cloud') && !prof.has('containers')) {
          return { status: 'na', evidence: 'No backend/cloud service component detected; Art. 33/35 interoperability duties target data spaces and data processing services.' };
        }
        const specs = h.find(/(^|\/)(openapi|swagger|asyncapi)[^\/]*\.(json|ya?ml)$/i)
          .concat(h.find(/\.(proto|avsc|avdl|thrift)$/i))
          .concat(h.find(/\.schema\.json$/i));
        // Only count actual JSON Schema documents (json-schema.org drafts). Editor-hint
        // "$schema" references to schemastore.org in config files (renovate.json,
        // appsettings.json, ...) are not data-interface specifications.
        const schemaDecl = h.any(/"\$schema"\s*:\s*"https?:\/\/json-schema\.org\//i, /\.json$/i);
        const stdDoc = h.grep(/\b(OPC[\s-]?UA|oneM2M|Web of Things|W3C WoT|SAREF|open standards?|open formats?|Matter (protocol|standard|certified)|interoperab)/i, { paths: DOC_RE, max: 1 });
        if (specs.length) return { status: 'pass', evidence: 'Machine-readable interface/schema specification committed: ' + specs[0] + '.' };
        if (schemaDecl || stdDoc.length) return {
          status: 'partial',
          evidence: stdDoc.length ? ('Open standards referenced in docs (' + at(stdDoc[0]) + ') but no interface specification committed.') : 'JSON Schema declarations found but no published API/interface specification.',
          recommendation: 'Commit and publish the data interface specification (OpenAPI/AsyncAPI, JSON Schema, or protobuf definitions) so third parties can interoperate without reverse engineering, per ' + ART('33') + ' / Art. 35.',
        };
        return {
          status: 'fail', evidence: 'No OpenAPI/AsyncAPI spec, JSON Schema, protobuf/Avro definitions, or open-standards documentation found.',
          recommendation: 'Describe data structures, formats and APIs in a machine-readable, openly available specification (e.g. OpenAPI + JSON Schema in the repo) and align with relevant harmonized standards, per ' + ART('33') + ' / Art. 35.',
        };
      },
    },
    // ---- Ch. II transparency: user data rights documentation ------------
    {
      kind: 'criterion', id: 'DA-10', category: 'data-act', weight: 2, profiles: PROFILES,
      label: 'User-facing documentation of data rights (access, portability, third-party sharing)',
      reference: ART('3(2)') + ' / Ch. II: informing users of their rights over product data',
      evaluate(ctx) {
        const h = H(ctx);
        const files = h.find(/(^|\/)(privacy([-_]policy)?|data[-_]?rights|data[-_]?policy|terms([-_]of[-_](service|use))?)\.(md|rst|txt|adoc)$/i);
        const rights = h.grep(/\b(right to (access|portability|share|obtain)|data portability|access (your|their) data|share (your|it|data) with (a )?third|GDPR|Data Act)\b/i, { paths: DOC_RE, max: 1 });
        if (files.length && rights.length) return { status: 'pass', evidence: 'Data rights documentation present: ' + files[0] + ' (rights language at ' + at(rights[0]) + ').' };
        if (rights.length) return {
          status: 'partial', evidence: 'Data rights mentioned in documentation (' + at(rights[0]) + ') but no dedicated policy document found.',
          recommendation: 'Consolidate into a dedicated, user-facing document (e.g. docs/data-rights.md or a privacy policy) explaining the rights to access, export, and share product data with third parties, per ' + ART('3(2)') + ' and Ch. II.',
        };
        if (files.length) return {
          status: 'partial', evidence: 'Policy document present (' + files[0] + ') but it does not appear to describe data access/portability rights.',
          recommendation: 'Extend ' + files[0] + ' to cover Data Act rights: free access to product data, machine-readable export, and sharing with user-designated third parties, per ' + ART('3(2)') + ' / Art. 4-5.',
        };
        return {
          status: 'fail', evidence: 'No privacy/data-rights documentation and no mention of user data rights in docs.',
          recommendation: 'Publish user-facing documentation of data rights: what data the product generates, how users access and export it free of charge, and how they authorize third-party sharing, per ' + ART('3(2)') + ' and Ch. II (Art. 4-5).',
        };
      },
    },
  ];
})(globalThis);
