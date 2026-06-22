/* Berkner Tech Security Scanner - secure coding (CWE) rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const OWASP_INJ = 'OWASP Top 10 2021 A03: Injection';
  const CRA_MIT = 'CRA (EU) 2024/2847 Annex I Part I(2)(k): exploitation mitigation';
  const TEST_PATH = /(^|\/)(test|tests|spec|specs|__tests__|fixtures?|examples?|samples?|benchmark|docs?)\//i;
  const C_EXT = /\.(c|h|cpp|hpp|cc|cxx|ino)$/i;

  BT.rules.codePatterns = [
    // ---- SQL injection ----
    {
      kind: 'finding', id: 'CODE-001', category: 'code', severity: 'high',
      title: 'SQL query built with string interpolation/concatenation', cwe: 'CWE-89',
      compliance: [OWASP_INJ],
      filePattern: /\.(py|js|mjs|ts|jsx|tsx|java|kt|php|rb|cs|go)$/i, excludePattern: TEST_PATH,
      pattern: /(execute|executeQuery|executeUpdate|query|rawQuery|exec)\s*\(\s*(f?["'`][^"'`]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^"'`]*["'`]\s*(\+|%|\.format)|f["'][^"']*\b(SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{|`[^`]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{)/i,
      remediation: 'Use parameterized queries / prepared statements (placeholders bound by the driver) or an ORM. Never splice request data into SQL strings.',
    },
    {
      kind: 'finding', id: 'CODE-002', category: 'code', severity: 'high',
      title: 'PHP SQL query with interpolated variable', cwe: 'CWE-89',
      compliance: [OWASP_INJ],
      filePattern: /\.php$/i, excludePattern: TEST_PATH,
      pattern: /(mysqli?_query|->query|pg_query)\s*\([^)]*["'][^"']*\$(GET|POST|REQUEST|_GET|_POST|_REQUEST|\w+)/,
      remediation: 'Use PDO prepared statements with bound parameters instead of interpolating variables into SQL.',
    },
    // ---- Command injection ----
    {
      kind: 'finding', id: 'CODE-003', category: 'code', severity: 'high',
      title: 'Shell command built from variables (Python)', cwe: 'CWE-78',
      compliance: [OWASP_INJ],
      filePattern: /\.py$/i, excludePattern: TEST_PATH,
      pattern: /(os\.system|os\.popen|subprocess\.(call|run|Popen|check_output))\s*\(\s*(f["']|["'][^"']*["']\s*[+%]|[A-Za-z_]\w*\s*[,)])[^)]*?(shell\s*=\s*True|f["'][^"']*\{)/,
      remediation: 'Pass argument lists (shell=False) and validate inputs. If a shell is unavoidable, quote with shlex.quote().',
    },
    {
      kind: 'finding', id: 'CODE-004', category: 'code', severity: 'high',
      title: 'child_process.exec with dynamic command (Node.js)', cwe: 'CWE-78',
      compliance: [OWASP_INJ],
      filePattern: /\.(js|mjs|ts)$/i, excludePattern: TEST_PATH,
      pattern: /\bexec(Sync)?\s*\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+)/,
      remediation: 'Use execFile/spawn with an argument array; never interpolate user input into a shell string.',
    },
    {
      kind: 'finding', id: 'CODE-005', category: 'code', severity: 'high',
      title: 'Runtime.exec / ProcessBuilder with concatenated command (Java/Kotlin)', cwe: 'CWE-78',
      compliance: [OWASP_INJ],
      filePattern: /\.(java|kt)$/i, excludePattern: TEST_PATH,
      pattern: /(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\([^)]*["'][^"']*["']\s*\+/,
      remediation: 'Build the command as a fixed array of arguments and validate any variable parts against an allowlist.',
    },
    {
      kind: 'finding', id: 'CODE-006', category: 'code', severity: 'high',
      title: 'PHP shell execution with request data', cwe: 'CWE-78',
      compliance: [OWASP_INJ],
      filePattern: /\.php$/i,
      pattern: /\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)/,
      remediation: 'Never pass request data to shell functions. Use escapeshellarg() at minimum; prefer native PHP APIs over shelling out.',
    },
    // ---- eval / dynamic code ----
    {
      kind: 'finding', id: 'CODE-007', category: 'code', severity: 'high',
      title: 'eval()/exec() on dynamic data', cwe: 'CWE-95',
      compliance: [OWASP_INJ, CRA_MIT],
      filePattern: /\.(py|js|mjs|ts|php|rb)$/i, excludePattern: TEST_PATH,
      pattern: /\beval\s*\(\s*(?!\s*["'`(])[A-Za-z_$][\w$.]*|\beval\s*\(\s*(["'`][^"'`]*["'`]\s*\+|f["'])|\bexec\s*\(\s*[A-Za-z_]\w*\s*[,)]/,
      remediation: 'Remove eval/exec on non-literal input. Use JSON parsing, lookup tables, or explicit dispatch instead of evaluating strings as code.',
    },
    {
      kind: 'finding', id: 'CODE-008', category: 'code', severity: 'medium',
      title: 'new Function() / string-based setTimeout', cwe: 'CWE-95',
      compliance: [OWASP_INJ],
      filePattern: /\.(js|mjs|ts|jsx|tsx|html)$/i, excludePattern: TEST_PATH,
      pattern: /(new\s+Function\s*\(\s*[^)]|set(Timeout|Interval)\s*\(\s*["'`][^"'`]*["'`]\s*\+|set(Timeout|Interval)\s*\(\s*[A-Za-z_$][\w$]*\s*\+)/,
      remediation: 'Pass function references to setTimeout/setInterval and avoid the Function constructor, which invokes the JS compiler on strings.',
    },
    // ---- Deserialization ----
    {
      kind: 'finding', id: 'CODE-009', category: 'code', severity: 'high',
      title: 'Unsafe deserialization (pickle)', cwe: 'CWE-502',
      compliance: ['OWASP Top 10 2021 A08: Software and Data Integrity Failures'],
      filePattern: /\.py$/i, excludePattern: TEST_PATH,
      pattern: /\bpickle\.loads?\s*\(/,
      remediation: 'pickle executes arbitrary code on load. Use JSON or another data-only format for untrusted input; if pickle is unavoidable, sign payloads (HMAC) and verify before loading.',
    },
    {
      kind: 'finding', id: 'CODE-010', category: 'code', severity: 'high',
      title: 'yaml.load without SafeLoader', cwe: 'CWE-502',
      compliance: ['OWASP Top 10 2021 A08'],
      filePattern: /\.py$/i, excludePattern: TEST_PATH,
      pattern: /yaml\.load\s*\((?![^)]*(SafeLoader|safe_load|Loader\s*=\s*yaml\.CSafeLoader))/,
      remediation: 'Use yaml.safe_load() (or Loader=SafeLoader). Full yaml.load can instantiate arbitrary Python objects.',
    },
    {
      kind: 'finding', id: 'CODE-011', category: 'code', severity: 'high',
      title: 'Native object deserialization of untrusted data', cwe: 'CWE-502',
      compliance: ['OWASP Top 10 2021 A08'],
      filePattern: /\.(java|kt|php|rb|cs)$/i, excludePattern: TEST_PATH,
      pattern: /\b(ObjectInputStream|readObject\s*\(\s*\)|unserialize\s*\(\s*\$|Marshal\.load|BinaryFormatter)\b/,
      remediation: 'Avoid native serialization for untrusted data. Use JSON with schema validation. For Java, use an ObjectInputFilter allowlist if legacy deserialization must stay.',
    },
    // ---- XSS ----
    {
      kind: 'finding', id: 'CODE-012', category: 'code', severity: 'medium',
      title: 'innerHTML/outerHTML assigned dynamic content', cwe: 'CWE-79',
      compliance: ['OWASP Top 10 2021 A03'],
      filePattern: /\.(js|mjs|ts|jsx|tsx|html|vue|svelte)$/i, excludePattern: TEST_PATH,
      pattern: /\.(innerHTML|outerHTML)\s*[+]?=\s*(?!["'`][^"'`+$]*["'`]\s*;?\s*$)[^;\n]*(\+|\$\{|[A-Za-z_$][\w$]*\s*;?\s*$)/,
      remediation: 'Use textContent for text, or sanitize HTML with DOMPurify before insertion. Prefer DOM-building APIs over HTML string assembly.',
    },
    {
      kind: 'finding', id: 'CODE-013', category: 'code', severity: 'medium',
      title: 'dangerouslySetInnerHTML / v-html used', cwe: 'CWE-79',
      compliance: ['OWASP Top 10 2021 A03'],
      filePattern: /\.(jsx|tsx|js|ts|vue)$/i, excludePattern: TEST_PATH,
      pattern: /(dangerouslySetInnerHTML\s*=|v-html\s*=)/,
      remediation: 'Sanitize the HTML (DOMPurify) before binding, and confine these escapes to content from trusted sources only.',
    },
    {
      kind: 'finding', id: 'CODE-014', category: 'code', severity: 'medium',
      title: 'document.write with dynamic content', cwe: 'CWE-79',
      compliance: ['OWASP Top 10 2021 A03'],
      filePattern: /\.(js|mjs|ts|html)$/i, excludePattern: TEST_PATH,
      pattern: /document\.write(ln)?\s*\([^)]*(\+|\$\{)/,
      remediation: 'Remove document.write. Build DOM nodes and set textContent, or use a templating engine with auto-escaping.',
    },
    {
      kind: 'finding', id: 'CODE-015', category: 'code', severity: 'medium',
      title: 'Template auto-escaping disabled', cwe: 'CWE-79',
      compliance: ['OWASP Top 10 2021 A03'],
      filePattern: /\.(py|html|jinja2?|j2|twig)$/i, excludePattern: TEST_PATH,
      pattern: /(autoescape\s*=\s*False|\{%\s*autoescape\s+(off|false)|mark_safe\s*\(|\|\s*safe\s*\}\})/,
      remediation: 'Keep auto-escaping on globally; escape-hatch only specific, sanitized fragments and document why each is safe.',
    },
    // ---- C/C++ memory safety ----
    {
      kind: 'finding', id: 'CODE-016', category: 'code', severity: 'critical',
      title: 'gets(): unbounded read into buffer', cwe: 'CWE-242',
      compliance: ['CWE Top 25', CRA_MIT],
      filePattern: C_EXT,
      pattern: /(^|[^\w.])gets\s*\(/,
      remediation: 'Replace gets() with fgets(buf, sizeof buf, stdin). gets() was removed from C11 because it cannot be used safely.',
    },
    {
      kind: 'finding', id: 'CODE-017', category: 'code', severity: 'medium',
      title: 'Unbounded string copy/format (strcpy/strcat/sprintf)', cwe: 'CWE-120',
      compliance: ['CWE Top 25', CRA_MIT],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: /(^|[^\w.])(strcpy|strcat|sprintf|vsprintf)\s*\(/,
      maxReports: 15,
      remediation: 'Use bounded variants (strlcpy/strncpy with explicit termination, snprintf) and validate source lengths against destination buffers.',
    },
    {
      kind: 'finding', id: 'CODE-018', category: 'code', severity: 'high',
      title: 'printf-family called with variable format string', cwe: 'CWE-134',
      compliance: ['CWE Top 25', CRA_MIT],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: /(^|[^\w.])(printf|fprintf\s*\(\s*\w+\s*,|syslog\s*\(\s*\w+\s*,|snprintf\s*\(\s*\w+\s*,\s*\w+\s*,)\s*\(?\s*[a-z_]\w*\s*\)/i,
      remediation: 'Always use a literal format string: printf("%s", user_data). Variable format strings allow memory disclosure and writes via %n.',
    },
    {
      kind: 'finding', id: 'CODE-019', category: 'code', severity: 'medium',
      title: 'scanf("%s") without width limit', cwe: 'CWE-120',
      compliance: ['CWE Top 25'],
      filePattern: C_EXT,
      pattern: /\bscanf\s*\(\s*"[^"]*%s/,
      remediation: 'Specify a maximum field width (e.g. %63s for a 64-byte buffer) or use fgets + parsing.',
    },
    {
      kind: 'finding', id: 'CODE-020', category: 'code', severity: 'high',
      title: 'system() call in C/C++ code', cwe: 'CWE-78',
      compliance: [OWASP_INJ, CRA_MIT],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: /(^|[^\w.])system\s*\(\s*[^")]/,
      remediation: 'Avoid system() with non-literal input. Use exec-family functions with an argument vector, or remove the shell dependency entirely.',
    },
    {
      kind: 'finding', id: 'CODE-021', category: 'code', severity: 'medium',
      title: 'Insecure temporary file creation (tmpnam/mktemp)', cwe: 'CWE-377',
      compliance: ['CWE Top 25'],
      filePattern: C_EXT,
      pattern: /(^|[^\w.])(tmpnam|mktemp)\s*\(/,
      remediation: 'Use mkstemp() (creates and opens atomically with O_EXCL) instead of tmpnam/mktemp.',
    },
    // ---- Path traversal / SSRF / redirects ----
    {
      kind: 'finding', id: 'CODE-022', category: 'code', severity: 'high',
      title: 'File path built directly from request parameters', cwe: 'CWE-22',
      compliance: ['OWASP Top 10 2021 A01: Broken Access Control'],
      filePattern: /\.(py|js|mjs|ts|php|rb|java|kt)$/i, excludePattern: TEST_PATH,
      pattern: /(open|readFile(Sync)?|sendFile|createReadStream|os\.path\.join|path\.join|file_get_contents|File\s*\()\s*\([^)]*(req\.(params|query|body)|request\.(args|form|GET|POST)|\$_(GET|POST|REQUEST)|params\[)/,
      remediation: 'Resolve the path, then verify it stays inside the intended base directory (e.g. path.resolve + startsWith check); reject .. segments and absolute paths.',
    },
    {
      kind: 'finding', id: 'CODE-023', category: 'code', severity: 'high',
      title: 'Outbound request URL taken from request input (SSRF)', cwe: 'CWE-918',
      compliance: ['OWASP Top 10 2021 A10: SSRF'],
      filePattern: /\.(py|js|mjs|ts|php|rb|java|kt|go)$/i, excludePattern: TEST_PATH,
      pattern: /(fetch|axios(\.\w+)?|requests\.(get|post)|urlopen|http\.Get|HttpClient)\s*\([^)]*(req\.(query|params|body)|request\.(args|form)|\$_(GET|POST))/,
      remediation: 'Validate target URLs against an allowlist of hosts/schemes; block internal IP ranges and metadata endpoints (169.254.169.254).',
    },
    {
      kind: 'finding', id: 'CODE-024', category: 'code', severity: 'medium',
      title: 'Open redirect from request parameter', cwe: 'CWE-601',
      compliance: ['OWASP Top 10 2021 A01'],
      filePattern: /\.(py|js|mjs|ts|php|rb|java|kt)$/i, excludePattern: TEST_PATH,
      pattern: /(res\.redirect|redirect|header\s*\(\s*["']Location:)\s*\(?[^)\n]*(req\.(query|params|body)|request\.(args|form)|\$_(GET|POST))/,
      remediation: 'Redirect only to allowlisted paths, or map tokens to URLs server-side instead of accepting full URLs from the client.',
    },
    // ---- XXE / archives ----
    {
      kind: 'finding', id: 'CODE-025', category: 'code', severity: 'medium',
      title: 'XML parser configured to resolve external entities', cwe: 'CWE-611',
      compliance: ['OWASP Top 10 2021 A05'],
      filePattern: /\.(py|java|kt|php|cs|rb)$/i, excludePattern: TEST_PATH,
      pattern: /(resolve_entities\s*=\s*True|LIBXML_NOENT|setFeature\([^)]*external-general-entities[^)]*true|DtdProcessing\.Parse|XMLConstants\.FEATURE_SECURE_PROCESSING\s*,\s*false)/,
      remediation: 'Disable DTD/external-entity resolution (defusedxml in Python, disallow-doctype-decl in Java, LIBXML_NONET in PHP).',
    },
    {
      kind: 'finding', id: 'CODE-026', category: 'code', severity: 'low',
      title: 'Archive extracted without path validation (zip-slip risk)', cwe: 'CWE-22',
      compliance: ['OWASP Top 10 2021 A08'],
      filePattern: /\.(py|java|kt|js|ts|go)$/i, excludePattern: TEST_PATH,
      pattern: /\.(extractall|extractAll)\s*\(/,
      remediation: 'Validate each member path (reject .., absolute paths) before extraction, or use a library option that enforces containment.',
    },
    // ---- Debug & configuration ----
    {
      kind: 'finding', id: 'CODE-027', category: 'code', severity: 'high',
      title: 'Flask/Django debug mode enabled', cwe: 'CWE-489',
      compliance: ['OWASP Top 10 2021 A05: Security Misconfiguration'],
      filePattern: /\.py$/i, excludePattern: TEST_PATH,
      pattern: /(app\.run\s*\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b)/,
      remediation: 'Disable debug mode outside local development. The Werkzeug/Django debugger allows remote code execution and leaks settings.',
    },
    {
      kind: 'finding', id: 'CODE-028', category: 'code', severity: 'medium',
      title: 'CORS wildcard origin configured in code', cwe: 'CWE-942',
      compliance: ['OWASP Top 10 2021 A05'],
      filePattern: /\.(py|js|mjs|ts|php|rb|java|kt|go)$/i, excludePattern: TEST_PATH,
      pattern: /(Access-Control-Allow-Origin["'\s:,]+\*|cors\(\s*\{\s*origin\s*:\s*["']\*["']|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|AllowAnyOrigin\s*\()/,
      remediation: 'Restrict allowed origins to your known frontends. Wildcard origins combined with credentials or sensitive responses enable cross-site data theft.',
    },
    {
      kind: 'finding', id: 'CODE-029', category: 'code', severity: 'medium',
      title: 'Cookie security flags explicitly disabled', cwe: 'CWE-614',
      compliance: ['OWASP Top 10 2021 A05'],
      filePattern: /\.(py|js|mjs|ts|php|rb|java|kt)$/i, excludePattern: TEST_PATH,
      pattern: /(secure\s*[:=]\s*[Ff]alse[^\n]*[Cc]ookie|[Cc]ookie[^\n]*secure\s*[:=]\s*[Ff]alse|httpOnly\s*:\s*false|SESSION_COOKIE_SECURE\s*=\s*False)/,
      remediation: 'Set Secure, HttpOnly, and SameSite on session cookies in production.',
    },
    {
      kind: 'finding', id: 'CODE-030', category: 'code', severity: 'low',
      title: 'assert used for authorization/validation (stripped with -O)', cwe: 'CWE-617',
      compliance: ['OWASP Top 10 2021 A04'],
      filePattern: /\.py$/i, excludePattern: TEST_PATH,
      pattern: /\bassert\s+[^\n,]*(is_admin|role|auth|permission|is_authenticated)/i,
      remediation: 'Use explicit checks that raise exceptions. Python asserts are removed under python -O.',
    },
    {
      kind: 'finding', id: 'CODE-031', category: 'code', severity: 'info',
      title: 'Security-related TODO/FIXME left in code', cwe: null,
      compliance: [],
      excludePattern: TEST_PATH,
      pattern: /(TODO|FIXME|HACK|XXX)[:\s][^\n]{0,60}(secur|vuln|auth|encrypt|sanitiz|escape|inject)/i,
      maxReports: 8,
      remediation: 'Triage these notes. They often mark known weaknesses that never got fixed.',
    },
    // ---- Criteria ----
    {
      kind: 'criterion', id: 'CODE-C01', category: 'code', weight: 3,
      label: 'Compiler hardening flags enabled for native builds',
      reference: 'CRA (EU) 2024/2847 Annex I Part I(2)(k) / NIST SSDF PW.6',
      evaluate(ctx) {
        const hasNative = ctx.helpers.find(/\.(c|cpp|cc)$/i).length > 0 &&
          (ctx.helpers.find(/(^|\/)(makefile|cmakelists\.txt)$/i).length > 0 || ctx.helpers.find(/\.mk$/i).length > 0);
        if (!hasNative) return { status: 'na', evidence: 'No native C/C++ build detected.' };
        const flags = ctx.helpers.anyContent(/-fstack-protector|-D_FORTIFY_SOURCE|-z\s*,?\s*relro|-fPIE|-fpie|stack_protector/i, /(makefile|\.mk$|cmakelists\.txt|\.cmake$)/i);
        if (flags) return { status: 'pass', evidence: 'Hardening flags found in build configuration.' };
        return { status: 'fail', evidence: 'No stack-protector/FORTIFY/RELRO/PIE flags found in build files.',
          recommendation: 'Add -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -fPIE to release builds (or the MCU equivalents).' };
      },
    },
    {
      kind: 'criterion', id: 'CODE-C02', category: 'code', weight: 3,
      label: 'Parameterized data access layer in use',
      reference: 'OWASP Top 10 2021 A03 / CWE-89',
      evaluate(ctx) {
        const hasDb = ctx.helpers.anyContent(/\b(SELECT|INSERT INTO|sqlalchemy|prisma|typeorm|sequelize|activerecord|jdbc|database\/sql|mongoose)\b/i);
        if (!hasDb) return { status: 'na', evidence: 'No database access detected.' };
        const rawFindings = (ctx.findings || []).filter(f => f.ruleId === 'CODE-001' || f.ruleId === 'CODE-002');
        if (rawFindings.length) return { status: 'fail', evidence: rawFindings.length + ' raw SQL concatenation finding(s).', recommendation: 'Migrate to prepared statements or an ORM for all query paths.' };
        const orm = ctx.helpers.anyContent(/\b(sqlalchemy|prisma|typeorm|sequelize|ActiveRecord|PreparedStatement|parameterize|\?\s*,\s*\[|%s["']\s*,\s*\()/i);
        return orm
          ? { status: 'pass', evidence: 'ORM/prepared-statement usage detected; no raw concatenation findings.' }
          : { status: 'partial', evidence: 'Database access present; no obvious raw SQL injection, but no recognizable parameterized layer either.', recommendation: 'Standardize on prepared statements or an ORM.' };
      },
    },
    {
      kind: 'criterion', id: 'CODE-C03', category: 'code', weight: 2,
      label: 'Linting / static analysis configured',
      reference: 'NIST SSDF PW.8',
      evaluate(ctx) {
        const cfg = ctx.helpers.find(/(^|\/)(\.eslintrc[^/]*|eslint\.config\.[a-z]+|ruff\.toml|\.ruff\.toml|\.flake8|setup\.cfg|\.golangci\.ya?ml|\.clang-tidy|\.rubocop\.yml|phpstan\.neon|biome\.jsonc?)$/i);
        const inPyproject = ctx.helpers.anyContent(/\[tool\.(ruff|flake8|pylint|mypy)\]/, /pyproject\.toml$/i);
        if (cfg.length || inPyproject) return { status: 'pass', evidence: 'Linter configuration found' + (cfg.length ? ': ' + cfg[0] : ' (pyproject.toml).') };
        return { status: 'fail', evidence: 'No linter/static-analysis configuration detected.', recommendation: 'Add a linter with security rules (eslint-plugin-security, ruff S-rules, gosec, clang-tidy) and run it in CI.' };
      },
    },
    {
      kind: 'criterion', id: 'CODE-C04', category: 'code', weight: 2,
      label: 'No high-risk injection patterns detected',
      reference: 'CWE Top 25 / OWASP Top 10 2021 A03',
      evaluate(ctx) {
        const inj = (ctx.findings || []).filter(f => /^CODE-0(0[1-9]|1[01])$/.test(f.ruleId));
        if (!inj.length) return { status: 'pass', evidence: 'No injection-class findings in scanned files.' };
        return { status: 'fail', evidence: inj.length + ' injection-class finding(s) across SQL/command/eval/deserialization rules.',
          recommendation: 'Remediate the injection findings listed in this category. They are the most commonly exploited class of vulnerability.' };
      },
    },
  ];
})(globalThis);
