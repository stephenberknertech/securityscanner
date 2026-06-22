/* Berkner Tech Security Scanner - MISRA C:2012 conformance rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  // C/C++ source only. The validator and engine test filePattern against the full path.
  const C_EXT = /\.(c|h|cpp|hpp|cc|cxx|ino|pde)$/i;
  // Skip test/example trees where deviations are expected and not shippable.
  const TEST_PATH = /(^|\/)(test|tests|spec|specs|examples?|samples?|fixtures?|mocks?|demo|demos|third[-_]?party|vendor)\//i;

  // Note appended to remediations: the same intent maps to MISRA C++ rule sets.
  const CPP_NOTE = ' MISRA C++:2008 and MISRA C++:2023 define equivalent rules for C++.';

  // A pattern that requires a function-call position (start of line or a non-identifier,
  // non-member-access character before the name) to avoid matching member functions and
  // identifiers that merely contain the banned name.
  function callOf(names) {
    return new RegExp('(^|[^\\w.>])(' + names + ')\\s*\\(');
  }

  BT.rules.codeMisra = [
    // ---- Rule 21.3: dynamic memory allocation ----
    {
      kind: 'finding', id: 'MISRA-001', category: 'misra', severity: 'medium',
      title: 'Dynamic memory allocation used (malloc/calloc/realloc/free)', cwe: 'CWE-401',
      compliance: ['MISRA C:2012 Rule 21.3', 'MISRA C:2012 Dir 4.12'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('malloc|calloc|realloc|free|aligned_alloc'),
      maxReports: 15,
      remediation: 'Avoid dynamic memory in safety-critical code: use statically allocated buffers, memory pools, or stack allocation with bounded lifetimes. Unbounded heap use risks fragmentation and exhaustion.' + CPP_NOTE,
    },
    // ---- Rule 21.6: standard input/output library ----
    {
      kind: 'finding', id: 'MISRA-002', category: 'misra', severity: 'low',
      title: 'Standard input/output library used (<stdio.h>)', cwe: 'CWE-1325',
      compliance: ['MISRA C:2012 Rule 21.6'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      // Require a call position; cover the common stdio entry points.
      pattern: callOf('printf|fprintf|sprintf|snprintf|vprintf|vfprintf|scanf|fscanf|sscanf|fopen|freopen|fclose|fread|fwrite|fgets|fputs|fgetc|fputc|getchar|putchar|puts|gets|perror|remove|rename|tmpfile|setbuf|setvbuf'),
      maxReports: 15,
      remediation: 'The <stdio.h> functions have implementation-defined and undefined behaviors unsuitable for safety-critical code. Use a validated I/O abstraction with bounded buffers and defined error handling.' + CPP_NOTE,
    },
    // ---- Rule 21.8: certain <stdlib.h> functions ----
    {
      kind: 'finding', id: 'MISRA-003', category: 'misra', severity: 'medium',
      title: 'Process control / environment function used (abort/exit/getenv)', cwe: 'CWE-705',
      compliance: ['MISRA C:2012 Rule 21.8'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('abort|exit|_Exit|quick_exit|getenv'),
      maxReports: 12,
      remediation: 'abort/exit/_Exit/quick_exit terminate the program abruptly and getenv reads implementation-defined state. Use a defined shutdown path and pass configuration explicitly instead.' + CPP_NOTE,
    },
    {
      kind: 'finding', id: 'MISRA-004', category: 'misra', severity: 'medium',
      title: 'system() used (command execution via <stdlib.h>)', cwe: 'CWE-78',
      compliance: ['MISRA C:2012 Rule 21.8'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('system'),
      remediation: 'Rule 21.8 bans system(); it also enables command injection. Remove the shell dependency or use an exec-family call with a fixed argument vector and validated inputs.' + CPP_NOTE,
    },
    // ---- Rule 21.10: <time.h> date and time functions ----
    {
      kind: 'finding', id: 'MISRA-005', category: 'misra', severity: 'low',
      title: 'Standard date/time function used (<time.h>)', cwe: null,
      compliance: ['MISRA C:2012 Rule 21.10'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('time|clock|mktime|difftime|asctime|ctime|gmtime|localtime|strftime'),
      maxReports: 10,
      remediation: 'The <time.h> date/time functions have unspecified behavior (some return pointers to shared static storage). Use a project time abstraction with defined precision and reentrancy.' + CPP_NOTE,
    },
    // ---- Rule 21.5: <signal.h> ----
    {
      kind: 'finding', id: 'MISRA-006', category: 'misra', severity: 'medium',
      title: 'Signal handling used (<signal.h>)', cwe: 'CWE-479',
      compliance: ['MISRA C:2012 Rule 21.5'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('signal|raise'),
      remediation: 'Signal handling has many undefined and implementation-defined behaviors and is not async-signal-safe in general. Use the platform RTOS event mechanism instead.' + CPP_NOTE,
    },
    // ---- Rule 21.4: <setjmp.h> ----
    {
      kind: 'finding', id: 'MISRA-007', category: 'misra', severity: 'medium',
      title: 'Non-local jump used (setjmp/longjmp)', cwe: 'CWE-758',
      compliance: ['MISRA C:2012 Rule 21.4'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('setjmp|longjmp'),
      remediation: 'setjmp/longjmp bypass normal control flow and resource cleanup, leading to undefined behavior. Use structured error returns instead.' + CPP_NOTE,
    },
    // ---- Rule 17.1: <stdarg.h> ----
    {
      kind: 'finding', id: 'MISRA-008', category: 'misra', severity: 'low',
      title: 'Variable argument facility used (<stdarg.h>)', cwe: 'CWE-628',
      compliance: ['MISRA C:2012 Rule 17.1'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      // va_list as a type, and the va_* macros as calls.
      pattern: /\bva_list\b|(^|[^\w.])(va_start|va_arg|va_end|va_copy)\s*\(/,
      maxReports: 10,
      remediation: 'Variadic functions are not type-checked and rely on undefined behavior when arguments are mismatched. Use fixed-arity functions with explicit, typed parameters.' + CPP_NOTE,
    },
    // ---- Rule 15.1: goto ----
    {
      kind: 'finding', id: 'MISRA-009', category: 'misra', severity: 'medium',
      title: 'goto statement used', cwe: 'CWE-1120',
      compliance: ['MISRA C:2012 Rule 15.1'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      // Require goto followed by a label identifier and a semicolon-ish context; anchor to
      // statement start to avoid matching the word inside strings/identifiers.
      pattern: /(^|[;{}\s])goto\s+[A-Za-z_]\w*\s*;/,
      maxReports: 12,
      remediation: 'Rules 15.1 to 15.3 restrict goto because it obscures control flow. Refactor to structured constructs (loops, break/continue, single cleanup via a status variable).' + CPP_NOTE,
    },
    // ---- Rule 13.4 / 14.4: assignment used inside a controlling expression ----
    {
      kind: 'finding', id: 'MISRA-010', category: 'misra', severity: 'medium',
      title: 'Assignment used within an if/while controlling expression', cwe: 'CWE-481',
      compliance: ['MISRA C:2012 Rule 13.4', 'MISRA C:2012 Rule 14.4'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      maxReports: 12,
      check(file, ctx) {
        const out = [];
        const lines = (file && file.lines) || [];
        // Match `if (...)` or `while (...)` and inspect the controlling expression for a
        // single '=' that is not part of ==, !=, <=, >=, +=, -=, etc.
        const head = /(^|[^\w])(if|while)\s*\(/;
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (typeof line !== 'string' || line.length > 4096) continue;
          const hm = head.exec(line);
          if (!hm) continue;
          // Extract the balanced controlling expression starting at the '('.
          const open = line.indexOf('(', hm.index);
          if (open < 0) continue;
          let depth = 0, end = -1;
          for (let j = open; j < line.length; j++) {
            const ch = line[j];
            if (ch === '(') depth++;
            else if (ch === ')') { depth--; if (depth === 0) { end = j; break; } }
          }
          // If the parens do not close on this line, skip (avoid false positives).
          if (end < 0) continue;
          const expr = line.slice(open + 1, end);
          // A lone '=' not adjacent to =, !, <, >, +, -, *, /, %, &, |, ^.
          if (/(^|[^=!<>+\-*/%&|^])=([^=]|$)/.test(expr)) {
            out.push({ line: i + 1, excerpt: line, message: 'Assignment operator used inside the controlling expression' });
            if (out.length >= 12) break;
          }
        }
        return out;
      },
      remediation: 'Avoid assignment inside if/while conditions (likely a confused == ). Assign on a separate statement, then test the value. If intentional, restructure for clarity.' + CPP_NOTE,
    },
    // ---- Rule 7.1: octal constants ----
    {
      kind: 'finding', id: 'MISRA-011', category: 'misra', severity: 'low',
      title: 'Octal constant used (leading-zero integer literal)', cwe: 'CWE-704',
      compliance: ['MISRA C:2012 Rule 7.1'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      maxReports: 12,
      check(file, ctx) {
        const out = [];
        const lines = (file && file.lines) || [];
        // A non-zero octal literal: 0 followed by one or more octal digits, with an optional
        // integer suffix, NOT preceded by an identifier char or a '.' (version/float), and
        // NOT 0x/0b/0./0e and not followed by a digit 8/9 or '.' (which would be decimal/float).
        const re = /(^|[^\w.])0[0-7]+(u|l|ul|lu|ull|llu|ll)?(?![0-9.eExXbB])/g;
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (typeof line !== 'string' || line.length > 4096) continue;
          re.lastIndex = 0;
          let m;
          while ((m = re.exec(line))) {
            out.push({ line: i + 1, excerpt: line, message: 'Octal constant ' + m[0].replace(/^[^\w]/, '').trim() });
            if (re.lastIndex === m.index) re.lastIndex++;
            if (out.length >= 12) return out;
          }
        }
        return out;
      },
      remediation: 'A leading zero makes an integer octal, which is easily mistaken for decimal. Write decimal constants without a leading zero; use an explicit named constant or 0x for bit patterns.' + CPP_NOTE,
    },
    // ---- Rule 1.3 / Dir 4.1: dangerous library functions (MISRA framing) ----
    {
      kind: 'finding', id: 'MISRA-012', category: 'misra', severity: 'high',
      title: 'gets() used (unbounded read, removed from C11)', cwe: 'CWE-242',
      compliance: ['MISRA C:2012 Rule 1.3', 'MISRA C:2012 Dir 4.1'],
      filePattern: C_EXT,
      pattern: callOf('gets'),
      remediation: 'gets() cannot be used safely and causes undefined behavior on overflow (banned by Rule 1.3 / Dir 4.1). Replace with fgets(buf, sizeof buf, stdin).' + CPP_NOTE,
    },
    {
      kind: 'finding', id: 'MISRA-013', category: 'misra', severity: 'medium',
      title: 'Unbounded string copy/format (strcpy/strcat/sprintf/vsprintf)', cwe: 'CWE-120',
      compliance: ['MISRA C:2012 Rule 1.3', 'MISRA C:2012 Dir 4.1'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('strcpy|strcat|sprintf|vsprintf'),
      maxReports: 15,
      remediation: 'Unbounded copies can overflow the destination, causing undefined behavior. Use bounded variants (strncpy with explicit termination, snprintf) and validate lengths.' + CPP_NOTE,
    },
    {
      kind: 'finding', id: 'MISRA-014', category: 'misra', severity: 'medium',
      title: 'scanf("%s") without a field-width limit', cwe: 'CWE-120',
      compliance: ['MISRA C:2012 Rule 1.3', 'MISRA C:2012 Dir 4.1'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      // %s (or %[...]) with no preceding width digits, in any scanf-family format string.
      pattern: /\b(sscanf|fscanf|scanf)\s*\([^)]*"[^"]*%(\*?)(s|\[)/,
      remediation: 'An unbounded %s conversion overflows the destination buffer. Specify a maximum field width (for example %63s for a 64-byte buffer) or parse with fgets.' + CPP_NOTE,
    },
    // ---- Rule 20.x: #pragma ----
    {
      kind: 'finding', id: 'MISRA-015', category: 'misra', severity: 'info',
      title: '#pragma directive used', cwe: null,
      compliance: ['MISRA C:2012 Rule 20.1'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      // _Pragma operator or #pragma at line start (allow leading whitespace), excluding the
      // very common include-guard pragma which is widely accepted.
      pattern: /^\s*(#\s*pragma\b(?!\s*once\b)|_Pragma\s*\()/,
      maxReports: 10,
      remediation: 'Most #pragma directives are implementation-defined. Document each pragma and its portability impact, or replace it with a standard mechanism where one exists.' + CPP_NOTE,
    },
    // ---- Rule 3.1: nested comment markers ----
    {
      kind: 'finding', id: 'MISRA-016', category: 'misra', severity: 'low',
      title: 'Nested comment sequence /* inside a comment', cwe: null,
      compliance: ['MISRA C:2012 Rule 3.1'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      maxReports: 8,
      check(file, ctx) {
        const out = [];
        const lines = (file && file.lines) || [];
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (typeof line !== 'string' || line.length > 4096) continue;
          // A single line that opens a comment and contains a second /* before any close,
          // e.g. "/* a /* b */". This is the safe, single-line detectable form of Rule 3.1.
          const first = line.indexOf('/*');
          if (first < 0) continue;
          const close = line.indexOf('*/', first + 2);
          const limit = close < 0 ? line.length : close;
          const second = line.indexOf('/*', first + 2);
          if (second >= 0 && second < limit) {
            out.push({ line: i + 1, excerpt: line, message: 'The character sequence /* appears within a comment' });
            if (out.length >= 8) break;
          }
        }
        return out;
      },
      remediation: 'The sequence /* inside a comment usually signals an accidentally commented-out block or a missing close. Remove the nested marker and verify the intended comment extent.' + CPP_NOTE,
    },
    // ---- Rule 21.7: <string.h> comparison/search not bounds-aware (advisory framing) ----
    {
      kind: 'finding', id: 'MISRA-017', category: 'misra', severity: 'low',
      title: 'atoi/atol/atoll/atof used (no error reporting)', cwe: 'CWE-20',
      compliance: ['MISRA C:2012 Rule 21.7'],
      filePattern: C_EXT, excludePattern: TEST_PATH,
      pattern: callOf('atoi|atol|atoll|atof'),
      maxReports: 10,
      remediation: 'The ato* conversions have undefined behavior on overflow and cannot report errors. Use strtol/strtoul/strtod with errno and endptr checking and validate the range.' + CPP_NOTE,
    },
    // ---- Rule 17.2 / general: recursion is hard to detect; skip. ----

    // ===================== CRITERIA =====================
    {
      kind: 'criterion', id: 'MISRA-C01', category: 'misra', weight: 3,
      label: 'A MISRA static-analysis checker is configured',
      reference: 'MISRA C:2012 compliance (Dir 1.1 / tooling)',
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'na', evidence: 'No analysis context available.' };
        if (!hasCSource(ctx)) return { status: 'na', evidence: 'No C/C++ source files present.' };
        const tool = h.anyContent(/\b(cppcheck[^\n]*--addon[^\n]*misra|cppcheck[^\n]*misra|misra\.py|pc[ -]?lint(\s*plus)?|pclp|helix\s*qac|\bqac\b|polyspace|coverity|\bldra\b|parasoft|c\/c\+\+test)\b/i);
        if (tool) return { status: 'pass', evidence: 'A MISRA-capable static analyzer is referenced in the project (CI, scripts, or config).' };
        return {
          status: 'fail',
          evidence: 'No MISRA static-analysis tool detected (cppcheck misra addon, PC-lint Plus, Helix QAC, Polyspace, Coverity, LDRA, Parasoft).',
          recommendation: 'Add a MISRA checker to CI. cppcheck with the --addon=misra addon is a free starting point; commercial options include Helix QAC, Polyspace, and LDRA.',
        };
      },
    },
    {
      kind: 'criterion', id: 'MISRA-C02', category: 'misra', weight: 2,
      label: 'Compiler runs in a strict, conforming mode (warnings as errors, fixed std)',
      reference: 'MISRA C:2012 Dir 4.1 / defensive compilation',
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'na', evidence: 'No analysis context available.' };
        if (!hasCSource(ctx)) return { status: 'na', evidence: 'No C/C++ source files present.' };
        const buildPaths = /(^|\/)(makefile|gnumakefile)$|\.(mk|cmake)$|cmakelists\.txt$/i;
        const werror = h.anyContent(/(-Werror\b|-Wall\b|-Wextra\b|-pedantic\b|treat[ _-]?warnings[ _-]?as[ _-]?errors)/i, buildPaths);
        const std = h.anyContent(/-std=(gnu|c)(99|11|17|18|2x)|-std=(gnu\+\+|c\+\+)(11|14|17|20)|CMAKE_C(XX)?_STANDARD/i, buildPaths);
        if (werror && std) return { status: 'pass', evidence: 'Build files enable strict warnings and pin a language standard.' };
        if (werror || std) {
          return {
            status: 'partial',
            evidence: werror ? 'Strict warning flags found, but no fixed language standard.' : 'A fixed language standard is set, but warnings are not treated as errors.',
            recommendation: 'Combine -Wall -Wextra -Werror -pedantic with an explicit -std (for example c11/c17) so nonconforming code fails the build.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No strict-mode compiler flags (-Wall/-Wextra/-Werror/-pedantic) or fixed -std found in build files.',
          recommendation: 'Enable -Wall -Wextra -Werror -pedantic and pin -std=c11 (or c17) in the Makefile/CMake configuration.',
        };
      },
    },
    {
      kind: 'criterion', id: 'MISRA-C03', category: 'misra', weight: 1,
      label: 'MISRA deviations are documented',
      reference: 'MISRA C:2012 Compliance: deviation procedure (Dir 1.1)',
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'na', evidence: 'No analysis context available.' };
        if (!hasCSource(ctx)) return { status: 'na', evidence: 'No C/C++ source files present.' };
        const file = h.find(/(^|\/)(deviations?|misra[-_ ]?deviations?|deviation[-_ ]?records?)\.(md|rst|txt|csv|adoc|yml|yaml)$/i);
        const text = h.anyContent(/MISRA\s+deviation|deviation\s+record|approved\s+deviation|\/\*\s*misra\b|cppcheck-suppress\s+misra/i);
        if (file.length) return { status: 'pass', evidence: 'Deviation record found: ' + file[0] + '.' };
        if (text) return { status: 'pass', evidence: 'MISRA deviation documentation referenced in the codebase.' };
        return {
          status: 'fail',
          evidence: 'No documented MISRA deviations found.',
          recommendation: 'Maintain a deviation record (deviations.md or equivalent) capturing each rule deviated from, the rationale, scope, and approver, as required by the MISRA compliance process.',
        };
      },
    },
    {
      kind: 'criterion', id: 'MISRA-C04', category: 'misra', weight: 2,
      label: 'No banned facilities used (dynamic memory, stdio, setjmp, goto)',
      reference: 'MISRA C:2012 Rules 21.3, 21.6, 21.4, 15.1',
      evaluate(ctx) {
        if (!hasCSource(ctx)) return { status: 'na', evidence: 'No C/C++ source files present.' };
        const findings = (ctx && ctx.findings) || [];
        const banned = ['MISRA-001', 'MISRA-002', 'MISRA-007', 'MISRA-009'];
        const hits = findings.filter(f => banned.includes(f.ruleId));
        if (!hits.length) return { status: 'pass', evidence: 'No dynamic-memory, stdio, setjmp, or goto findings in the scanned sources.' };
        const rules = Array.from(new Set(hits.map(f => f.ruleId))).sort().join(', ');
        return {
          status: hits.length <= 3 ? 'partial' : 'fail',
          evidence: hits.length + ' banned-facility finding(s) (' + rules + ').',
          recommendation: 'Remove or justify (via a documented deviation) each use of dynamic memory, <stdio.h>, setjmp/longjmp, and goto flagged in this category.',
        };
      },
    },
  ];

  // Shared helper: are there any C/C++ source files in the tree at all?
  function hasCSource(ctx) {
    try {
      if (!ctx || !ctx.helpers || typeof ctx.helpers.find !== 'function') return false;
      return ctx.helpers.find(C_EXT).length > 0;
    } catch (e) {
      return false;
    }
  }
})(globalThis);
