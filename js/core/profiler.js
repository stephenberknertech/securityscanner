/* Berkner Tech Security Scanner - product profiler: detects what kind of product the repo is */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});

  const PROFILE_LABELS = {
    embedded: 'Embedded / Firmware', hardware: 'Hardware (PCB/Schematics)', radio: 'Radio / Wireless',
    android: 'Android App', ios: 'iOS App', 'web-frontend': 'Web Frontend', backend: 'Backend / API',
    cloud: 'Cloud / IaC', containers: 'Containers / Orchestration', desktop: 'Desktop App',
    'connected-product': 'Connected Product (IoT)', docs: 'Engineering Documentation',
    native: 'Native C / C++',
  };

  function anyPath(paths, re) { return paths.some(p => re.test(p)); }

  function readPkgJson(helpers) {
    try {
      const raw = helpers.read('package.json');
      return raw ? JSON.parse(raw) : null;
    } catch (e) { return null; }
  }

  function depsOf(pkg) {
    if (!pkg) return {};
    return Object.assign({}, pkg.dependencies, pkg.devDependencies, pkg.peerDependencies);
  }

  BT.profiler = {
    PROFILE_LABELS,
    detect({ tree, files, repo, helpers }) {
      // helpers optional - build a minimal ctx if not given
      if (!helpers) {
        const ctx = BT.engine.makeContext({ tree, files, repo });
        helpers = ctx.helpers;
      }
      const paths = (tree || []).map(t => t.path);
      const lower = paths.map(p => p.toLowerCase());
      const set = new Set();
      const evidence = {};
      const add = (id, why) => { set.add(id); (evidence[id] = evidence[id] || []).push(why); };

      // --- Embedded / firmware ---
      if (anyPath(lower, /(^|\/)platformio\.ini$/)) add('embedded', 'platformio.ini');
      if (anyPath(lower, /\.(ino|pde)$/)) add('embedded', 'Arduino sketches (.ino)');
      if (anyPath(lower, /(^|\/)(prj\.conf|sdkconfig(\.defaults)?|kconfig)$/)) add('embedded', 'Zephyr/ESP-IDF config');
      if (anyPath(lower, /\.(dts|dtsi|overlay)$/)) add('embedded', 'device tree sources');
      if (anyPath(lower, /freertos/)) add('embedded', 'FreeRTOS references');
      if (anyPath(lower, /\.(ioc|uvprojx|uvoptx|ewp|eww)$/)) add('embedded', 'MCU IDE project files');
      if (anyPath(lower, /(^|\/)(esp-idf|components\/esp|zephyr)\//)) add('embedded', 'embedded SDK directories');
      if (helpers.anyContent(/arm-none-eabi|xtensa-esp32|riscv(32|64)-unknown|avr-gcc|--specs=nano\.specs/i)) add('embedded', 'cross-compiler toolchain');
      if (helpers.anyContent(/#include\s*[<"](freertos|zephyr|esp_system|stm32[a-z0-9]*\.h|nrf\.h|avr\/io\.h|pico\/stdlib)/i)) add('embedded', 'MCU SDK includes');

      // --- Hardware (schematics / PCB) ---
      if (anyPath(lower, /\.(kicad_pcb|kicad_sch|kicad_pro|sch|brd|schdoc|pcbdoc|fz|fzz)$/)) add('hardware', 'EDA design files');
      if (anyPath(lower, /\.(gbr|gbl|gtl|gts|gbs|gto|gbo|drl|gerber)$/)) add('hardware', 'Gerber fabrication outputs');
      if (anyPath(lower, /(^|\/)(gerbers?|pcb|schematics?)\//)) add('hardware', 'hardware design directories');
      if (anyPath(lower, /(^|\/)bom.*\.(csv|xlsx|md)$/)) add('hardware', 'bill of materials');

      // --- Mobile ---
      if (anyPath(lower, /(^|\/)androidmanifest\.xml$/)) add('android', 'AndroidManifest.xml');
      if (helpers.anyContent(/com\.android\.(application|library)/, /build\.gradle(\.kts)?$/i)) add('android', 'Android Gradle plugin');
      if (anyPath(lower, /\.xcodeproj|\.xcworkspace|(^|\/)podfile$|\.pbxproj$/)) add('ios', 'Xcode project');
      if (anyPath(lower, /(^|\/)info\.plist$/) && anyPath(lower, /\.(swift|m|mm|pbxproj)$/)) add('ios', 'Info.plist + native sources');

      // --- Web frontend / backend (via package manifests & frameworks) ---
      const pkg = readPkgJson(helpers);
      const npmDeps = depsOf(pkg);
      const has = n => Object.prototype.hasOwnProperty.call(npmDeps, n);
      if (['react', 'vue', 'svelte', '@angular/core', 'next', 'nuxt', 'vite', 'astro', 'gatsby'].some(has)) add('web-frontend', 'JS framework in package.json');
      if (!set.has('web-frontend') && anyPath(lower, /\.(html|css)$/) && anyPath(lower, /\.(js|ts|jsx|tsx)$/)) add('web-frontend', 'HTML/CSS/JS sources');
      if (['express', 'koa', 'fastify', '@nestjs/core', 'hapi'].some(has)) add('backend', 'Node server framework');
      if (helpers.anyContent(/\b(django|flask|fastapi|tornado|bottle)\b/i, /(requirements.*\.txt|pyproject\.toml|pipfile|setup\.(py|cfg))$/i)) add('backend', 'Python web framework');
      if (helpers.anyContent(/spring-boot|jakarta\.servlet|javax\.servlet/i, /(pom\.xml|build\.gradle(\.kts)?)$/i)) add('backend', 'Java web framework');
      if (helpers.anyContent(/github\.com\/(gin-gonic\/gin|labstack\/echo|gofiber\/fiber|gorilla\/mux)/, /go\.(mod|sum)$/)) add('backend', 'Go web framework');
      if (anyPath(lower, /(^|\/)(gemfile)$/) && helpers.anyContent(/gem ['"]rails['"]/)) add('backend', 'Ruby on Rails');
      if (helpers.anyContent(/laravel\/framework|symfony\//, /composer\.json$/)) add('backend', 'PHP framework');
      if (anyPath(lower, /\.(php|asp|aspx)$/)) add('backend', 'server-side scripts');

      // --- Cloud / IaC / containers ---
      if (anyPath(lower, /\.tf$|\.tfvars$/)) add('cloud', 'Terraform');
      if (anyPath(lower, /(^|\/)serverless\.ya?ml$|(^|\/)template\.ya?ml$|cloudformation/)) add('cloud', 'serverless/CloudFormation');
      if (helpers.anyContent(/awstemplateformatversion/i, /\.(ya?ml|json)$/)) add('cloud', 'CloudFormation template');
      if (anyPath(lower, /(^|\/)(\.github\/workflows)\//)) add('cloud', 'CI/CD workflows');
      if (anyPath(lower, /(^|\/)dockerfile|docker-compose.*\.ya?ml$|(^|\/)containerfile$/)) add('containers', 'Docker assets');
      if (helpers.anyContent(/^\s*apiVersion:\s*(apps\/v1|v1|batch\/v1|networking)/m, /\.(ya?ml)$/) &&
          helpers.anyContent(/^\s*kind:\s*(Deployment|Service|Pod|StatefulSet|DaemonSet|Ingress)/m, /\.(ya?ml)$/)) add('containers', 'Kubernetes manifests');
      if (anyPath(lower, /(^|\/)(charts?|helm)\//) && anyPath(lower, /values\.ya?ml$/)) add('containers', 'Helm charts');

      // --- Desktop ---
      if (has('electron')) add('desktop', 'Electron');
      if (anyPath(lower, /\.(csproj|sln)$/) && helpers.anyContent(/<usewpf>true|<usewindowsforms>true/i)) add('desktop', 'WPF/WinForms');

      // --- Radio: only meaningful for physical products ---
      const RADIO_RE = /\b(wi-?fi|bluetooth|\bble\b|zigbee|z-wave|lorawan?|802\.15\.4|802\.11|nrf2[45]\w*|nrf5[23]\w*|esp32|esp8266|cc1101|cc25\d\d|sx12[67]\d|rfm9\d|sub-?ghz|2\.4\s?ghz|868\s?mhz|915\s?mhz|antenna|rf\s?module|nfc|rfid)\b/i;
      if (set.has('embedded') || set.has('hardware')) {
        if (helpers.anyContent(RADIO_RE) || RADIO_RE.test(paths.join('\n'))) add('radio', 'radio/wireless technology referenced');
      }

      // --- Connected product (EU Data Act scope): physical product that generates & shares data ---
      const NET_RE = /\b(mqtt|coap|aws.?iot|azure.?iot|iot.?hub|google.?cloud.?iot|telemetry|http(s)?:\/\/|wifi(client|server)|ethernetclient|socket\s*\(|ble.*(notify|characteristic))\b/i;
      if ((set.has('embedded') || set.has('hardware')) && (set.has('radio') || helpers.anyContent(NET_RE))) {
        add('connected-product', 'physical product with connectivity/telemetry');
      }

      // --- Native C / C++ (MISRA, safety-critical) ---
      if (anyPath(lower, /\.(c|h|cpp|hpp|cc|cxx|ino|pde)$/)) add('native', 'C/C++ source files');

      // --- Docs ---
      const mdCount = lower.filter(p => /\.(md|rst|adoc|txt)$/.test(p)).length;
      if (mdCount >= 3 || anyPath(lower, /(^|\/)(docs?|documentation|datasheets?|manuals?)\//) || anyPath(lower, /\.pdf$/)) add('docs', 'engineering documentation');

      // --- Languages (for display) ---
      const langCounts = {};
      const LANG = { c: 'C', h: 'C/C++', cpp: 'C++', hpp: 'C++', cc: 'C++', py: 'Python', js: 'JavaScript', ts: 'TypeScript', jsx: 'React', tsx: 'React', go: 'Go', rs: 'Rust', java: 'Java', kt: 'Kotlin', swift: 'Swift', m: 'Obj-C', rb: 'Ruby', php: 'PHP', cs: 'C#', sh: 'Shell', ps1: 'PowerShell', tf: 'Terraform', ino: 'Arduino', dart: 'Dart', lua: 'Lua', scala: 'Scala', vue: 'Vue', svelte: 'Svelte', sql: 'SQL', html: 'HTML' };
      for (const p of lower) {
        const ext = p.split('.').pop();
        if (LANG[ext]) langCounts[LANG[ext]] = (langCounts[LANG[ext]] || 0) + 1;
      }
      const languages = Object.entries(langCounts).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k]) => k);

      const detected = Array.from(set).map(id => ({ id, label: PROFILE_LABELS[id] || id, evidence: (evidence[id] || []).slice(0, 3).join('; ') }));
      return { set, detected, languages };
    },
  };
})(globalThis);
