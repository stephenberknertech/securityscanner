/* Berkner Tech Security Scanner - multi-provider repository fetcher.
   Providers: GitHub, GitLab (gitlab.com + self-hosted), Bitbucket Cloud, Azure DevOps, Gitea/Codeberg.
   All fetching happens in the browser; only providers with CORS-enabled APIs work (the big clouds do). */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});

  const MAX_FILES = 400;
  const MAX_TOTAL_BYTES = 12 * 1024 * 1024;
  const MAX_FILE_BYTES = 400 * 1024;
  const MAX_LOCKFILE_BYTES = 2 * 1024 * 1024;
  const PER_DIR_SOURCE_CAP = 40;
  const CONCURRENCY = 8;
  const MAX_TREE_PAGES = 40;

  const SKIP_DIR_RE = /(^|\/)(node_modules|bower_components|\.git|__pycache__|\.venv|venv|site-packages|Pods|Carthage|\.idea|\.vscode|coverage)(\/|$)/i;
  const BINARY_EXT_RE = /\.(png|jpe?g|gif|webp|ico|icns|bmp|tiff?|svgz|woff2?|ttf|otf|eot|mp[34]|wav|ogg|flac|avi|mov|mkv|zip|gz|bz2|xz|7z|rar|jar|war|exe|dll|so|dylib|a|o|obj|bin|hex|uf2|elf|img|iso|pdf|docx?|xlsx?|pptx?|psd|ai|sketch|step|stp|stl|3mf|wrl|glb|fbx|pyc|class|der|p7b|mo|pack|idx|wasm|dat|db|sqlite3?|lockb)$/i;
  const LOCKFILE_RE = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Pipfile\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|go\.sum|packages\.lock\.json)$/i;

  const P0_RE = new RegExp([
    /(^|\/)(readme|security|license|licence|copying|changelog|changes|contributing|codeowners|governance|support)(\.[a-z]+)?$/i.source,
    /(^|\/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|pipfile|setup\.(py|cfg)|go\.mod|cargo\.toml|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gemfile|composer\.json|pubspec\.ya?ml|.*\.csproj|.*\.sln|mix\.exs|deno\.json|bun\.lockb?)$/i.source,
    /(^|\/)(dockerfile[^/]*|containerfile|docker-compose[^/]*\.ya?ml|makefile|cmakelists\.txt|platformio\.ini|prj\.conf|sdkconfig[^/]*|kconfig[^/]*|.*\.mk)$/i.source,
    /\.(tf|tfvars|toml|ini|cfg|conf|properties|plist|entitlements|env\.example|env\.sample|env\.template)$/i.source,
    /(^|\/)\.(github|gitlab-ci|circleci|travis)[^/]*(\/.*\.(ya?ml|yml))?$/i.source,
    /(^|\/)\.github\/(workflows|actions)\/.*\.ya?ml$/i.source,
    /(^|\/)(azure-pipelines[^/]*\.ya?ml|bitbucket-pipelines\.ya?ml|\.gitlab-ci\.ya?ml)$/i.source,
    /(^|\/)(\.gitignore|\.npmrc|\.eslintrc[^/]*|\.pre-commit-config\.yaml|renovate\.json5?|\.gitleaks\.toml|dependabot\.ya?ml)$/i.source,
    /(^|\/)androidmanifest\.xml$|(^|\/)info\.plist$|network_security_config\.xml$/i.source,
    /\.(kicad_pcb|kicad_sch|kicad_pro|sch|net|cir)$/i.source,
    /(sbom|cyclonedx|\.cdx)\.(json|xml)$|\.spdx(\.json)?$|(^|\/)bom\.(xml|json)$/i.source,
    /(^|\/)\.env(\.[a-z0-9.]+)?$/i.source,
    /\.(pem|key|p12|pfx|jks|keystore)$/i.source,
    /(^|\/)security\.txt$|(^|\/)\.well-known\//i.source,
  ].map(s => '(' + s + ')').join('|'), 'i');

  const P1_RE = /\.(c|h|cpp|hpp|cc|cxx|ino|pde|py|js|mjs|cjs|ts|jsx|tsx|go|rs|java|kt|kts|swift|m|mm|rb|php|cs|sh|bash|ps1|psm1|sql|html|htm|vue|svelte|scala|dart|lua|pl|r|ya?ml|json|xml|md|rst|adoc|txt|gradle|cmake|dts|dtsi|overlay|csv|proto|graphql|tfstate)$/i;

  function classify(path, size) {
    const base = path.split('/').pop();
    if (SKIP_DIR_RE.test(path)) return -1;
    if (BINARY_EXT_RE.test(base)) return -1;
    if (LOCKFILE_RE.test(path)) return size <= MAX_LOCKFILE_BYTES ? 0 : -1;
    if (size > MAX_FILE_BYTES) return -1; // unknown sizes arrive as 0 and pass; content length is re-checked after download
    if (P0_RE.test(path)) return 0;
    if (P1_RE.test(path)) return 1;
    return -1;
  }

  function selectFiles(tree, subdir) {
    const candidates = [];
    for (const item of tree) {
      if (item.type !== 'blob') continue;
      if (subdir && !(item.path === subdir || item.path.startsWith(subdir + '/'))) continue;
      const pri = classify(item.path, item.size || 0);
      if (pri >= 0) candidates.push({ path: item.path, size: item.size || 0, pri });
    }
    const p0 = candidates.filter(c => c.pri === 0);
    const p1 = candidates.filter(c => c.pri === 1)
      .sort((a, b) => (a.path.split('/').length - b.path.split('/').length) || a.path.localeCompare(b.path));
    const perDir = {};
    const selected = [...p0];
    let bytes = p0.reduce((s, c) => s + c.size, 0);
    for (const c of p1) {
      if (selected.length >= MAX_FILES || bytes + c.size > MAX_TOTAL_BYTES) break;
      const dir = c.path.slice(0, c.path.lastIndexOf('/') + 1) || '.';
      perDir[dir] = (perDir[dir] || 0) + 1;
      if (perDir[dir] > PER_DIR_SOURCE_CAP) continue;
      selected.push(c);
      bytes += c.size;
    }
    return selected;
  }

  function encPath(path) { return path.split('/').map(encodeURIComponent).join('/'); }
  function isBinary(text) { return text.indexOf(String.fromCharCode(0)) !== -1; }

  async function jsonOrThrow(res, provider, what) {
    if (res.ok) {
      const ct = (res.headers.get('content-type') || '').toLowerCase();
      if (ct.indexOf('json') === -1) {
        // e.g. Azure DevOps answers anonymous requests to private projects with an HTML sign-in page (HTTP 203)
        throw new Error(provider + ' returned a sign-in page instead of data. The repository is private or anonymous access is disabled. Add an access token under "Advanced" (for Azure DevOps, use a PAT with the Code Read scope, and the organization must allow public projects for anonymous scans).');
      }
      return res.json();
    }
    if (res.status === 401 || res.status === 403) {
      throw new Error(provider + ' denied access to ' + what + ' (HTTP ' + res.status + '). Private repositories need a token with read access. Open the Advanced section to add one. Rate limits can also cause this, and tokens raise them substantially.');
    }
    if (res.status === 404) {
      throw new Error('Repository not found on ' + provider + '. Check the URL. Private repositories require a token with read access.');
    }
    throw new Error(provider + ' API error while fetching ' + what + ' (HTTP ' + res.status + ').');
  }

  /* ---------------- URL parsing ---------------- */
  // returns { provider, host, label, segments..., branch, subdir } or null
  function parseRepoUrl(input) {
    let s = String(input || '').trim();
    if (!s) return null;
    s = s.replace(/^git\+/, '').replace(/^git@([^:]+):/, 'https://$1/');
    if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
    let u;
    try { u = new URL(s); } catch (e) { return null; }
    const host = u.hostname.toLowerCase();
    const segs = u.pathname.replace(/\/+$/, '').split('/').filter(Boolean).map(decodeURIComponent);
    const strip = x => x.replace(/\.git$/i, '');

    // Azure DevOps: dev.azure.com/{org}/{project}/_git/{repo} or {org}.visualstudio.com/[{collection}/]{project}/_git/{repo}
    if (host === 'dev.azure.com' || host.endsWith('.visualstudio.com')) {
      const gi = segs.indexOf('_git');
      if (gi < 1 || gi + 1 >= segs.length) return null;
      const repo = strip(segs[gi + 1]);
      const project = segs[gi - 1];
      const org = host === 'dev.azure.com' ? segs[0] : host.split('.')[0];
      if (host === 'dev.azure.com' && gi < 2) return null;
      let branch = null;
      const version = u.searchParams.get('version');
      if (version && /^GB/.test(version)) branch = version.slice(2);
      return { provider: 'azure', host, org, project, repo, branch, subdir: null, label: org + '/' + project + '/' + repo };
    }

    // Bitbucket Cloud: bitbucket.org/{workspace}/{repo}[/src/{branch}[/subdir]]
    if (host === 'bitbucket.org' || host === 'www.bitbucket.org') {
      if (segs.length < 2) return null;
      const ws = segs[0], repo = strip(segs[1]);
      let branch = null, subdir = null;
      if (segs[2] === 'src' && segs[3]) {
        branch = segs[3];
        if (segs.length > 4) subdir = segs.slice(4).join('/');
      }
      return { provider: 'bitbucket', host: 'bitbucket.org', workspace: ws, repo, branch, subdir, label: ws + '/' + repo };
    }

    // GitHub: github.com/{owner}/{repo}[/tree|blob/{branch}[/subdir]]
    if (host === 'github.com' || host === 'www.github.com') {
      if (segs.length < 2) return null;
      const owner = segs[0], repo = strip(segs[1]);
      let branch = null, subdir = null;
      if ((segs[2] === 'tree' || segs[2] === 'blob') && segs[3]) {
        branch = segs[3];
        if (segs.length > 4) subdir = segs.slice(4).join('/');
      }
      return { provider: 'github', host: 'github.com', owner, repo, branch, subdir, label: owner + '/' + repo };
    }

    // GitLab (gitlab.com, self-hosted gitlab.*): /group[/subgroup...]/project[/-/(tree|blob)/{branch}[/subdir]]
    if (host === 'gitlab.com' || host === 'www.gitlab.com' || /(^|\.)gitlab\./.test(host)) {
      const dash = segs.indexOf('-');
      let projSegs = dash >= 0 ? segs.slice(0, dash) : segs.slice();
      let branch = null, subdir = null;
      if (dash >= 0 && (segs[dash + 1] === 'tree' || segs[dash + 1] === 'blob') && segs[dash + 2]) {
        branch = segs[dash + 2];
        if (segs.length > dash + 3) subdir = segs.slice(dash + 3).join('/');
      }
      if (projSegs.length < 2) return null;
      projSegs = projSegs.map(strip);
      const projectPath = projSegs.join('/');
      return { provider: 'gitlab', host: host.replace(/^www\./, ''), projectPath, repo: projSegs[projSegs.length - 1], branch, subdir, label: projectPath };
    }

    // Gitea / Forgejo / Codeberg: /{owner}/{repo}[/src/branch/{branch}[/subdir]]
    if (host === 'codeberg.org' || /(^|\.)(gitea|forgejo)\./.test(host)) {
      if (segs.length < 2) return null;
      const owner = segs[0], repo = strip(segs[1]);
      let branch = null, subdir = null;
      if (segs[2] === 'src' && segs[3] === 'branch' && segs[4]) {
        branch = segs[4];
        if (segs.length > 5) subdir = segs.slice(5).join('/');
      }
      return { provider: 'gitea', host, owner, repo, branch, subdir, label: owner + '/' + repo };
    }

    // Unknown host with owner/repo shape (no dots in first segment of a bare "owner/repo" string is handled below)
    if (segs.length >= 2) {
      const owner = segs[0], repo = strip(segs[1]);
      return { provider: 'auto', host, owner, repo, projectPath: segs.map(strip).join('/'), branch: null, subdir: null, label: host + '/' + owner + '/' + repo };
    }
    return null;
  }

  // bare "owner/repo" shorthand resolves to GitHub
  function parseShorthand(input) {
    const m = String(input || '').trim().match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
    if (!m) return null;
    return { provider: 'github', host: 'github.com', owner: m[1], repo: m[2].replace(/\.git$/i, ''), branch: null, subdir: null, label: m[1] + '/' + m[2] };
  }

  /* ---------------- provider adapters ----------------
     Each adapter: { name, headers(token), meta(p,h), tree(p,h,branch) -> {entries:[{path,size,type}],truncated}, file(p,h,branch,path) -> text|null } */

  const adapters = {
    github: {
      name: 'GitHub',
      headers(token) {
        const h = { Accept: 'application/vnd.github+json' };
        if (token) h.Authorization = 'Bearer ' + token;
        return h;
      },
      async meta(p, h) {
        const res = await fetch('https://api.github.com/repos/' + p.owner + '/' + p.repo, { headers: h });
        if ((res.status === 403 || res.status === 429) && res.headers.get('x-ratelimit-remaining') === '0') {
          const reset = res.headers.get('x-ratelimit-reset');
          const mins = reset ? Math.max(1, Math.ceil((Number(reset) * 1000 - Date.now()) / 60000)) : null;
          throw new Error('GitHub API rate limit reached' + (mins ? ' (resets in ~' + mins + ' min)' : '') + '. Add a read-only token under "Advanced" to raise the limit from 60 to 5,000 requests/hour.');
        }
        const m = await jsonOrThrow(res, 'GitHub', 'repository metadata');
        return {
          fullName: m.full_name, description: m.description || '', defaultBranch: m.default_branch || 'main',
          stars: m.stargazers_count || 0, license: m.license ? m.license.spdx_id : null, topics: m.topics || [],
          htmlUrl: m.html_url, visibility: m.private ? 'private' : 'public',
        };
      },
      async tree(p, h, branch) {
        const res = await fetch('https://api.github.com/repos/' + p.owner + '/' + p.repo + '/git/trees/' + encodeURIComponent(branch) + '?recursive=1', { headers: h });
        const data = await jsonOrThrow(res, 'GitHub', 'file tree');
        return { entries: (data.tree || []).map(t => ({ path: t.path, size: t.size || 0, type: t.type === 'blob' ? 'blob' : 'tree' })), truncated: !!data.truncated };
      },
      async file(p, h, branch, path, token) {
        let res;
        if (token) {
          res = await fetch('https://api.github.com/repos/' + p.owner + '/' + p.repo + '/contents/' + encPath(path) + '?ref=' + encodeURIComponent(branch),
            { headers: { Accept: 'application/vnd.github.raw+json', Authorization: 'Bearer ' + token } });
        } else {
          res = await fetch('https://raw.githubusercontent.com/' + p.owner + '/' + p.repo + '/' + encodeURIComponent(branch) + '/' + encPath(path));
        }
        return res.ok ? res.text() : null;
      },
    },

    gitlab: {
      name: 'GitLab',
      headers(token) { return token ? { Authorization: 'Bearer ' + token } : {}; },
      api(p) { return 'https://' + p.host + '/api/v4/projects/' + encodeURIComponent(p.projectPath); },
      async meta(p, h) {
        const res = await fetch(this.api(p), { headers: h });
        const m = await jsonOrThrow(res, 'GitLab', 'project metadata');
        return {
          fullName: m.path_with_namespace || p.projectPath, description: m.description || '',
          defaultBranch: m.default_branch || 'main', stars: m.star_count || 0,
          license: null, topics: m.topics || m.tag_list || [],
          htmlUrl: m.web_url || ('https://' + p.host + '/' + p.projectPath),
          visibility: m.visibility || 'public',
        };
      },
      async tree(p, h, branch) {
        const entries = [];
        let page = 1, truncated = false;
        while (page && page <= MAX_TREE_PAGES) {
          const res = await fetch(this.api(p) + '/repository/tree?recursive=true&per_page=100&ref=' + encodeURIComponent(branch) + '&page=' + page, { headers: h });
          const arr = await jsonOrThrow(res, 'GitLab', 'file tree');
          for (const t of arr) entries.push({ path: t.path, size: 0, type: t.type === 'blob' ? 'blob' : 'tree' });
          const next = res.headers.get('x-next-page');
          page = next ? Number(next) : 0;
          if (page > MAX_TREE_PAGES) truncated = true;
        }
        return { entries, truncated };
      },
      async file(p, h, branch, path) {
        const res = await fetch(this.api(p) + '/repository/files/' + encodeURIComponent(path) + '/raw?ref=' + encodeURIComponent(branch), { headers: h });
        return res.ok ? res.text() : null;
      },
    },

    bitbucket: {
      name: 'Bitbucket',
      headers(token) {
        if (!token) return {};
        return token.indexOf(':') >= 0
          ? { Authorization: 'Basic ' + btoa(token) }          // username:app_password
          : { Authorization: 'Bearer ' + token };               // repo/workspace access token
      },
      api(p) { return 'https://api.bitbucket.org/2.0/repositories/' + encodeURIComponent(p.workspace) + '/' + encodeURIComponent(p.repo); },
      async meta(p, h) {
        const res = await fetch(this.api(p), { headers: h });
        const m = await jsonOrThrow(res, 'Bitbucket', 'repository metadata');
        return {
          fullName: m.full_name || (p.workspace + '/' + p.repo), description: m.description || '',
          defaultBranch: (m.mainbranch && m.mainbranch.name) || 'master', stars: 0, license: null, topics: [],
          htmlUrl: (m.links && m.links.html && m.links.html.href) || ('https://bitbucket.org/' + p.workspace + '/' + p.repo),
          visibility: m.is_private ? 'private' : 'public',
        };
      },
      async tree(p, h, branch) {
        const entries = [];
        let url = this.api(p) + '/src/' + encodeURIComponent(branch) + '/?max_depth=50&pagelen=100&fields=' + encodeURIComponent('values.path,values.type,values.size,next');
        let pages = 0, truncated = false;
        while (url && pages++ < MAX_TREE_PAGES) {
          const res = await fetch(url, { headers: h });
          const data = await jsonOrThrow(res, 'Bitbucket', 'file tree');
          for (const v of data.values || []) {
            if (v.type === 'commit_file') entries.push({ path: v.path, size: v.size || 0, type: 'blob' });
          }
          url = data.next || null;
          if (url && pages >= MAX_TREE_PAGES) truncated = true;
        }
        return { entries, truncated };
      },
      async file(p, h, branch, path) {
        const res = await fetch(this.api(p) + '/src/' + encodeURIComponent(branch) + '/' + encPath(path), { headers: h });
        return res.ok ? res.text() : null;
      },
    },

    azure: {
      name: 'Azure DevOps',
      headers(token) { return token ? { Authorization: 'Basic ' + btoa(':' + token) } : {}; },
      api(p) {
        const base = p.host === 'dev.azure.com' ? 'https://dev.azure.com/' + encodeURIComponent(p.org) : 'https://' + p.host;
        return base + '/' + encodeURIComponent(p.project) + '/_apis/git/repositories/' + encodeURIComponent(p.repo);
      },
      async meta(p, h) {
        const res = await fetch(this.api(p) + '?api-version=7.1', { headers: h });
        const m = await jsonOrThrow(res, 'Azure DevOps', 'repository metadata');
        return {
          fullName: p.org + '/' + p.project + '/' + (m.name || p.repo), description: (m.project && m.project.description) || '',
          defaultBranch: (m.defaultBranch || 'refs/heads/main').replace(/^refs\/heads\//, ''),
          stars: 0, license: null, topics: [],
          htmlUrl: m.webUrl || ('https://dev.azure.com/' + p.org + '/' + p.project + '/_git/' + p.repo),
          visibility: (m.project && m.project.visibility) || 'unknown',
        };
      },
      async tree(p, h, branch) {
        const res = await fetch(this.api(p) + '/items?recursionLevel=Full&versionDescriptor.version=' + encodeURIComponent(branch) + '&versionDescriptor.versionType=branch&api-version=7.1',
          { headers: Object.assign({ Accept: 'application/json' }, h) });
        const data = await jsonOrThrow(res, 'Azure DevOps', 'file tree');
        const entries = [];
        for (const v of data.value || []) {
          if (v.isFolder || v.gitObjectType === 'tree') continue;
          entries.push({ path: String(v.path || '').replace(/^\//, ''), size: v.size || 0, type: 'blob' });
        }
        return { entries, truncated: false };
      },
      async file(p, h, branch, path) {
        const res = await fetch(this.api(p) + '/items?path=' + encodeURIComponent('/' + path) + '&versionDescriptor.version=' + encodeURIComponent(branch) + '&versionDescriptor.versionType=branch&api-version=7.1&download=true',
          { headers: Object.assign({ Accept: 'text/plain' }, h) });
        return res.ok ? res.text() : null;
      },
    },

    gitea: {
      name: 'Gitea/Codeberg',
      headers(token) { return token ? { Authorization: 'token ' + token } : {}; },
      api(p) { return 'https://' + p.host + '/api/v1/repos/' + encodeURIComponent(p.owner) + '/' + encodeURIComponent(p.repo); },
      async meta(p, h) {
        const res = await fetch(this.api(p), { headers: h });
        const m = await jsonOrThrow(res, 'Gitea', 'repository metadata');
        return {
          fullName: m.full_name || (p.owner + '/' + p.repo), description: m.description || '',
          defaultBranch: m.default_branch || 'main', stars: m.stars_count || 0, license: null, topics: [],
          htmlUrl: m.html_url || ('https://' + p.host + '/' + p.owner + '/' + p.repo),
          visibility: m.private ? 'private' : 'public',
        };
      },
      async tree(p, h, branch) {
        const res = await fetch(this.api(p) + '/git/trees/' + encodeURIComponent(branch) + '?recursive=true', { headers: h });
        const data = await jsonOrThrow(res, 'Gitea', 'file tree');
        return {
          entries: (data.tree || []).map(t => ({ path: t.path, size: t.size || 0, type: t.type === 'blob' ? 'blob' : 'tree' })),
          truncated: !!data.truncated,
        };
      },
      async file(p, h, branch, path) {
        const res = await fetch(this.api(p) + '/raw/' + encPath(path) + '?ref=' + encodeURIComponent(branch), { headers: h });
        return res.ok ? res.text() : null;
      },
    },
  };

  /* ---------------- orchestrator ---------------- */
  async function fetchWithAdapter(adapter, parsed, token, onProgress) {
    const progress = onProgress || function () {};
    const headers = adapter.headers(token);

    progress('meta', 0, 'Looking up repository on ' + adapter.name + '...');
    const meta = await adapter.meta(parsed, headers);
    const branch = parsed.branch || meta.defaultBranch || 'main';

    progress('tree', 0, 'Listing repository files...');
    const t = await adapter.tree(parsed, headers, branch);
    const tree = t.entries;
    const blobs = tree.filter(x => x.type === 'blob');

    const selected = selectFiles(tree, parsed.subdir);
    progress('files', 0, 'Downloading ' + selected.length + ' relevant files...');

    const files = new Map();
    let done = 0, failed = 0;
    const queue = selected.slice();
    async function worker() {
      while (queue.length) {
        const item = queue.shift();
        try {
          const content = await adapter.file(parsed, headers, branch, item.path, token);
          const cap = LOCKFILE_RE.test(item.path) ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES * 1.5;
          if (content !== null && !isBinary(content) && content.length <= cap) {
            files.set(item.path, { path: item.path, content });
          } else if (content === null) failed++;
        } catch (e) { failed++; }
        done++;
        progress('files', done / Math.max(1, selected.length), 'Downloading files... ' + done + '/' + selected.length);
      }
    }
    await Promise.all(Array.from({ length: CONCURRENCY }, worker));

    return {
      repo: {
        provider: adapter.name,
        owner: parsed.owner || parsed.workspace || parsed.org || (parsed.projectPath ? parsed.projectPath.split('/')[0] : ''),
        name: parsed.repo,
        fullName: meta.fullName, description: meta.description, branch, subdir: parsed.subdir || null,
        stars: meta.stars, license: meta.license, topics: meta.topics, htmlUrl: meta.htmlUrl,
        defaultBranch: meta.defaultBranch, visibility: meta.visibility,
      },
      tree, files,
      stats: {
        treeFiles: blobs.length, selected: selected.length, downloaded: files.size, failed,
        truncated: !!t.truncated,
        bytes: Array.from(files.values()).reduce((s, f) => s + f.content.length, 0),
      },
    };
  }

  BT.repo = {
    parseRepoUrl(input) { return parseShorthand(input) || parseRepoUrl(input); },
    _adapters: adapters,
    _selectFiles: selectFiles,
    async fetchRepo({ url, token, onProgress }) {
      const parsed = BT.repo.parseRepoUrl(url);
      if (!parsed) throw new Error('Could not parse that repository URL. Supported: GitHub, GitLab, Bitbucket, Azure DevOps (dev.azure.com/org/project/_git/repo), and Gitea/Codeberg.');

      if (parsed.provider !== 'auto') {
        try {
          return await fetchWithAdapter(adapters[parsed.provider], parsed, token, onProgress);
        } catch (e) {
          if (e instanceof TypeError) {
            throw new Error(adapters[parsed.provider].name + ' could not be reached from the browser (network or CORS restriction). Cloud-hosted ' +
              adapters[parsed.provider].name + ' works; self-hosted instances usually block cross-origin requests, so run the scanner from the same host or use a CORS proxy you control.');
          }
          throw e;
        }
      }

      // unknown host: try GitLab-style API, then Gitea-style
      const glParsed = Object.assign({}, parsed, { provider: 'gitlab' });
      try { return await fetchWithAdapter(adapters.gitlab, glParsed, token, onProgress); }
      catch (e1) {
        const gtParsed = Object.assign({}, parsed, { provider: 'gitea' });
        try { return await fetchWithAdapter(adapters.gitea, gtParsed, token, onProgress); }
        catch (e2) {
          throw new Error('Unrecognized hosting provider at ' + parsed.host + '. Tried GitLab and Gitea APIs without success. The instance may block cross-origin requests (CORS) or use a different platform. Supported providers: GitHub, GitLab, Bitbucket, Azure DevOps, Gitea/Codeberg.');
        }
      }
    },
  };
  BT.github = BT.repo; // back-compat alias
})(globalThis);
