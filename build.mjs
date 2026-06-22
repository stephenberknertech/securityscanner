/* Builds the single-file distributable: dist/berkner-tech-security-scanner.html
   Usage: node build.mjs */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
let html = readFileSync(resolve(root, 'index.html'), 'utf8');

// inline the logo asset as a base64 data URI (header img src and favicon href)
const logoB64 = readFileSync(resolve(root, 'assets/berkner-logo.png')).toString('base64');
const logoData = 'data:image/png;base64,' + logoB64;
html = html.split('assets/berkner-logo.png').join(logoData);

// inline stylesheets
html = html.replace(/<link rel="stylesheet" href="([^"]+)">/g, (m, href) => {
  const css = readFileSync(resolve(root, href), 'utf8');
  return '<style>\n' + css + '\n</style>';
});

// inline scripts
html = html.replace(/<script src="([^"]+)"><\/script>/g, (m, src) => {
  const js = readFileSync(resolve(root, src), 'utf8');
  if (js.includes('</scr' + 'ipt>')) throw new Error(src + ' contains a closing script tag - cannot inline safely');
  return '<script>\n' + js + '\n</script>';
});

mkdirSync(resolve(root, 'dist'), { recursive: true });
const out = resolve(root, 'dist', 'berkner-tech-security-scanner.html');
writeFileSync(out, html);
console.log('Built ' + out + ' (' + Math.round(html.length / 1024) + ' KB)');
