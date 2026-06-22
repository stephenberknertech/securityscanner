/* Packages the WordPress plugin into dist/berkner-tech-security-scanner-plugin.zip.
   Writes ZIP entries with forward-slash separators and a top-level plugin folder, which is what
   WordPress expects. PowerShell 5.1 Compress-Archive writes backslash separators that WordPress
   on Linux cannot parse, which makes it report that the plugin file is missing from the archive.
   Usage: node package-plugin.mjs */
import { readFileSync, writeFileSync, readdirSync, statSync, mkdirSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';

const root = dirname(fileURLToPath(import.meta.url));
const pluginDir = resolve(root, 'wordpress-plugin');
const folderName = 'berkner-tech-security-scanner';
const srcDir = join(pluginDir, folderName);
const outPath = resolve(root, 'dist', 'berkner-tech-security-scanner-plugin.zip');

// ---- CRC32 ----
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// gather files recursively, relative to srcDir, with forward-slash paths
function walk(dir, base, out) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, base, out);
    else out.push(full);
  }
}
const absFiles = [];
walk(srcDir, srcDir, absFiles);
absFiles.sort();

const DOS_DATE = 0x0021; // 1980-01-01, a valid fixed timestamp (deterministic output)
const DOS_TIME = 0x0000;

const locals = [];
const central = [];
let offset = 0;

for (const abs of absFiles) {
  const rel = abs.slice(srcDir.length + 1).split('\\').join('/');
  const entryName = folderName + '/' + rel;
  const nameBuf = Buffer.from(entryName, 'utf8');
  const data = readFileSync(abs);
  const crc = crc32(data);
  const comp = deflateRawSync(data, { level: 9 });

  const lh = Buffer.alloc(30);
  lh.writeUInt32LE(0x04034b50, 0);   // local file header signature
  lh.writeUInt16LE(20, 4);           // version needed
  lh.writeUInt16LE(0, 6);            // flags
  lh.writeUInt16LE(8, 8);            // method: deflate
  lh.writeUInt16LE(DOS_TIME, 10);
  lh.writeUInt16LE(DOS_DATE, 12);
  lh.writeUInt32LE(crc, 14);
  lh.writeUInt32LE(comp.length, 18);
  lh.writeUInt32LE(data.length, 22);
  lh.writeUInt16LE(nameBuf.length, 26);
  lh.writeUInt16LE(0, 28);           // extra length
  locals.push(lh, nameBuf, comp);

  const ch = Buffer.alloc(46);
  ch.writeUInt32LE(0x02014b50, 0);   // central directory signature
  ch.writeUInt16LE(20, 4);           // version made by
  ch.writeUInt16LE(20, 6);           // version needed
  ch.writeUInt16LE(0, 8);            // flags
  ch.writeUInt16LE(8, 10);           // method
  ch.writeUInt16LE(DOS_TIME, 12);
  ch.writeUInt16LE(DOS_DATE, 14);
  ch.writeUInt32LE(crc, 16);
  ch.writeUInt32LE(comp.length, 20);
  ch.writeUInt32LE(data.length, 24);
  ch.writeUInt16LE(nameBuf.length, 28);
  ch.writeUInt16LE(0, 30);           // extra
  ch.writeUInt16LE(0, 32);           // comment
  ch.writeUInt16LE(0, 34);           // disk number start
  ch.writeUInt16LE(0, 36);           // internal attrs
  ch.writeUInt32LE(0, 38);           // external attrs
  ch.writeUInt32LE(offset, 42);      // local header offset
  central.push(ch, nameBuf);

  offset += lh.length + nameBuf.length + comp.length;
}

const centralBuf = Buffer.concat(central);
const localBuf = Buffer.concat(locals);
const eocd = Buffer.alloc(22);
eocd.writeUInt32LE(0x06054b50, 0);   // end of central directory signature
eocd.writeUInt16LE(0, 4);            // disk number
eocd.writeUInt16LE(0, 6);            // disk with central dir
eocd.writeUInt16LE(absFiles.length, 8);
eocd.writeUInt16LE(absFiles.length, 10);
eocd.writeUInt32LE(centralBuf.length, 12);
eocd.writeUInt32LE(localBuf.length, 16); // central dir offset
eocd.writeUInt16LE(0, 20);           // comment length

mkdirSync(resolve(root, 'dist'), { recursive: true });
writeFileSync(outPath, Buffer.concat([localBuf, centralBuf, eocd]));

console.log('Packaged ' + outPath);
for (const abs of absFiles) {
  const rel = abs.slice(srcDir.length + 1).split('\\').join('/');
  console.log('  ' + folderName + '/' + rel);
}
console.log('Size: ' + Math.round(statSync(outPath).size / 1024) + ' KB');
