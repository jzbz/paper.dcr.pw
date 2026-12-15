'use strict';
// index.html is the file users run, and it is generated: this checks that the
// committed copy is byte for byte what the current sources build (after the
// pretest bundle step has regenerated src/engine.bundle.js). It fails when src/
// or a dependency changed and `npm run build` was not run, or when index.html
// was edited by hand.
const fs = require('fs');
const path = require('path');
const { assemble, output } = require('../build.js');

const root = path.join(__dirname, '..');
const built = assemble();
const committed = fs.readFileSync(output, 'utf8');
let failed = false;

console.log('\n== index.html is what the sources build ==');
if (built === committed) {
  console.log('  ✓ identical (' + Buffer.byteLength(built) + ' bytes)');
} else {
  failed = true;
  let i = 0;
  while (i < built.length && built[i] === committed[i]) i++;
  const line = built.slice(0, i).split('\n').length;
  console.log('  ✗ index.html differs from a fresh build from line ' + line +
    ' (built ' + Buffer.byteLength(built) + ' bytes, committed ' + Buffer.byteLength(committed) + '). Run `npm run build`.');
}

const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
const wantSpec = 'dcr-ts@' + pkg.devDependencies['dcr-ts'];
const totalBytes = Buffer.byteLength(built);
const fmtNum = (n) => n.toLocaleString('en-US');
const engineBytes = fs.statSync(path.join(root, 'src', 'engine.bundle.js')).size;
const wantKb = (totalBytes / 1024).toFixed(0) + ' KB';
const ogBuf = fs.readFileSync(path.join(root, 'og.png'));
const ogSigOk = ogBuf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
const ogW = ogSigOk ? ogBuf.readUInt32BE(16) : 0;
const ogH = ogSigOk ? ogBuf.readUInt32BE(20) : 0;
const ogSvg = fs.readFileSync(path.join(root, 'og.svg'), 'utf8');

for (const [label, ok] of [
  ['README names ' + wantSpec, readme.includes('`' + wantSpec + '`')],
  ['README headline size is ' + wantKb, readme.includes('— ' + wantKb + ',')],
  ['README engine bundle size is ' + fmtNum(engineBytes), readme.includes('| engine bundle | ' + fmtNum(engineBytes) + ' |')],
  ['README total size is ' + fmtNum(totalBytes), readme.includes('| **total** | **' + fmtNum(totalBytes) + '** |')],
  ['og.svg is a 1200x630 SVG source', ogSvg.includes('<svg ') && ogSvg.includes('viewBox="0 0 1200 630"')],
  ['og.png is a valid 1200x630 PNG', ogSigOk && ogW === 1200 && ogH === 630],
]) {
  if (ok) console.log('  ✓', label);
  else { failed = true; console.log('  ✗', label); }
}

process.exit(failed ? 1 : 0);
