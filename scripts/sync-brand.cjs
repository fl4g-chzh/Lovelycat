const fs = require('node:fs');
const path = require('node:path');

const source = process.argv[2];
if (!source) throw new Error('Usage: node scripts/sync-brand.cjs LOVELYCAT_ASSETS_OR_LOVELYHASHCAT_ICONS');
const project = path.join(__dirname, '..');
const toolbar = path.join(source, 'lovelycat-toolbar.png');
if (fs.existsSync(toolbar)) {
  const icon = path.join(source, 'lovelycat.ico');
  fs.accessSync(icon);
  fs.copyFileSync(toolbar, path.join(project, 'frontend/brand-icon.png'));
  for (const target of ['frontend/favicon.ico', 'src-tauri/icons/icon.ico']) {
    fs.copyFileSync(icon, path.join(project, target));
  }
  return;
}
const sizes = [16, 24, 32, 48, 64, 128, 256];
const images = sizes.map(size => {
  const data = fs.readFileSync(path.join(source, 'app_' + size + '.png'));
  if (!data.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'))
      || data.readUInt32BE(16) !== size || data.readUInt32BE(20) !== size) {
    throw new Error('Unexpected input image: ' + size);
  }
  return data;
});
const directory = Buffer.alloc(6 + 16 * sizes.length);
directory.writeUInt16LE(1, 2);
directory.writeUInt16LE(sizes.length, 4);
let offset = directory.length;
sizes.forEach((size, index) => {
  const entry = 6 + 16 * index;
  directory[entry] = directory[entry + 1] = size % 256;
  directory.writeUInt16LE(1, entry + 4);
  directory.writeUInt16LE(32, entry + 6);
  directory.writeUInt32LE(images[index].length, entry + 8);
  directory.writeUInt32LE(offset, entry + 12);
  offset += images[index].length;
});
fs.writeFileSync(path.join(project, 'src-tauri/icons/icon.ico'), Buffer.concat([directory, ...images]));
fs.copyFileSync(path.join(source, 'app_128.png'), path.join(project, 'frontend/brand-icon.png'));
