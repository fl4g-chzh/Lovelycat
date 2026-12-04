// Run: node tests/hashcat-v8-smoke.mjs [--gpu] [--engine PATH] [--device ID]
// All passwords/hashes below are public synthetic fixtures, never user data.
// --gpu adds three tiny, runtime-limited GPU attacks; no benchmark is run.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const workspace = path.dirname(project);
const options = process.argv.slice(2);
const value = (flag, fallback) => {
  const index = options.indexOf(flag);
  if (index < 0) return fallback;
  assert(options[index + 1] && !options[index + 1].startsWith('--'), `${flag} needs a value`);
  return options[index + 1];
};
const engine = path.resolve(value('--engine', path.join(workspace, 'engines', 'hashcat-8.0.0', 'hashcat.exe')));
assert(existsSync(engine), `Engine missing: ${engine}`);
const artifacts = path.join(workspace, '.v8-reference');
mkdirSync(artifacts, { recursive: true });
const runDirectory = mkdtempSync(path.join(artifacts, 'smoke-'));
const cache = path.join(runDirectory, 'cache');
mkdirSync(cache);
const fixture = (name, contents) => {
  const file = path.join(runDirectory, name);
  writeFileSync(file, contents, 'utf8');
  return file;
};
const words = fixture('words.txt', 'cat\ndog\n');
const secondWords = fixture('second-words.txt', 'sun\nmoon\n');
const table = fixture('tiny.table', 'a\t@\n');
const hints = fixture('hints.txt', 'tom\nsarah\n');
const knownWords = fixture('known-words.txt', 'not-the-answer\npassword\n');
const md5 = '5f4dcc3b5aa765d61d8327deb882cf99'; // password
const ntlm = '8846f7eaee8fb117ad06bdd830b7586c'; // password, UTF-16LE MD4
assert.equal(createHash('md5').update('password').digest('hex'), md5);
const md5File = fixture('md5.hash', `${md5}\n`);
const ntlmFile = fixture('ntlm.hash', `${ntlm}\n`);
const recipeFile = fixture('recipe.hash', `${md5}\n`);
const results = [];
const common = ['--quiet', '--logfile-disable', '--restore-disable', '--cache-path', cache];
const lines = text => text.trim().split(/\r?\n/).filter(Boolean);
const sameCandidates = (actual, expected) => assert.deepEqual(lines(actual).sort(), [...expected].sort());

function execute(name, args, check, timeout = 30000) {
  const started = Date.now();
  const command = [engine, ...args];
  const child = spawnSync(engine, args, {
    cwd: path.dirname(engine), encoding: 'utf8', windowsHide: true,
    timeout, maxBuffer: 8 * 1024 * 1024, shell: false,
    env: { ...process.env, TEMP: runDirectory, TMP: runDirectory },
  });
  const result = {
    name, command, exitCode: child.status, signal: child.signal,
    durationMs: Date.now() - started, stdout: child.stdout || '', stderr: child.stderr || '',
    error: child.error?.message || null, passed: false,
  };
  try {
    assert.equal(result.error, null);
    check(result);
    result.passed = true;
  } catch (error) { result.failure = error.message; }
  results.push(result);
  writeFileSync(path.join(runDirectory, 'results.json'), JSON.stringify({ engine, runDirectory, results }, null, 2));
  console.log(`${result.passed ? 'PASS' : 'FAIL'} ${name}: exit=${result.exitCode} (${result.durationMs} ms)`);
  if (!result.passed) console.log(result.failure, result.stderr, result.stdout.slice(0, 1500));
  return result;
}
const ok = result => assert.equal(result.exitCode, 0, result.stderr);

execute('version', ['--version'], result => {
  ok(result); assert.match(result.stdout, /v8\./);
});
execute('full-hash-mode-list', ['-hh'], result => {
  ok(result);
  const section = result.stdout.split(/- \[ Hash Modes \] -/i)[1]?.split(/- \[/)[0];
  assert(section, 'Missing dedicated hash mode section');
  const modes = new Map();
  for (const line of section.split(/\r?\n/)) {
    const match = line.match(/^\s*(\d+)\s*\|\s*([^|]+)\|\s*(.+)$/);
    if (match) modes.set(Number(match[1]), { name: match[2].trim(), category: match[3].trim() });
  }
  assert(modes.size > 500, `Unexpectedly short mode list: ${modes.size}`);
  assert.equal(modes.get(0)?.name, 'MD5');
  assert.equal(modes.get(1000)?.name, 'NTLM');
  assert.match(modes.get(4000)?.name || '', /Hash Recipe/);
  assert(modes.has(40070), 'Missing v8 PBKDF1-SHA1 mode');
  result.hashModeCount = modes.size;
});
execute('pcfg-default-stdout', [...common, '--stdout', '-a', '4', '--limit', '16'], result => {
  ok(result); assert.equal(lines(result.stdout).length, 16);
});
execute('pcfg-hints-inline-stdout', [...common, '--stdout', '-a', '4', 'hints', 'hintwords=tom,sarah', '--limit', '16'], result => {
  ok(result);
  const candidates = lines(result.stdout);
  assert(candidates.includes('tom') && candidates.includes('sarah'));
  assert(candidates.every(candidate => /tom|sarah/i.test(candidate)));
});
execute('pcfg-hints-file-stdout', [...common, '--stdout', '-a', '4', 'hints', `hintfile=${hints}`, '--limit', '16'], result => {
  ok(result); sameCandidates(result.stdout, lines(results.find(item => item.name === 'pcfg-hints-inline-stdout').stdout));
});
execute('table-stdout', [...common, '--stdout', '-a', '5', words, table], result => {
  ok(result); sameCandidates(result.stdout, ['cat', 'c@t', 'dog']);
});
execute('generic-wordlist-stdout', [...common, '--stdout', '-a', '8', 'wordlist', words], result => {
  ok(result); sameCandidates(result.stdout, ['cat', 'dog']);
});
execute('hybrid12-one-wordlist-stdout', [...common, '--stdout', '-a', '12', '?w?d', words], result => {
  ok(result); sameCandidates(result.stdout, ['cat', 'dog'].flatMap(word => Array.from({ length: 10 }, (_, digit) => `${word}${digit}`)));
});
execute('hybrid12-two-wordlists-stdout', [...common, '--stdout', '-a', '12', '?w-?q!', words, secondWords], result => {
  ok(result); sameCandidates(result.stdout, ['cat-sun!', 'cat-moon!', 'dog-sun!', 'dog-moon!']);
});
const seedPot = fixture('recipe-preflight.pot', `${md5}:password\n`);
execute('recipe4000-show-preflight', [...common, '-m', '4000', '--hash-recipe', 'md5(pass)', recipeFile, '--show', '--potfile-path', seedPot], result => {
  ok(result); assert.match(result.stdout, /:password/);
});

if (options.includes('--gpu')) {
  const gpu = ['--backend-ignore-cuda', '-d', value('--device', '1'), '-w', '1', '--runtime', '10'];
  for (const [name, mode, file, extra] of [
    ['gpu-md5', '0', md5File, []],
    ['gpu-ntlm', '1000', ntlmFile, []],
    ['gpu-recipe4000', '4000', recipeFile, ['--hash-recipe', 'md5(pass)']],
  ]) {
    const output = path.join(runDirectory, `${name}.out`);
    const pot = path.join(runDirectory, `${name}.pot`);
    execute(name, [...common, ...gpu, '-m', mode, ...extra, '-a', '0', file, knownWords,
      '--potfile-path', pot, '--outfile', output, '--outfile-format', '2'], result => {
      ok(result); assert.equal(readFileSync(output, 'utf8').trim(), 'password');
    }, 60000);
    if (existsSync(pot)) execute(`${name}-show`, [...common, '-m', mode, ...extra, file,
      '--show', '--potfile-path', pot], result => { ok(result); assert.match(result.stdout, /:password/); });
  }
}
console.log(`Artifacts: ${runDirectory}`);
console.log(`${results.filter(result => result.passed).length}/${results.length} passed`);
process.exitCode = results.some(result => !result.passed) ? 1 : 0;
