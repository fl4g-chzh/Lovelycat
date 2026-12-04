const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '../frontend/index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const uiScript = fs.readFileSync(path.join(__dirname, '../frontend/lovely-ui.js'), 'utf8');
const importScript = fs.readFileSync(path.join(__dirname, '../frontend/lovely-file.js'), 'utf8');
const aliasSource = script.match(/const HASHCAT_V8_MODE_ALIASES = Object\.freeze\(\{[^]*?\}\);/)[0];
function functionSource(name) {
  const match = script.match(new RegExp('(?:async )?function ' + name + '\\([^]*?\\n\\}'));
  assert.ok(match, 'function exists: ' + name);
  return match[0];
}
function harness(major = 8) {
  const fields = new Map();
  const field = id => {
    if (!fields.has(id)) fields.set(id, { value: '', checked: false, disabled: false, dispatchEvent() {} });
    return fields.get(id);
  };
  const logs = [];
  const context = vm.createContext({
    $, Number, String, Date, BigInt, JSON, Event, setTimeout, clearTimeout,
    hashcatInfo: { major }, isV8: () => major >= 8,
    linesOf: value => String(value || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean),
    activeCredentialProfile: () => 'generic', log: (...args) => logs.push(args),
    setConsoleInputEnabled: () => {}, refreshSessions: () => {},
    finishJohnSuccess: async () => {}, finishHashcatSuccess: async () => {},
    procEventsReady: Promise.resolve(),
    uiGeneration: 0,
    lovelyUI: { beginTask: () => 1, finishTask() {}, setState() {}, updateMetrics() {} },
    runningId: null, launchPending: false, taskPreparing: false, pendingProcEvents: [], stopRequested: false,
    stopFallbackTimer: null, activeCrackContext: { engine: 'utility', label: 'test' }
  });
  function $(id) { return field(id); }
  const names = ['positional', 'formatCommand', 'buildModuleArgs', 'buildCredentialArgs', 'parsePositiveInt',
    'buildPerformanceArgs', 'buildMaskArgs', 'generateSessionName', 'ensureSessionName', 'buildArgs',
    'buildBenchmarkArgs', 'setRunState', 'startManagedRun', 'handleProcEvent'];
  vm.runInContext(names.map(functionSource).join('\n'), context);
  for (const [id, value] of Object.entries({ mode: '0', attack: '0', workload: '2', sessionName: 'test-session',
    credentialMode: 'auto', dictPath: 'D:\\word lists\\words.txt', associationSource: 'auto',
    associationPhases: 'words,rules', pcfgRuleset: 'default-passwords', feedName: 'wordlist' })) field(id).value = value;
  field('tableIdentity').checked = true;
  return {
    context, logs, field,
    set: (id, value) => { if (typeof value === 'boolean') field(id).checked = value; else field(id).value = value; },
    args: () => Array.from(context.buildArgs('D:\\targets\\hashes.txt')),
    run: name => Array.from(context[name]())
  };
}
function tail(args) { return args.slice(args.indexOf('D:\\targets\\hashes.txt')); }

test('dictionary rule picker appends distinct Windows paths in selection order', () => {
  const h = harness();
  vm.runInContext(functionSource('appendRuleFiles'), h.context);
  h.set('rulePath', 'D:\\Rule Packs\\first.rule');
  h.context.appendRuleFiles(['d:/rule packs/first.rule', 'D:\\Rule Packs\\second.rule']);
  const args = h.args();
  assert.deepEqual(args.flatMap((token, index) => token === '-r' ? [args[index + 1]] : []),
    ['D:\\Rule Packs\\first.rule', 'D:\\Rule Packs\\second.rule']);
  h.set('rulePath', '');
  assert(!h.args().includes('-r'));
});

test('John and the KeePass verifier report unsupported Hashcat rules', () => {
  const h = harness();
  vm.runInContext(['requireHashcatRuleSupport', 'buildJohnArgs', 'runKeePassRecovery'].map(functionSource).join('\n'), h.context);
  h.set('rulePath', 'example.rule');
  assert.throws(() => h.context.buildJohnArgs('hashes.txt', 'generic'), /John.*Hashcat/);
  return assert.rejects(h.context.runKeePassRecovery(), /KeePass.*Hashcat/);
});

test('all inline JavaScript compiles and every element ID is unique', () => {
  new vm.Script(script);
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
  assert.equal(new Set(ids).size, ids.length);
});
test('v8 legacy identifiers select existing canonical options without adding duplicate menu entries', () => {
  const expected = { 1310: '40009', 5200: '40011', 10000: '40022', 10900: '40024',
    20200: '40042', 20300: '40043', 20400: '40044', 28600: '40055', 37301: '40082' };
  for (const major of [8, 7]) {
    const options = Object.entries(expected).map(([old, current]) => ({ m: major >= 8 ? current : old }));
    options.push({ m: '0' }, { m: '1000' });
    let selected = '0';
    const nativeSelect = {};
    // Match HTMLSelectElement.value: an absent option clears the selection.
    Object.defineProperty(nativeSelect, 'value', {
      get: () => selected,
      set: value => { selected = options.some(option => option.m === String(value)) ? String(value) : ''; }
    });
    const context = vm.createContext({ $: () => nativeSelect, hashModeOptions: options,
      isV8: () => major >= 8, refreshModuleUi() {} });
    vm.runInContext([aliasSource, functionSource('canonicalHashMode'), functionSource('selectHashMode')].join('\n'), context);
    assert.equal(vm.runInContext('Object.keys(HASHCAT_V8_MODE_ALIASES).length', context), 74);
    for (const [old, current] of Object.entries(expected)) {
      context.selectHashMode(old);
      assert.equal(selected, major >= 8 ? current : old);
      if (major >= 8) { context.selectHashMode(current); assert.equal(selected, current); }
    }
    context.selectHashMode(0); assert.equal(selected, '0');
    assert.equal(options.length, Object.keys(expected).length + 2);
    assert.throws(() => context.selectHashMode('999999'), /清单中没有/);
    assert.equal(selected, '0', 'unknown identifiers do not clear the existing selection');
  }
  const setters = script.match(/\$\('mode'\)\.value\s*=(?!=)/g) || [];
  assert.equal(setters.length, 1, 'every programmatic mode selection goes through selectHashMode');
});
test('alias mapping matches the complete shipped official migration table', () => {
  const engineDir = process.env.HASHCAT_V8_DIR || path.join(__dirname, '../../engines/hashcat-8.0.0');
  const docPath = path.join(engineDir, 'docs/hashcat-hash-recipe.md');
  const official = fs.readFileSync(docPath, 'utf8');
  const pairs = [...official.matchAll(/^\| (\d+) \| (40\d+) \|/gm)].map(match => [match[1], match[2]]);
  assert.equal(pairs.length, 74);
  const actual = vm.runInNewContext(aliasSource + '\nJSON.stringify(HASHCAT_V8_MODE_ALIASES)');
  assert.deepEqual(JSON.parse(actual), Object.fromEntries(pairs));
});
test('page initialization loads configured engine before dynamic modes and version-specific UI', async () => {
  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
  const nodes = new Map();
  const makeNode = () => ({ value: '', checked: false, style: {}, dataset: {},
    classList: { toggle() {}, contains() { return false; } }, addEventListener() {}, removeEventListener() {}, appendChild() {}, append() {},
    replaceChildren() {}, setAttribute() {}, removeAttribute() {}, focus() {},
    querySelector: () => makeNode() });
  const getNode = id => {
    assert.ok(ids.has(id), 'DOM element exists: ' + id);
    if (!nodes.has(id)) nodes.set(id, makeNode());
    return nodes.get(id);
  };
  for (const [id, value] of Object.entries({ credentialProfile: 'auto', credentialMode: 'auto',
    attack: '0', engine: 'auto', associationSource: 'auto', mode: '0', workload: '2' })) getNode(id).value = value;
  const calls = [];
  const invoke = async (name, args) => {
    calls.push({ name, args });
    if (name === 'load_app_config') return { hashcatPath: 'E:\\engines\\v8', johnPath: '', workloadProfile: '3' };
    if (name === 'inspect_hashcat') return { version: 'v8.0.0', major: 8, modes: [{ m: '0', n: 'MD5' }, { m: '4000', n: 'Hash recipe' }] };
    if (name === 'list_hashcat_sessions') return [];
    throw new Error('Unexpected initialization command: ' + name);
  };
  const sandbox = vm.createContext({ document: { getElementById: getNode, querySelectorAll: () => [],
    createElement: () => makeNode(), createDocumentFragment: () => makeNode() },
    window: { __TAURI__: { tauri: { invoke }, dialog: {}, event: { listen: async () => {} } } },
    setTimeout: () => 1, clearTimeout() {} });
  for (const source of [uiScript, script, importScript]) vm.runInContext(source, sandbox);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls.map(c => c.name), ['load_app_config', 'inspect_hashcat', 'list_hashcat_sessions']);
  assert.equal(calls[1].args.cfg.hashcatPath, 'E:\\engines\\v8');
  assert.equal(getNode('engineVersion').textContent, 'Hashcat v8.0.0');
  assert.equal(getNode('workload').disabled, true);
  assert.match(getNode('mode').innerHTML, /Hash recipe/);
  assert.equal(getNode('btnRestoreSession').textContent, '预览恢复');
  assert.match(getNode('workloadHint').textContent, /接受但忽略 -w，固定使用原工作负载 3/);
});
test('same-name sessions retain distinct paths through selection, v8 preview and v7 restore', async () => {
  const sessions = [
    { name: 'same', path: 'E:\\engine\\same.restore', size: 300 },
    { name: 'same', path: 'D:\\profile\\sessions\\same.restore', size: 400 }
  ];
  for (const major of [8, 7]) {
    const h = harness(major);
    const calls = [], options = [];
    const select = h.field('restoreSession');
    select.value = sessions[1].path;
    select.replaceChildren = () => { options.length = 0; select.value = ''; };
    select.appendChild = option => { options.push(option); if (!select.value) select.value = option.value; };
    h.field('restorePreview').style = {};
    const selectedViews = [];
    h.context.switchAppView = name => selectedViews.push(name);
    h.field('outputTab').click = () => {};
    h.context.document = { createElement: () => ({}) };
    h.context.resumableSessions = [];
    h.context.invoke = async (command, args) => {
      calls.push({ command, args });
      if (command === 'list_hashcat_sessions') return sessions;
      if (command === 'preview_hashcat_restore') return { args: ['--restore-position'], cwd: 'D:\\profile', version: 720 };
      throw new Error('Unexpected command: ' + command);
    };
    h.context.startManagedRun = async (command, args) => { calls.push({ command, args }); };
    vm.runInContext(['selectedRestoreSession', 'updateSessionMeta', 'refreshSessions'].map(functionSource).join('\n'), h.context);
    const handlers = script.slice(script.indexOf("$('restoreSession').onchange ="), script.indexOf("$('btnResumePreview').onclick ="));
    vm.runInContext(handlers, h.context);
    await h.context.refreshSessions();
    assert.deepEqual(options.map(o => o.value), sessions.map(s => s.path));
    assert.deepEqual(options.map(o => o.textContent), ['same', 'same']);
    assert.equal(select.value, sessions[1].path);
    h.field('restoreSession').onchange();
    assert.equal(h.field('sessionName').value, 'same');
    assert.ok(h.field('sessionMeta').textContent.includes(sessions[1].path));
    await h.field('btnRestoreSession').onclick();
    const last = calls.at(-1);
    if (major === 8) {
      assert.equal(last.command, 'preview_hashcat_restore');
      assert.equal(last.args.path, sessions[1].path);
      assert.equal(h.context.restorePreviewData.path, sessions[1].path);
    } else {
      assert.equal(last.command, 'run_hashcat');
      assert.deepEqual(selectedViews, ['crack']);
      assert.deepEqual(Array.from(last.args.args.args), ['--session', 'same', '--restore-file-path', sessions[1].path, '--restore']);
    }
  }
});
test('v8 omits removed workload; v7 retains the configured profile', () => {
  assert.ok(!harness().args().includes('-w'));
  const v7 = harness(7); v7.set('workload', '3');
  assert.deepEqual(v7.run('buildPerformanceArgs'), ['-w', '3']);
});
test('legacy dictionary and hybrid argument ordering is unchanged', () => {
  const h = harness();
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', 'D:\\word lists\\words.txt']);
  h.set('attack', '7'); h.set('mask', '?d?d');
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', '?d?d', 'D:\\word lists\\words.txt']);
});
test('new attacks reject older engines', () => {
  for (const mode of ['4', '5', '8', '12']) {
    const h = harness(7); h.set('attack', mode);
    assert.throws(h.args, /需要 Hashcat v8/);
  }
});
test('PCFG uses bundled default and optional shape, hints, and lengths', () => {
  const h = harness(); h.set('attack', '4'); h.set('mask', '?1?1?1?1'); h.set('charset1', '?l');
  h.set('pcfgHintfile', 'D:\\hints file.txt'); h.set('pcfgHintwords', 'tom,sarah');
  h.set('pcfgMin', '4'); h.set('pcfgMax', '4');
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', 'default-passwords',
    'hintfile=D:\\hints file.txt', 'hintwords=tom,sarah', 'mask=?1?1?1?1', 'pwmin=4', 'pwmax=4']);
});
test('PCFG validates hints, charset use, lengths, and unsupported increment', () => {
  const h = harness(); h.set('attack', '4'); h.set('pcfgRuleset', 'hints');
  assert.throws(h.args, /提示词/); h.set('pcfgHintwords', 'tom');
  h.set('charset8', 'abc'); assert.throws(h.args, /mask=/); h.set('mask', '?8?8');
  h.set('incrementEnabled', true); assert.throws(h.args, /不支持 --increment/);
  h.set('incrementEnabled', false); h.set('pcfgMin', '8'); h.set('pcfgMax', '4');
  assert.throws(h.args, /最短长度不能大于/);
});
test('table attack preserves multi-file paths and validates single/identity', () => {
  const h = harness(); h.set('attack', '5');
  h.set('tablePaths', 'D:\\tables\\leet.table\nD:\\table space\\toggle.table');
  h.set('tableSingle', true);
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', 'D:\\word lists\\words.txt',
    'D:\\tables\\leet.table', 'D:\\table space\\toggle.table', 'identity=1', 'template=0', 'single=1']);
  h.set('tableIdentity', false); assert.throws(h.args, /single=1/);
});
test('feed arguments remain literal argv, not shell fragments', () => {
  const h = harness(); h.set('attack', '8'); h.set('feedArgs', 'D:\\a b\\words.txt\nvalue=a;echo nope');
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', 'wordlist', 'D:\\a b\\words.txt', 'value=a;echo nope']);
  h.set('feedArgs', '--outfile=unexpected'); assert.throws(h.args, /不能以 - 开头/);
  h.set('feedArgs', ''); h.set('feedName', '../bad'); assert.throws(h.args, /Feed 名称/);
});
test('association defaults to bounded phases and username remains explicit', () => {
  const h = harness(); h.set('attack', '9');
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', 'phases=words,rules']);
  assert.ok(!h.args().includes('--username'));
  h.set('usernameEnabled', true); assert.ok(h.args().includes('--username'));
  h.set('associationSource', 'dictionary');
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', 'D:\\word lists\\words.txt']);
});
test('mode 12 orders mask before wordlists and supports embedded q after w', () => {
  const h = harness(); h.set('attack', '12'); h.set('mask', '?w-?q?d'); h.set('dictPath2', 'D:\\right.txt');
  assert.deepEqual(tail(h.args()), ['D:\\targets\\hashes.txt', '?w-?q?d', 'D:\\word lists\\words.txt', 'D:\\right.txt']);
});
test('mode 12 refuses missing, repeated, escaped or reversed tokens and increment', () => {
  const h = harness(); h.set('attack', '12');
  for (const mask of ['?d?d', '??w', '?w?w']) { h.set('mask', mask); assert.throws(h.args, /一个 \?w/); }
  h.set('mask', '?q?w'); h.set('dictPath2', 'D:\\right.txt'); assert.throws(h.args, /必须位于/);
  h.set('mask', '?w?q?q'); assert.throws(h.args, /最多包含/);
  h.set('mask', '?w?q'); h.set('dictPath2', ''); assert.throws(h.args, /第二字典/);
  h.set('mask', '?w'); h.set('incrementEnabled', true); assert.throws(h.args, /不支持/);
});
test('v8 supports charset 8 and all-mode rules; old mask rules are rejected', () => {
  const h = harness(); h.set('attack', '3'); h.set('mask', '?8'); h.set('charset8', '?l?d');
  h.set('rulePath', 'D:\\a rule.rule\nD:\\b.rule'); h.set('rulesConcat', true);
  const args = h.args(); assert.ok(args.includes('-8')); assert.ok(args.includes('--rules-concat'));
  assert.equal(args.filter(x => x === '-r').length, 2);
  assert.equal(args[args.indexOf('-r') + 1], 'D:\\a rule.rule');
  const old = harness(7); old.set('attack', '3'); old.set('mask', '?d'); old.set('rulePath', 'a.rule');
  assert.throws(old.args, /仅支持字典/);
});
test('recipe required and preserved with username in shared module arguments', () => {
  const h = harness(); h.set('mode', '4000'); assert.throws(h.args, /recipe/);
  h.set('hashRecipe', 'sha256(md5(pass).salt)'); h.set('usernameEnabled', true);
  assert.deepEqual(h.run('buildModuleArgs'), ['--hash-recipe', 'sha256(md5(pass).salt)', '--username']);
  assert.ok(h.args().includes('sha256(md5(pass).salt)'));
});
test('Python module parameter 1 is plugin and parameter 2 is interpreter', () => {
  const h = harness(); h.set('mode', '73000'); h.set('bridgePlugin', 'D:\\my plugin.py'); h.set('bridgePython', 'D:\\Python\\python.exe');
  assert.deepEqual(h.run('buildModuleArgs'), ['--bridge-parameter1', 'D:\\my plugin.py', '--bridge-parameter2', 'D:\\Python\\python.exe']);
});
test('pure benchmark selects -B without conflicting -O', () => {
  const h = harness(); h.set('pureBenchmark', true); h.set('optimizedKernel', true);
  assert.deepEqual(h.run('buildBenchmarkArgs'), ['-B', '-m', '0']);
  const old = harness(7); old.set('pureBenchmark', true);
  assert.equal(old.run('buildBenchmarkArgs')[0], '-b');
});
test('module parameters are sent to both validation paths and result query', () => {
  assert.match(functionSource('prepareManualHash'), /options: buildModuleArgs\(\)/);
  assert.match(script, /hash: currentHash\.hash, options: buildModuleArgs\(\)/);
  assert.match(functionSource('finishHashcatSuccess'), /options: context\.moduleArgs \|\| \[\]/);
});
test('display-only and unrelated exits do not finish the active process', async () => {
  const h = harness(); h.context.runningId = 42;
  await h.context.handleProcEvent({ id: 0, kind: 'exit', line: '退出码 0' });
  await h.context.handleProcEvent({ id: 42, kind: 'display-only', line: '退出码 0' });
  assert.equal(h.context.runningId, 42);
});
test('an exit before the launch response is replayed and cannot leave phantom running state', async () => {
  const h = harness();
  h.context.invoke = async () => {
    h.context.pendingProcEvents.push({ id: 42, kind: 'exit', line: '退出码 2' });
    return 42;
  };
  await h.context.startManagedRun('run_hashcat', {});
  assert.equal(h.context.runningId, null); assert.equal(h.context.launchPending, false);
  assert.equal(h.field('btnKill').disabled, true);
  assert.ok(h.logs.some(([line]) => line.includes('用户中止')));
});
test('launch failures unlock controls and clear pending events', async () => {
  const h = harness(); h.context.invoke = async () => { throw new Error('spawn failed'); };
  await assert.rejects(h.context.startManagedRun('run_hashcat', {}), /spawn failed/);
  assert.equal(h.context.runningId, null); assert.equal(h.context.launchPending, false);
  assert.equal(h.field('btnCrack').disabled, false);
});
test('v8 error classes identify command, content and bridge failures', async () => {
  for (const [code, expected] of [[-2, '攻击命令'], [-12, '文件内容'], [-13, '插件错误']]) {
    const h = harness(); h.context.runningId = 9;
    await h.context.handleProcEvent({ id: 9, kind: 'exit', line: '退出码 ' + code });
    assert.ok(h.logs.some(([line]) => line.includes(expected)));
  }
});
