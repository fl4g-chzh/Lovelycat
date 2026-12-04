const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs/promises');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const root = path.join(__dirname, '..');
const target = path.join(root, 'target', 'gui-check');
const diskOnly = process.argv.includes('--disk-forensics-only');
const guideOnly = process.argv.includes('--guide-only');
const standalone = diskOnly || guideOnly;
const [engineDir, johnDir = ''] = process.argv.slice(2).filter(value => !value.startsWith('--'));
assert(standalone || engineDir, 'Usage: node tests/lovely-layout.cjs HASHCAT_DIRECTORY [JOHN_DIRECTORY] or --guide-only or --disk-forensics-only');

async function waitFor(check, description) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const result = await check();
    if (result) return result;
    await delay(200);
  }
  throw new Error('Timeout: ' + description);
}

async function debugPort(profile) {
  for (const base of [profile, path.join(profile, 'EBWebView')]) {
    try {
      const contents = await fs.readFile(path.join(base, 'DevToolsActivePort'), 'utf8');
      const value = Number(contents.split(/\r?\n/)[0]);
      if (Number.isInteger(value) && value > 0 && value <= 65535) return value;
    } catch (error) {
      if (!['ENOENT', 'EBUSY', 'EPERM'].includes(error.code)) throw error;
    }
  }
}

async function connect(url) {
  const socket = new WebSocket(url);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  let sequence = 0;
  const pending = new Map();
  const exceptions = [];
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.method === 'Runtime.exceptionThrown') {
      const error = message.params.exceptionDetails;
      exceptions.push(error.exception?.description ?? error.text);
    }
    const callback = pending.get(message.id);
    if (callback) callback(message);
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++sequence;
    const timeout = setTimeout(() => { pending.delete(id); reject(new Error(method + ' timed out')); }, 15000);
    pending.set(id, (message) => {
      clearTimeout(timeout);
      pending.delete(id);
      if (message.error) reject(new Error(message.error.message));
      else resolve(message.result);
    });
    socket.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async (expression) => {
    const reply = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (reply.exceptionDetails) throw new Error(reply.exceptionDetails.exception?.description ?? reply.exceptionDetails.text);
    return reply.result.value;
  };
  await send('Runtime.enable');
  return { send, evaluate, exceptions, close: () => socket.close() };
}

async function main() {
  await fs.mkdir(target, { recursive: true });
  const temp = await fs.mkdtemp(path.join(target, 'session-'));
  const runtimePath = path.join('Lovelycat', 'resources', 'forensics-v1');
  const runtimeLink = path.join(temp, runtimePath);
  let linked = false;
  try {
    if (standalone) {
      const runtime = process.env.LOVELYCAT_RUNTIME_DIR || path.join(root, runtimePath);
      await fs.access(path.join(runtime, 'python.exe'));
      await fs.mkdir(path.dirname(runtimeLink), { recursive: true });
      await fs.symlink(runtime, runtimeLink, 'junction');
      linked = true;
    }
    await runSession(temp);
  } finally {
    if (linked) await fs.unlink(runtimeLink);
    assert.equal(path.dirname(temp), target);
    await fs.rm(temp, { force: true, recursive: true, maxRetries: 10, retryDelay: 150 });
  }
}

async function runSession(temp) {
  const profile = path.join(temp, 'profile');
  const app = path.join(temp, 'hashcat-gui-rs.exe');
  await fs.copyFile(path.join(root, 'target', 'release', 'hashcat-gui-rs.exe'), app);
  await fs.writeFile(path.join(temp, 'hashcat-gui-config.json'), JSON.stringify({ hashcatPath: standalone ? '' : path.resolve(engineDir), johnPath: johnDir, workloadProfile: '3', optimizationLevel: true }));
  const cwd = standalone ? path.join(temp, 'shortcut-start-in') : temp;
  if (standalone) await fs.mkdir(cwd);
  const child = spawn(app, [], { cwd, windowsHide: true, stdio: 'ignore', env: { ...process.env, WEBVIEW2_USER_DATA_FOLDER: profile, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: '--remote-debugging-port=0 --remote-debugging-address=127.0.0.1' } });
  const stopped = new Promise((resolve, reject) => { child.once('exit', resolve); child.once('error', reject); });
  let client;
  try {
    const port = await waitFor(() => debugPort(profile), 'isolated WebView2 debugging port');
    const page = await waitFor(async () => {
      const list = await fetch('http://127.0.0.1:' + port + '/json/list').then(response => response.json());
      return list.find(entry => entry.type === 'page' && /tauri\.localhost/.test(entry.url));
    }, 'packaged Tauri page');
    client = await connect(page.webSocketDebuggerUrl);
    await waitFor(() => client.evaluate("document.readyState === 'complete' && document.querySelector('#guideHashText')?.checkVisibility()"), 'default direct hash guide');
    if (guideOnly) {
      await checkGuide(client, temp);
      return;
    }
    if (diskOnly) {
      await checkDiskForensics(client, temp);
      return;
    }
    await waitFor(() => client.evaluate('typeof hashcatInfo === "object" && !!hashcatInfo?.modes?.length'), 'frontend engine discovery');
    await client.evaluate("document.querySelector('[data-view=crack]').click()");
    const engine = await client.evaluate(`(async () => {
      const invoke = window.__TAURI__.tauri.invoke;
      const cfg = await invoke('load_app_config');
      const info = await invoke('inspect_hashcat', { cfg });
      return { version: info.version, modes: info.modes.length, frontendModes: hashModeOptions.length, ruleCount: info.ruleFiles.length, bestRule: info.ruleFiles.find(rule => rule.name === 'best66.rule')?.path };
    })()`);
    assert(engine.modes > 0);
    assert.equal(engine.frontendModes, engine.modes);
    assert(engine.ruleCount > 0);
    assert(engine.bestRule && path.isAbsolute(engine.bestRule), 'expected absolute best66.rule path from engine');
    assert.equal(path.basename(engine.bestRule), 'best66.rule');
    const layout = await client.evaluate(`(() => {
      const bounds = (selector) => document.querySelector(selector).getBoundingClientRect();
      const left = bounds('#left'), right = bounds('#right'), dock = bounds('.output-dock');
      return { title: document.title, width: innerWidth, height: innerHeight, initialScroll: document.querySelector('.workspace-columns').scrollTop, left: left.width, right: right.width, separate: right.left >= left.right, dockBelow: dock.top >= bounds('.workspace-columns').bottom - 2, fits: document.documentElement.scrollWidth <= innerWidth + 1 };
    })()`);
    assert(layout.title.includes('LovelyHashcat'));
    assert.equal(await client.evaluate("document.getElementById('mode').value"), '0');
    assert(layout.left > layout.right && layout.separate && layout.dockBelow && layout.fits, JSON.stringify(layout));
    const modeReport = await client.evaluate('(' + checkModeLayout.toString() + ')()');
    assert.equal(modeReport.length, 10);
    assert.deepEqual(client.exceptions, []);
    console.log(JSON.stringify({ modeLayouts: modeReport, conditionalFields: 'passed', draftIsolation: 'passed' }));
    if (process.argv.includes('--hash-preview-only')) {
      await checkHashPreviews(client);
      return;
    }
    if (process.argv.includes('--path-drop-only')) {
      await checkPathDrop(client, temp, child.pid);
      return;
    }
    if (process.argv.includes('--settings-only')) {
      await checkSettings(client, temp, engine.modes);
      return;
    }
    if (process.argv.includes('--window-controls-only')) {
      await checkWindowControls(client, port, page.id, child.pid);
      await client.evaluate('setTimeout(() => document.querySelector(".window-dot[data-action=close]").click(), 50); true');
      await Promise.race([stopped, delay(5000)]);
      assert.notEqual(child.exitCode, null, 'red dot closes the main window');
      client.close();
      client = null;
      console.log('Main red close button: passed');
      return;
    }
    if (process.argv.includes('--appearance-only')) {
      await checkAppearance(client);
      return;
    }
    if (process.argv.includes('--mode-layout-only')) return;
    const selection = await client.evaluate(`(() => {
      const query = document.getElementById('modeSearch');
      const matches = document.getElementById('modeMatches');
      const select = document.getElementById('mode');
      const choose = (text) => {
        query.value = text;
        query.dispatchEvent(new Event('input'));
        const choice = matches.querySelector('button');
        if (!choice) throw new Error('No search result for ' + text);
        choice.click();
        return select.value;
      };
      return [choose('40100'), choose('PANAMA'), choose('0')];
    })()`);
    assert.deepEqual(selection, ['40100', '40100', '0']);
    const rules = await client.evaluate(`(() => {
      const preset = document.getElementById('rulePreset');
      const add = document.getElementById('btnAddRule');
      const field = document.getElementById('rulePath');
      const dictionary = document.getElementById('dictPath');
      const previousDictionary = dictionary.value;
      dictionary.value = 'preview words.txt';
      try {
        const before = { value: field.value, preset: preset.value, canAdd: !add.disabled, hasArgument: buildArgs('preview.hash').includes('-r') };
        const expected = ${JSON.stringify(engine.bestRule)};
        const choices = Array.from(preset.options).filter(option => option.value);
        preset.value = expected;
        preset.dispatchEvent(new Event('change'));
        if (preset.value !== expected || add.disabled) throw new Error('Built-in rule selection is unavailable');
        add.click();
        const once = field.value;
        add.click();
        const twice = field.value;
        const args = buildArgs('preview.hash');
        const index = args.indexOf('-r');
        const flags = args.filter(arg => arg === '-r').length;
        document.getElementById('btnClearRules').click();
        return { before, choices: choices.length, once, twice, flags, ruleArgument: index >= 0 ? args[index + 1] : null, cleared: field.value === '' && !buildArgs('preview.hash').includes('-r') };
      } finally {
        dictionary.value = previousDictionary;
      }
    })()`);
    assert.deepEqual(rules.before, { value: '', preset: '', canAdd: false, hasArgument: false });
    assert.equal(rules.choices, engine.ruleCount);
    assert.equal(rules.once, engine.bestRule);
    assert.equal(rules.twice, engine.bestRule);
    assert.equal(rules.flags, 1);
    assert.equal(rules.ruleArgument, engine.bestRule);
    assert(rules.cleared);
    const fixture = path.join(temp, 'text fixture.txt');
    const rule = path.join(temp, 'text fixture.rule');
    const exported = path.join(temp, 'transformed text.txt');
    const samples = ['A b!', ' ', '<&>'];
    await fs.writeFile(fixture, samples.join('\n') + '\n');
    await fs.writeFile(rule, ':\nu\n');
    const inputs = { fixture, rule, exported, samples };
    const texts = await client.evaluate(`(async ({ fixture, rule, exported, samples }) => {
      const byId = (id) => document.getElementById(id);
      const groups = {};
      for (const type of ['digits', 'lower', 'upper', 'symbols']) {
        byId('ruleSampleSet').value = type;
        byId('ruleSampleSet').dispatchEvent(new Event('change'));
        groups[type] = Array.from(byId('ruleCharacter').options).slice(0, -1).map(item => item.value).join('');
      }
      byId('ruleCharacter').value = ' ';
      byId('ruleCharacter').dispatchEvent(new Event('change'));
      const space = byId('ruleSample').value;
      byId('rulePath').value = rule;
      byId('rulePath').dispatchEvent(new Event('input'));
      const cfg = await window.__TAURI__.tauri.invoke('load_app_config');
      const previews = [];
      for (const sample of samples) {
        byId('ruleSample').value = sample;
        byId('ruleSample').dispatchEvent(new Event('input'));
        await byId('btnRulePreview').onclick();
        const view = Array.from(byId('ruleOutputs').children).map(item => item.textContent);
        const result = await window.__TAURI__.tauri.invoke('preview_rule_words', { cfg, rules: [rule], concat: false, sample });
        previews.push({ view, ...result });
      }
      byId('dictPath').value = '';
      await byId('btnSaveRuleWords').onclick();
      const missingInput = byId('ruleSaveStatus').textContent;
      byId('dictPath').value = fixture;
      const summary = await window.__TAURI__.tauri.invoke('export_rule_words', { cfg, rules: [rule], concat: false, dictionary: byId('dictPath').value, destination: exported });
      byId('dictPath').value = '';
      byId('btnClearRules').click();
      return { groups, space, previews, missingInput, summary };
    })(${JSON.stringify(inputs)})`);
    assert.equal(texts.groups.digits, '0123456789');
    assert.equal(texts.groups.lower, 'abcdefghijklmnopqrstuvwxyz');
    assert.equal(texts.groups.upper, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    assert.equal(texts.groups.symbols, Array.from({ length: 95 }, (_, index) => String.fromCharCode(32 + index)).filter(value => !/[a-z0-9]/i.test(value)).join(''));
    assert.equal(texts.space, ' ');
    assert(texts.missingInput.includes('字典'));
    for (const [index, preview] of texts.previews.entries()) {
      const visible = [samples[index], samples[index].toUpperCase()];
      const expected = visible.map(word => word === ' ' ? '$HEX[20]' : word);
      assert.equal(preview.truncated, false);
      assert.deepEqual(preview.words, expected);
      assert.deepEqual(preview.view, visible.map(word => word.replaceAll(' ', '␠')));
    }
    const bytes = await fs.readFile(exported);
    const lines = bytes.toString('utf8').split(/\r?\n/);
    assert.equal(lines.pop(), '');
    assert.deepEqual(lines, texts.previews.flatMap(result => result.words));
    assert.equal(texts.summary.lines, lines.length);
    assert.equal(texts.summary.bytes, bytes.length);
    await client.evaluate("document.getElementById('btnRuleManual').onclick()");
    await client.evaluate("document.getElementById('btnRuleManual').onclick()");
    const manuals = await waitFor(async () => {
      const pages = await fetch('http://127.0.0.1:' + port + '/json/list').then(response => response.json());
      const matches = pages.filter(item => item.type === 'page' && new URL(item.url).pathname === '/rule-manual.html');
      return matches.length && matches;
    }, 'independent manual window');
    assert.equal(manuals.length, 1);
    assert.notEqual(manuals[0].id, page.id);
    const manual = await connect(manuals[0].webSocketDebuggerUrl);
    try {
      await waitFor(() => manual.evaluate("document.querySelector('h1')?.textContent === 'Hashcat 规则手册'"), 'manual content');
      assert.deepEqual(manual.exceptions, []);
      await manual.evaluate('setTimeout(() => window.__TAURI__.window.appWindow.close(), 50); true');
    } finally { manual.close(); }
    console.log(JSON.stringify({ characterGroups: Object.keys(texts.groups), sampleCount: samples.length, exportedLines: texts.summary.lines, exportedBytes: texts.summary.bytes, manualWindowCount: manuals.length }));
    console.log(JSON.stringify({ engineRuleCount: engine.ruleCount, exampleRule: engine.bestRule, defaultEmpty: true, manualSelection: true, deduplicated: true, argumentBoundary: true, cleared: true }));
    assert.equal(layout.initialScroll, 0, 'fresh workspace starts at the control panel');
    const tabs = await client.evaluate(`(() => {
      const toggle = (tab, section) => {
        document.getElementById(tab).click();
        return document.getElementById(tab).getAttribute('aria-selected') === 'true' && document.getElementById(section).checkVisibility();
      };
      return toggle('resultsTab', 'resultsPanel') && toggle('outputTab', 'outputPanel');
    })()`);
    assert(tabs, 'output/results panels must switch');
    await client.evaluate("document.querySelector('.workspace-columns').scrollTo(0, 0); scrollTo(0, 0); new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
    assert.deepEqual(client.exceptions, []);
    const screenshot = path.join(target, 'lovely-layout.png');
    const image = await client.send('Page.captureScreenshot', { format: 'png' });
    await fs.writeFile(screenshot, Buffer.from(image.data, 'base64'));
    console.log(JSON.stringify({ engine, layout, selection, ruleControls: 'passed', tabs, pageExceptions: client.exceptions.length, screenshot }, null, 2));
  } finally {
    if (client) {
      await client.evaluate('setTimeout(() => window.__TAURI__.window.appWindow.close(), 50); true').catch(() => {});
      client.close();
    }
    await Promise.race([stopped, delay(1500)]);
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await stopped;
  }
}

async function checkPathDrop(client, temp, processId) {
  const first = path.join(temp, '样本 01.txt');
  const second = path.join(temp, '样本 02.rule');
  await Promise.all([fs.writeFile(first, 'first'), fs.writeFile(second, 'second')]);
  const read = id => client.evaluate('document.getElementById(' + JSON.stringify(id) + ').value');
  async function drop(id, paths) {
    const point = await client.evaluate(`(async () => {
      const target = document.getElementById(${JSON.stringify(id)});
      target.scrollIntoView({ block: 'center', inline: 'nearest' });
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const bounds = target.getBoundingClientRect();
      const left = bounds.x + bounds.width / 2, top = bounds.y + bounds.height / 2;
      if (!target.contains(document.elementFromPoint(left, top))) throw new Error('Drop field is obscured: ' + target.id);
      return [left, top].map(value => Math.round(value * devicePixelRatio));
    })()`);
    const result = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass',
      '-File', path.join(__dirname, 'native-file-drop.ps1'), '-ProcessId', String(processId),
      '-ClientX', String(point[0]), '-ClientY', String(point[1]), '-PathsJson', JSON.stringify(paths)
    ], { windowsHide: true, timeout: 15000, encoding: 'utf8' });
    assert.equal(JSON.parse(result).effect, 1);
  }
  await drop('filePath', [first]);
  await waitFor(async () => await read('filePath') === first, 'native file drop with Unicode and spaces');
  await drop('btnPickDict', [second]);
  await waitFor(async () => await read('dictPath') === second, 'picker button beside the target field');
  await drop('rulePath', [first, second]);
  await waitFor(async () => await read('rulePath') === [first, second].join('\n'), 'multiple rules');
  await drop('rulePath', [second]);
  assert.equal(await read('rulePath'), [first, second].join('\n'));
  await drop('dictPath', [first, second]);
  assert.equal(await read('dictPath'), second);
  await client.evaluate("document.querySelector('[data-view=settings]').click()");
  await drop('outputDir', [temp]);
  await waitFor(async () => await read('outputDir') === temp, 'directory input');
  await drop('outputDir', [first]);
  await waitFor(() => client.evaluate("document.querySelector('#settingsStatus').textContent.includes('请拖入文件夹')"), 'folder type guard');
  assert.equal(await read('outputDir'), temp);
  assert.match(await client.evaluate(`invoke('copy_file_paths', { paths: ['relative.txt'] })
    .then(() => '', reason => String(reason))`), /完整/);
  await client.evaluate(`(() => {
    const transport = window.chrome.webview;
    const original = transport.postMessage;
    const descriptor = Object.getOwnPropertyDescriptor(transport, 'postMessage');
    const intercept = raw => {
      const message = typeof raw === 'string' && raw.startsWith('{') ? JSON.parse(raw) : null;
      if (message?.cmd !== 'copy_file_paths') return original.call(transport, raw);
      window.__copiedPaths = message.paths;
      window['_' + message.callback]();
    };
    Object.defineProperty(transport, 'postMessage', { configurable: true, value: intercept });
    if (transport.postMessage !== intercept) throw new Error('Test clipboard isolation failed');
    window.__restoreDropTransport = () => {
      if (descriptor) Object.defineProperty(transport, 'postMessage', descriptor);
      else delete transport.postMessage;
    };
  })()`);
  try {
    await drop('pathCopyDrop', [second, first]);
    await waitFor(() => client.evaluate("document.getElementById('pathCopyDrop').textContent.includes('已复制')"), 'clipboard drop IPC');
    assert.deepEqual(await client.evaluate('window.__copiedPaths'), [second, first]);
  } finally {
    await client.evaluate("window.__restoreDropTransport(); delete window.__restoreDropTransport; delete window.__copiedPaths; true");
  }
  assert.deepEqual(client.exceptions, []);
  console.log('Native OLE input, multi-drop, type guards and clipboard path dispatch: passed');
}

async function checkHashPreviews(client) {
  const previews = await client.evaluate('(' + exerciseHashPreviews.toString() + ')()');
  assert.equal(previews.length, 2);
  for (const preview of previews) {
    assert(preview.sourceLength > 200000);
    assert(preview.collapsedLength <= 260 && preview.collapsedHeight <= 112, JSON.stringify(preview));
    assert(preview.toggleVisible && preview.infoVisible, JSON.stringify(preview));
    assert(preview.expandedComplete && preview.expandedHeight <= 202 && preview.internallyScrolls, JSON.stringify(preview));
    assert(preview.copiedCollapsed && preview.copiedComplete && preview.collapsedAgain && preview.resets && preview.shortComplete && preview.linesLimited && preview.emptyCleared, JSON.stringify(preview));
  }
  assert.deepEqual(client.exceptions, []);
  const screenshot = path.join(target, 'hash-preview-collapsed.png');
  const shot = await client.send('Page.captureScreenshot', { format: 'png' });
  await fs.writeFile(screenshot, Buffer.from(shot.data, 'base64'));
  console.log(JSON.stringify({ hashPreviews: previews, clipboard: 'isolated mock restored', screenshot }));
}

async function exerciseHashPreviews() {
  document.getElementById('extractInfo').style.display = 'block';
  const clipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
  let copied = null;
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async value => { copied = value; } }
  });
  const frame = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  const reports = [];
  const payloads = [
    '$RAR3$*1*' + 'a9f0'.repeat(55000),
    '\u539f\u59cb\u8f93\u51fa\n' + ('abcd'.repeat(1024) + '\n').repeat(60)
  ];
  try {
    for (const [index, id] of ['cleanedHash', 'johnHash'].entries()) {
      const box = document.getElementById(id);
      const details = box.closest('details');
      if (details) details.open = true;
      const container = box.closest('.hash-preview');
      const toggle = container.querySelector('.hash-preview-toggle');
      const copy = container.querySelector('.hash-preview-copy');
      const info = container.querySelector('.hash-preview-info');
      const full = payloads[index];
      setHashPreview(id, full);
      await frame();
      const collapsed = box.textContent;
      const report = {
        id, sourceLength: full.length, collapsedLength: collapsed.length,
        collapsedHeight: box.getBoundingClientRect().height,
        toggleVisible: toggle.checkVisibility(), infoVisible: info.checkVisibility() && !!info.textContent
      };
      copy.click();
      await frame();
      report.copiedCollapsed = copied === full;
      toggle.click();
      await frame();
      report.expandedComplete = box.textContent === full;
      report.expandedHeight = box.getBoundingClientRect().height;
      report.internallyScrolls = box.scrollHeight > box.clientHeight && /auto|scroll/.test(getComputedStyle(box).overflowY);
      copy.click();
      await frame();
      report.copiedComplete = copied === full;
      toggle.click();
      await frame();
      report.collapsedAgain = box.textContent === collapsed;
      toggle.click();
      box.scrollTop = box.scrollHeight;
      setHashPreview(id, full);
      await frame();
      report.resets = box.textContent === collapsed && box.scrollTop === 0;
      const short = '\u77ed\u54c8\u5e0c\nabc123';
      setHashPreview(id, short);
      await frame();
      report.shortComplete = box.textContent === short && !toggle.checkVisibility();
      setHashPreview(id, ['line1', 'line2', 'line3', 'line4', 'line5', 'line6'].join('\n'));
      await frame();
      report.linesLimited = box.textContent.includes('line4') && !box.textContent.includes('line5') && toggle.checkVisibility();
      setHashPreview(id, '');
      await frame();
      report.emptyCleared = box.textContent === '' && !toggle.checkVisibility() && (!copy.checkVisibility() || copy.disabled);
      setHashPreview(id, full);
      if (details) details.open = false;
      reports.push(report);
    }
  } finally {
    if (clipboardDescriptor) Object.defineProperty(navigator, 'clipboard', clipboardDescriptor);
    else delete navigator.clipboard;
  }
  document.getElementById('workspaceColumns').scrollTop = 0;
  return reports;
}

async function checkSettings(client, temp, modeCount) {
  const installedConfigPath = path.join(root, 'hashcat-gui-config.json');
  const readInstalledConfig = () => fs.readFile(installedConfigPath).catch(error => {
    if (error.code !== 'ENOENT') throw error;
    return null;
  });
  const installedConfig = await readInstalledConfig();
  const localConfigPath = path.join(temp, 'hashcat-gui-config.json');
  await client.evaluate("document.querySelector('[data-view=settings]').click()");
  const state = await client.evaluate('(' + exerciseSettings.toString() + ')()');
  assert.equal(state.activeView, 'settings');
  assert.equal(state.cardCount, 4);
  assert(state.unique && state.located && state.preserved, JSON.stringify(state));
  const argValue = flag => state.args[state.args.indexOf(flag) + 1];
  assert.equal(argValue('--session'), 'settings-check');
  assert.equal(argValue('-d'), '1,2');
  assert.equal(argValue('-D'), '1');
  assert.equal(argValue('--runtime'), '120');
  assert.equal(argValue('--hwmon-temp-abort'), '75');
  assert(state.args.includes('-O'));
  const stored = await client.evaluate("(async () => { await document.getElementById('btnSaveCfg').onclick(); return window.__TAURI__.tauri.invoke('load_app_config'); })()");
  assert.equal(stored.workloadProfile, '2');
  assert.equal(stored.optimizationLevel, true);
  assert.equal(stored.forceCPU, true);
  assert.equal(stored.hashcatPath, path.resolve(engineDir));
  assert.match(await client.evaluate("document.getElementById('settingsStatus').textContent"), /\u914d\u7f6e\u5df2\u4fdd\u5b58/);
  assert.deepEqual(JSON.parse(await fs.readFile(localConfigPath, 'utf8')), stored);
  assert.deepEqual(await readInstalledConfig(), installedConfig, 'saving edits only the isolated configuration');
  await client.evaluate('window.settingsReloadMarker = true');
  await client.send('Page.reload');
  await waitFor(() => client.evaluate("!window.settingsReloadMarker && typeof hashcatInfo === 'object' && hashcatInfo?.modes?.length && document.getElementById('forceCPU').checked").catch(() => false), 'settings reload');
  const reloaded = await client.evaluate("({ workload: document.getElementById('workload').value, optimized: document.getElementById('optimizedKernel').checked, cpu: document.getElementById('forceCPU').checked, modes: hashModeOptions.length, running: runningId })");
  assert.deepEqual(reloaded, { workload: '2', optimized: true, cpu: true, modes: modeCount, running: null });
  await client.evaluate("document.querySelector('[data-view=settings]').click(); document.querySelectorAll('#settingsView details').forEach(item => { item.open = true; }); true");
  for (const [width, height] of [[1280, 820], [960, 680], [390, 800]]) {
    await client.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
    const layout = await client.evaluate('(' + inspectSettingsLayout.toString() + ')()');
    assert.equal(layout.width, width);
    assert(layout.fits && layout.reachable && layout.active, JSON.stringify(layout));
    const screenshot = path.join(target, 'settings-' + width + '.png');
    const image = await client.send('Page.captureScreenshot', { format: 'png' });
    await fs.writeFile(screenshot, Buffer.from(image.data, 'base64'));
    console.log(JSON.stringify({ settingsLayout: width, ...layout, screenshot }));
  }
  await client.send('Emulation.clearDeviceMetricsOverride');
  assert.deepEqual(client.exceptions, []);
  console.log(JSON.stringify({ settings: 'passed', drafts: 'preserved', parameters: 'passed', persistence: 'passed', installedConfiguration: 'unchanged' }));
}

function exerciseSettings() {
  const view = document.getElementById('settingsView');
  const ids = ['sessionName', 'restoreSession', 'workload', 'backendDevices', 'runtimeLimit', 'tempAbort', 'optimizedKernel', 'forceCPU', 'pureBenchmark', 'hcPath', 'johnPath', 'pwSample', 'successAction', 'outputDir'];
  const nodes = ids.map(id => document.getElementById(id));
  const values = { sessionName: 'settings-check', workload: '2', backendDevices: '1,2', runtimeLimit: '120', tempAbort: '75', pwSample: 'settings-preview', successAction: 'none', outputDir: 'settings output' };
  for (const [id, value] of Object.entries(values)) document.getElementById(id).value = value;
  document.getElementById('optimizedKernel').checked = true;
  document.getElementById('forceCPU').checked = true;
  document.getElementById('dictPath').value = 'settings wordlist.txt';
  const snapshot = () => nodes.map(node => ({ id: node.id, value: node.value, checked: node.checked }));
  const before = JSON.stringify(snapshot());
  for (const name of ['crack', 'forensics', 'settings']) document.querySelector('[data-view=' + name + ']').click();
  return {
    activeView: document.querySelector('[data-view-panel].active').dataset.viewPanel,
    cardCount: view.querySelectorAll('.settings-card').length,
    unique: ids.every(id => document.querySelectorAll('#' + id).length === 1),
    located: nodes.every(node => view.contains(node)) && !document.querySelector('#workspaceColumns #advancedPanel'),
    preserved: before === JSON.stringify(snapshot()) && nodes.every(node => document.getElementById(node.id) === node),
    args: buildArgs('settings-preview.hash')
  };
}

async function inspectSettingsLayout() {
  const view = document.getElementById('settingsView');
  await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  const controls = [...view.querySelectorAll('input, select, textarea, button')].filter(node => node.checkVisibility());
  const overflow = controls.filter(node => node.getBoundingClientRect().left < 0 || node.getBoundingClientRect().right > innerWidth + 1).map(node => node.id);
  const last = controls[controls.length - 1];
  last.scrollIntoView({ block: 'nearest' });
  const bounds = last.getBoundingClientRect();
  const pageBounds = view.getBoundingClientRect();
  const reachable = bounds.top >= pageBounds.top && bounds.bottom <= pageBounds.bottom + 1;
  view.scrollTop = 0;
  return { width: innerWidth, active: view.checkVisibility(), fits: !overflow.length && document.documentElement.scrollWidth <= innerWidth + 1, overflow, reachable };
}

async function checkGuide(client, temp) {
  const value = expression => client.evaluate(expression);
  const click = selector => value('document.querySelector(' + JSON.stringify(selector) + ').click()');
  const change = (id, content) => value('(() => { const input = document.getElementById(' + JSON.stringify(id) + '); input.value = ' + JSON.stringify(content) + '; input.dispatchEvent(new Event("input", {bubbles:true})); })()');
  const drop = filename => value("window.__TAURI__.window.appWindow.emit('tauri://file-drop', " + JSON.stringify([filename]) + ')');
  const shot = async name => {
    const image = await client.send('Page.captureScreenshot', { format: 'png' });
    await fs.writeFile(path.join(target, name), Buffer.from(image.data, 'base64'));
  };
  const input = 'sample-one:0123456789abcdef0123456789abcdef\n\nsample-two:$example$With:Prefix ';
  const evidencePath = path.join(temp, '演示 线索.csv');
  const contents = Buffer.from('名称,备注\r\n样例,演示线索 A42\r\n');
  await fs.writeFile(evidencePath, contents, { flag: 'wx' });
  assert.match(await value("document.querySelector('[data-view=guide]').textContent"), /任务引导/);
  assert.equal(await value('document.activeElement?.id'), 'guideHashText', 'ready to paste on startup');
  await shot('guide-hash.png');
  assert.equal(await value("document.querySelector('#guideFilesTab').getAttribute('aria-selected')"), 'false');
  await click('#guideLoadHash');
  assert.equal(await value("$('guideHashStatus').dataset.state"), 'error');
  await change('guideHashText', input);
  await value("hashFile = 'stale.hash'; johnHashFile = 'stale.john'; currentHash = 'stale'; $('filePath').value = 'stale.xls';");
  await value("withSourceLoad(async () => { $('guideLoadHash').click(); })");
  assert.deepEqual(await value("[$('guideView').checkVisibility(),hashFile,$('guideHashStatus').dataset.state]"), [true, 'stale.hash', 'error']);
  await value("$('guideHashText').dispatchEvent(new KeyboardEvent('keydown', {key:'Enter', ctrlKey:true, bubbles:true}))");
  assert.deepEqual(await value("[$('pasteHash').value,$('filePath').value,hashFile,johnHashFile,currentHash,runningId,$('crackView').checkVisibility()]"), [input, '', null, null, null, null, true]);
  await click('[data-view=guide]');
  assert.equal(await value("$('guideHashText').value"), input);
  await drop(evidencePath);
  await waitFor(() => value("$('guideFilesPanel').checkVisibility() && document.querySelector('#guideFiles input:checked')?.value"), 'drop file on default hash guide');
  assert.equal(await value("document.querySelector('#guideFiles input:checked').value"), evidencePath);
  await change('guideKeywords', '演示线索');
  await click('#guideScan');
  await waitFor(() => value("document.querySelector('.guide-match') && $('guideStatus').dataset.state === 'done'"), 'keyword match');
  assert.match(await value("document.querySelector('.guide-match').textContent"), /CSV!B2/);
  assert.match(await value("document.querySelector('.guide-match-context').textContent"), /演示线索 A42/);
  await shot('guide-matches.png');
  await click('#guideHashTab');
  assert.equal(await value("$('guideHashText').value"), input);
  await click('#guideFilesTab');
  assert.equal(await value("$('guideKeywords').value"), '演示线索');
  await client.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 800, deviceScaleFactor: 1, mobile: false });
  assert(await value("document.documentElement.scrollWidth <= innerWidth + 1"), 'file guide fits narrow screens');
  await client.send('Emulation.clearDeviceMetricsOverride');
  await change('guideKeywords', 'not-in-the-file');
  await value("$('guideScan').click(); $('guideHashTab').click()");
  await waitFor(() => value("$('guideStatus').dataset.state === 'done'"), 'background scan finished without navigation');
  assert.deepEqual(await value("[$('guideHashPanel').checkVisibility(),$('guideHashText').value]"), [true,input]);
  await click('#guideFilesTab');
  await click('#guideScan');
  await waitFor(() => value("$('crackView').checkVisibility()"), 'complete no-hit navigates to workspace');
  assert.deepEqual(await value("[$('filePath').value,$('pasteHash').value,currentHash,runningId]"), [evidencePath,'',null,null]);
  assert.deepEqual(await fs.readFile(evidencePath), contents);
  await click('[data-view=guide]');
  await click('#guideClear');
  await drop(path.join(temp, 'missing.xls'));
  await waitFor(() => value("!!document.querySelector('#guideFiles input:checked')"), 'missing file added');
  await click('#guideScan');
  await waitFor(() => value("$('guideStatus').dataset.state === 'error'"), 'unreadable result does not navigate');
  assert(await value("$('guideView').checkVisibility() && runningId === null"));
  assert.deepEqual(client.exceptions, []);
  console.log(JSON.stringify({ guide: 'passed', directHash: 'multiline unchanged', fileSearch: 'matched, missed, unavailable', sourcePreserved: true, jobStarted: false }));
}

async function checkDiskForensics(client, temp) {
  const evidencePath = path.join(temp, '样本 磁盘.img');
  const evidence = Buffer.alloc(128 * 512);
  const partitions = [
    { type: 0x83, firstSector: 8, count: 16 },
    { type: 0x07, firstSector: 40, count: 24 }
  ];
  partitions.forEach(({ type, firstSector, count }, index) => {
    const entry = 446 + index * 16;
    evidence[entry + 4] = type;
    evidence.writeUInt32LE(firstSector, entry + 8);
    evidence.writeUInt32LE(count, entry + 12);
  });
  evidence.writeUInt16LE(0xaa55, 510);
  await fs.writeFile(evidencePath, evidence, { flag: 'wx' });

  await waitFor(() => client.evaluate("document.readyState === 'complete' && !!document.querySelector('[data-view=forensics]')"), 'forensics tab');
  await client.evaluate("document.querySelector('[data-view=forensics]').click()");
  await waitFor(() => client.evaluate("document.querySelector('#forensicsView').checkVisibility() && !document.querySelector('#crackView').checkVisibility()"), 'forensics page navigation');
  const snapshot = async name => {
    const image = await client.send('Page.captureScreenshot', { format: 'png' });
    await fs.writeFile(path.join(target, name), Buffer.from(image.data, 'base64'));
  };
  const drop = imagePath => client.evaluate("window.__TAURI__.window.appWindow.emit('tauri://file-drop', " + JSON.stringify([imagePath]) + ")");
  const status = () => client.evaluate("document.querySelector('#diskStatus').dataset.state");
  await snapshot('disk-forensics-empty.png');
  await drop(path.join(temp, 'missing.img'));
  await waitFor(async () => (await status()) === 'error', 'unreadable image error');
  await drop(evidencePath);
  await waitFor(async () => (await client.evaluate("document.querySelector('#diskImagePath').textContent")) === evidencePath &&
    ['done', 'error'].includes(await status()), 'read-only disk analysis');
  assert.equal(await status(), 'done', await client.evaluate("document.querySelector('#diskStatus').textContent"));
  const rows = await client.evaluate("Array.from(document.querySelectorAll('#diskPartitionRows tr'), row => [Number(row.cells[1].textContent), Number(row.cells[2].dataset.bytes)])");
  assert.deepEqual(rows, partitions.map(part => [part.firstSector * 512, part.count * 512]));
  assert.equal(await client.evaluate("Number(document.querySelector('#diskSize').dataset.bytes)"), evidence.length);
  assert.match(await client.evaluate("document.querySelector('#diskFormat').textContent"), /RAW/i);
  assert.equal(await client.evaluate("document.querySelector('#diskExportPanel').checkVisibility()"), false, 'plain partitions have no decryption form');
  assert.deepEqual(await fs.readFile(evidencePath), evidence, 'inspection preserves every source byte');
  await snapshot('disk-forensics-result.png');
  if (process.env.DISSECT_LUKS_ECB_TEST_IMAGE) {
    const imagePath = path.resolve(process.env.DISSECT_LUKS_ECB_TEST_IMAGE);
    await drop(imagePath);
    await waitFor(() => client.evaluate("document.querySelector('#diskExportPanel').checkVisibility()"), 'LUKS export form');
    assert.match(await client.evaluate("document.querySelector('#diskExportVolume').selectedOptions[0].textContent"), /LUKS/);
    const output = path.join(temp, '解密卷.img');
    const exportVolume = credential => client.evaluate("window.__TAURI__.tauri.invoke('export_disk_volume'," +
      JSON.stringify({ path: imagePath, index: 0, credentialType: 'passphrase', credential, output }) +
      ").catch(error => ({ error: String(error) }))");
    assert.match((await exportVolume('incorrect-test-passphrase')).error, /解锁失败/);
    await assert.rejects(fs.access(output), { code: 'ENOENT' });
    const summary = await exportVolume('password');
    assert.equal(summary.bytesWritten, 2048);
    const digest = require('node:crypto').createHash('sha256').update(await fs.readFile(output)).digest('hex');
    assert.equal(digest, '9a62d6c7b90b4ff89818c67f5b5fb93f6b11d80a26b64cb04d4c33309c63025d');
    assert.match((await exportVolume('password')).error, /已存在/);
    console.log(JSON.stringify({ luksExport: 'passed', bytes: summary.bytesWritten, sha256: digest }));
  }
  await client.evaluate("document.querySelector('[data-view=crack]').click()");
  assert(await client.evaluate("document.querySelector('#crackView').checkVisibility() && !document.querySelector('#forensicsView').checkVisibility()"));
  assert.deepEqual(client.exceptions, []);
  console.log(JSON.stringify({ diskForensics: 'passed', hashcatPath: '', rawPartitions: rows, unreadableImageRecovery: 'passed', evidenceIntact: true }));
}

async function checkWindowControls(client, port, mainPageId, processId) {
  async function checkWindow(current, label) {
    await waitFor(() => current.evaluate('document.querySelectorAll(".window-dot").length === 3'), label + ' controls');
    const state = await current.evaluate('(' + inspectTitlebar.toString() + ')()');
    assert.equal(state.decorated, false, label + ' removes the Windows title bar');
    assert(!/metasword/i.test(state.title + state.brandText), label + ' application brand');
    assert(state.drag);
    assert.deepEqual(state.buttons.map(button => button.action), ['minimize', 'maximize', 'close']);
    assert.deepEqual(state.buttons.map(button => button.color), ['rgb(255, 204, 0)', 'rgb(90, 169, 255)', 'rgb(255, 95, 87)']);
    assert(state.buttons.every(button => button.name && button.visible && button.size === '12px' && !button.drag));
    assert(state.buttons[0].right < state.buttons[1].right && state.buttons[1].right < state.buttons[2].right);
    const checkOutline = (stateName) => execFileSync('powershell.exe', [
      '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'window-corners.ps1'),
      '-ProcessId', String(processId), '-Title', label === 'main' ? 'LovelyHashcat' : 'Hashcat 规则手册', '-State', stateName
    ], { windowsHide: true, timeout: 15000 });
    checkOutline('resize');
    for (const expected of [true, false]) {
      await current.evaluate('document.querySelector(".window-dot[data-action=maximize]").click(); true');
      await waitFor(() => current.evaluate('window.__TAURI__.window.appWindow.isMaximized()').then(value => value === expected), label + ' blue button toggles maximization');
      await waitFor(() => current.evaluate('(() => { const button = document.querySelector(".window-dot[data-action=maximize]"); return !button.disabled && button.title === ' + JSON.stringify(expected ? '还原' : '最大化') + ' && button.getAttribute("aria-label") === button.title; })()'), label + ' blue button label');
      checkOutline(expected ? 'maximized' : 'restored');
    }
    for (const expected of [true, false]) {
      await current.evaluate("document.querySelector('.window-bar').dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0, detail: 2 })); true");
      await waitFor(() => current.evaluate('window.__TAURI__.window.appWindow.isMaximized()').then(value => value === expected), label + ' double-click toggles maximization');
      checkOutline(expected ? 'maximized' : 'restored');
    }
    console.log(JSON.stringify({ label, nativeDecorations: false, nativeCorners: 'passed', blueButton: 'passed', doubleClick: 'passed', buttons: state.buttons.map(button => button.action) }));
  }
  await checkWindow(client, 'main');
  await client.evaluate("document.getElementById('btnRuleManual').onclick()");
  const pages = () => fetch('http://127.0.0.1:' + port + '/json/list').then(response => response.json());
  const manualPage = await waitFor(async () => (await pages()).find(page => page.id !== mainPageId && page.url.includes('rule-manual.html')), 'manual window');
  const manual = await connect(manualPage.webSocketDebuggerUrl);
  try {
    await checkWindow(manual, 'manual');
    await manual.evaluate('document.querySelector(".window-dot[data-action=minimize]").click(); true');
    await waitFor(() => manual.evaluate('window.__TAURI__.window.appWindow.isMinimized()'), 'manual yellow button minimizes');
    await manual.evaluate('setTimeout(() => document.querySelector(".window-dot[data-action=close]").click(), 50); true');
    await waitFor(async () => !(await pages()).some(page => page.id === manualPage.id), 'manual red button closes');
    assert.deepEqual(manual.exceptions, []);
  } finally { manual.close(); }
  const screenshot = path.join(target, 'window-controls.png');
  const image = await client.send('Page.captureScreenshot', { format: 'png' });
  await fs.writeFile(screenshot, Buffer.from(image.data, 'base64'));
  const shaped = path.join(target, 'lovelycat-shaped.png');
  execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', path.join(__dirname, 'window-corners.ps1'), '-ProcessId', String(processId),
    '-Title', 'LovelyHashcat', '-State', 'restored', '-SourcePng', screenshot, '-ScreenshotPath', shaped
  ], { windowsHide: true, timeout: 15000 });
  await client.evaluate('document.querySelector(".window-dot[data-action=minimize]").click(); true');
  await waitFor(() => client.evaluate('window.__TAURI__.window.appWindow.isMinimized()'), 'main yellow button minimizes');
  assert.deepEqual(client.exceptions, []);
  console.log(JSON.stringify({ yellowButtons: 'passed', manualClose: 'passed', screenshot }));
}

async function inspectTitlebar() {
  const buttons = [...document.querySelectorAll('.window-dot')];
  const bar = document.querySelector('.window-bar');
  return { decorated: await window.__TAURI__.window.appWindow.isDecorated(), title: document.title, brandText: bar.textContent,
    drag: bar.hasAttribute('data-tauri-drag-region'),
    buttons: buttons.map(button => ({ action: button.dataset.action, name: button.getAttribute('aria-label'),
      color: getComputedStyle(button, '::before').backgroundColor, size: getComputedStyle(button, '::before').width,
      drag: button.hasAttribute('data-tauri-drag-region'), right: button.getBoundingClientRect().right, visible: button.checkVisibility() })) };
}

async function checkAppearance(client) {
  for (const [width, height, mode] of [[1280, 820, '0'], [1362, 1000, '8'], [960, 680, '6'], [390, 800, '0']]) {
    await client.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
    const result = await client.evaluate(`(async () => {
      const get = id => document.getElementById(id);
      get('attack').value = '${mode}';
      get('attack').dispatchEvent(new Event('change'));
      get('workspaceColumns').scrollTo(0, 0);
      await document.querySelector('.brand-mark').decode();
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const bounds = id => get(id).getBoundingClientRect();
      const left = bounds('left'), right = bounds('right');
      const desktop = innerWidth > 650;
      const fields = [...get('workspaceColumns').querySelectorAll('input, select, textarea, button')].filter(node => node.checkVisibility());
      const overflow = fields.filter(node => node.getBoundingClientRect().right > innerWidth + 1).map(node => node.id);
      return { width: innerWidth, title: get('modeConfigTitle').textContent, fits: overflow.length === 0 && document.documentElement.scrollWidth <= innerWidth + 1,
        overflow, separate: bounds('modeConfigPanel').top >= bounds('attackPanel').bottom, image: document.querySelector('.brand-mark').naturalWidth,
        columns: desktop ? left.width > right.width && left.width < right.width * 1.4 && right.left >= left.right : right.top >= left.bottom,
        idle: get('consoleControls').hidden, consoleColor: getComputedStyle(document.querySelector('.console-shell')).backgroundColor };
    })()`);
    assert.equal(result.width, width);
    assert(result.fits && result.separate && result.columns && result.idle && result.image === 80, JSON.stringify(result));
    assert.equal(result.consoleColor, 'rgb(250, 249, 245)');
    const screenshot = path.join(target, 'appearance-' + width + '.png');
    const shot = await client.send('Page.captureScreenshot', { format: 'png' });
    await fs.writeFile(screenshot, Buffer.from(shot.data, 'base64'));
    console.log(JSON.stringify({ ...result, screenshot }));
  }
  await client.send('Emulation.clearDeviceMetricsOverride');
  assert.deepEqual(client.exceptions, []);
}

function checkModeLayout() {
  const get = id => document.getElementById(id);
  function equal(actual, expected, description) {
    if (JSON.stringify(actual) !== JSON.stringify(expected)) {
      throw new Error(description + ': ' + JSON.stringify(actual) + ' != ' + JSON.stringify(expected));
    }
  }
  function choose(id, value, event = 'change') {
    get(id).value = value;
    get(id).dispatchEvent(new Event(event, { bubbles: true }));
  }
  const layouts = {
    '0': ['dictFields'], '1': ['dictFields', 'dict2Fields'], '3': ['maskFields'],
    '4': ['pcfgFields', 'maskFields'], '5': ['dictFields', 'tableFields'],
    '6': ['dictFields', 'maskFields'], '7': ['maskFields', 'dictFields'], '8': ['feedFields'],
    '9': ['associationFields'], '12': ['maskFields', 'dictFields']
  };
  const visible = () => [...get('attackFields').children]
    .filter(group => group.id !== 'ruleFields' && group.checkVisibility()).map(group => group.id);
  const drafts = () => ['dictPath', 'mask', 'rulePath', 'incrementMin', 'incrementMax'].map(id => get(id).value).concat(get('incrementEnabled').checked);
  for (const [mode, expected] of Object.entries(layouts)) {
    choose('attack', mode);
    equal(visible(), expected, 'visible controls and DOM order for ' + mode);
    equal(get('ruleFields').open, mode === '0', 'rules disclosure for ' + mode);
    equal(get('ruleExportFields').hidden, !expected.includes('dictFields'), 'export visibility for ' + mode);
    equal(get('incrementFields').hidden, !['3', '6', '7'].includes(mode), 'increment visibility for ' + mode);
    if (expected.includes('maskFields')) equal(get('maskPreset').hidden, mode === '12', 'mask preset for ' + mode);
  }
  for (const [mask, second] of [['?w??q', false], ['?w?q', true], ['?w', false]]) {
    choose('mask', mask, 'input');
    equal(get('dict2Fields').checkVisibility(), second, 'second dictionary for ' + mask);
  }
  choose('attack', '9');
  choose('associationSource', 'dictionary');
  equal(visible(), ['associationFields', 'dictFields'], 'dictionary association');
  equal(get('ruleExportFields').hidden, false, 'dictionary association export');
  choose('associationSource', 'auto');
  choose('attack', '6');
  const initial = drafts();
  choose('dictPath', 'layout draft.txt', 'input');
  choose('mask', 'layout draft', 'input');
  choose('rulePath', 'layout.rule', 'input');
  get('incrementEnabled').checked = true;
  get('incrementEnabled').dispatchEvent(new Event('change', { bubbles: true }));
  choose('incrementMin', '1', 'input');
  choose('incrementMax', '4', 'input');
  const filled = drafts();
  choose('attack', '7');
  equal(drafts(), initial, 'independent settings on another mode');
  choose('attack', '6');
  equal(drafts(), filled, 'saved settings on returning to mode');
  choose('attack', '0');
  equal(get('btnKill').disabled, true, 'no task started by mode changes');
  return Object.keys(layouts);
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
