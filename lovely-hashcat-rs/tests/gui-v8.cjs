// Run only against the preview GUI started with WebView2 debugging port 9223.
// This checks the real Tauri IPC, DOM and process events without user targets.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const root = path.resolve(__dirname, '../..');
const evidence = path.join(root, '.v8-reference', 'gui');
fs.mkdirSync(evidence, { recursive: true });
const dictionary = path.join(evidence, 'words.txt');
fs.writeFileSync(dictionary, 'gui\n');

(async () => {
  const tabs = await fetch('http://127.0.0.1:9223/json/list').then(r => r.json());
  const tab = tabs.find(t => t.type === 'page' && /tauri|localhost/.test(t.url));
  assert(tab, 'preview Tauri WebView must be running');
  const socket = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  let sequence = 0;
  const pending = new Map();
  socket.onmessage = event => {
    const message = JSON.parse(event.data);
    if (pending.has(message.id)) {
      const { resolve, reject, timer } = pending.get(message.id);
      clearTimeout(timer); pending.delete(message.id);
      message.error ? reject(new Error(message.error.message)) : resolve(message.result);
    }
  };
  function send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++sequence;
      const timer = setTimeout(() => { pending.delete(id); reject(new Error('CDP timeout: ' + method)); }, 20000);
      pending.set(id, { resolve, reject, timer }); socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async function evaluate(expression) {
    const result = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, replMode: true });
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  }
  try {
    for (let i = 0; i < 40; i++) {
      if (await evaluate('typeof hashcatInfo !== "undefined" && hashcatInfo.major === 8')) break;
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    const initial = await evaluate('({version:hashcatInfo.version,modes:hashModeOptions.length,workloadDisabled:$("workload").disabled,path:$("hcPath").value})');
    assert.equal(initial.version, 'v8.0.0');
    assert.equal(initial.modes, 728);
    assert(initial.workloadDisabled);
    assert(initial.path.includes('hashcat-8.0.0'));
    await evaluate(`$('credentialProfile').value='generic'; $('engine').value='hashcat'; $('successAction').value='none'; $('mode').value='4000'; refreshModuleUi(); $('hashRecipe').value='md5(pass)'; $('attack').value='4'; $('attack').dispatchEvent(new Event('change')); $('mask').value='?l?l?l?l?l?l?l?l'; await prepareManualHash('5f4dcc3b5aa765d61d8327deb882cf99','GUI smoke');`);
    const recipeArgs = await evaluate('buildArgs(hashFile)');
    assert(recipeArgs.includes('--hash-recipe'));
    assert(recipeArgs.includes('mask=?l?l?l?l?l?l?l?l'));
    assert(!recipeArgs.includes('-w'));
    assert(!recipeArgs.includes('-O'));
    await evaluate(`$('mode').value='0'; refreshModuleUi(); $('attack').value='12'; refreshAttackUi(); $('maskPreset').value=''; $('mask').value='?w?d'; $('mask').dispatchEvent(new Event('input')); $('dictPath').value=${JSON.stringify(dictionary)}; $('btnDry').click();`);
    const maskPreview = await evaluate('$("maskPreview").textContent');
    assert(maskPreview.includes('?w=第一词表'));
    assert(maskPreview.includes('词表/自定义字符集未计入候选数'));
    const maskArgs = await evaluate('buildArgs(hashFile)');
    assert.deepEqual(maskArgs.slice(-3), [await evaluate('hashFile'), '?w?d', dictionary]);
    await evaluate(`activeCrackContext={engine:'utility',label:'GUI v8 candidate smoke'}; await startManagedRun('run_hashcat',{args:{args:['-a','12','--stdout','--quiet','?w?d',${JSON.stringify(dictionary)}],cwd:null}});`);
    for (let i = 0; i < 100; i++) {
      if (await evaluate('runningId === null && !launchPending')) break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    await new Promise(resolve => setTimeout(resolve, 150));
    const state = await evaluate('({running:runningId,disabled:$("btnKill").disabled,text:$("console").innerText})');
    assert.equal(state.running, null);
    assert.equal(state.disabled, true);
    assert(state.text.includes('gui0') && state.text.includes('gui9'));
    assert(state.text.includes('GUI v8 candidate smoke完成'));
    await evaluate(`$('attack').scrollIntoView({block:'start'});`);
    const shot = await send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(evidence, 'gui-v8.png'), Buffer.from(shot.data, 'base64'));
    const report = { initial, recipeArgs, maskArgs, processEvents: 'passed', log: state.text };
    fs.writeFileSync(path.join(evidence, 'result.json'), JSON.stringify(report, null, 2));
    console.log(JSON.stringify({ version: initial.version, modes: initial.modes, ipc: 'passed', recipe: 'passed', mode12: 'passed', processEvents: 'passed', screenshot: path.join(evidence, 'gui-v8.png') }, null, 2));
    if (process.argv.includes('--close')) await evaluate('setTimeout(() => window.__TAURI__.window.appWindow.close(), 50); true');
  } finally { socket.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
