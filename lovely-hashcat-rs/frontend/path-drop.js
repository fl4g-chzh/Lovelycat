(() => {
  const kinds = {
    filePath: 'source', dictPath: 'file', dictPath2: 'file', rulePath: 'rules',
    tablePaths: 'lines', feedArgs: 'lines', keyfilePath: 'keyfile',
    pcfgHintfile: 'file', pcfgCustom: 'directory', bridgePlugin: 'file', bridgePython: 'file',
    hcPath: 'either', johnPath: 'either', outputDir: 'directory'
  };
  const fields = Object.keys(kinds).map(id => $(id));
  const copyButton = $('pathCopyDrop');
  const eligible = field => field && !field.disabled && !field.readOnly && field.checkVisibility();
  const active = () => $('crackView').classList.contains('active') || $('settingsView').classList.contains('active');
  const clear = () => [...fields, copyButton].forEach(field => field.classList.remove('path-drop-ready'));
  let feedbackTimer;
  const feedback = (message, error) => {
    copyButton.textContent = message;
    clearTimeout(feedbackTimer);
    feedbackTimer = setTimeout(() => { copyButton.textContent = '复制文件路径'; }, 1800);
    log(message, error ? '#e05252' : '#3fbf6f');
  };
  const copyPaths = async paths => {
    try {
      await invoke('copy_file_paths', { paths });
      feedback('已复制 ' + paths.length + ' 个路径', false);
    } catch (error) { feedback('复制路径失败：' + (error.message || error), true); }
  };
  copyButton.onclick = async () => {
    try {
      const result = await dialog.open({ multiple: true });
      if (result) await copyPaths(Array.isArray(result) ? result : [result]);
    } catch (error) { feedback('选择文件失败：' + (error.message || error), true); }
  };
  for (const field of fields) field.title = (field.title ? field.title + '\n' : '') + '拖入文件或文件夹可填入完整路径';
  const appWindow = window.__TAURI__.window.appWindow;
  Promise.all([
    appWindow.listen('tauri://file-drop-hover', () => {
      if (active()) fields.filter(eligible).forEach(field => field.classList.add('path-drop-ready'));
      if (eligible(copyButton)) copyButton.classList.add('path-drop-ready');
    }),
    appWindow.listen('tauri://file-drop-cancelled', clear),
    appWindow.listen('tauri://file-drop', clear),
    appWindow.listen('path-file-drop', event => {
      clear();
      const { position, paths } = event.payload;
      if (!position || !Array.isArray(paths) || !paths.length) return;
      const hit = document.elementFromPoint(position.x / devicePixelRatio, position.y / devicePixelRatio);
      if (copyButton.contains(hit) && eligible(copyButton)) {
        void copyPaths(paths.map(entry => entry.path));
        return;
      }
      if (!active()) return;
      const buttonRow = hit?.closest('button')?.closest('.row');
      const field = fields.find(candidate => eligible(candidate) &&
        (candidate === hit || (buttonRow && buttonRow.contains(candidate))));
      if (!field) return;
      try {
        if (paths.some(entry => typeof entry.path !== 'string' || /[\r\n\0]/.test(entry.path))) throw new Error('路径包含不支持的字符。');
        const kind = kinds[field.id];
        const multiple = ['rules', 'lines'].includes(kind) || (kind === 'keyfile' && activeCredentialProfile() === 'veracrypt');
        if (!multiple && paths.length !== 1) throw new Error('这个输入框每次接受一个文件或文件夹。');
        if (kind === 'directory' && paths.some(entry => !entry.isDirectory)) throw new Error('请拖入文件夹。');
        if (!['directory', 'either', 'source'].includes(kind) && paths.some(entry => entry.isDirectory)) throw new Error('请拖入文件。');
        const values = paths.map(entry => entry.path);
        if (kind === 'rules') appendRuleFiles(values);
        else if (kind === 'lines') {
          const existing = linesOf(field.value);
          const seen = new Set(existing.map(value => value.replace(/\\/g, '/').toLowerCase()));
          field.value = existing.concat(values.filter(value => {
            const key = value.replace(/\\/g, '/').toLowerCase();
            if (seen.has(key)) return false;
            seen.add(key);
            return true;
          })).join('\n');
        } else if (kind === 'keyfile' && multiple) {
          if (values.some(value => value.includes(','))) throw new Error('密钥文件路径包含逗号，请重命名后再拖入。');
          field.value = values.join(',');
        } else field.value = values[0];
        if (kind !== 'rules') field.dispatchEvent(new Event('input', { bubbles: true }));
        field.dispatchEvent(new Event('change', { bubbles: true }));
        if (field.id === 'filePath') refreshCredentialUi();
        field.focus({ preventScroll: true });
        log('已填入路径：' + values.join('；'), '#3fbf6f');
      } catch (error) { log('拖入路径失败：' + (error.message || error), '#e05252'); }
    })
  ]).catch(error => log('拖放初始化失败：' + error, '#e05252'));
})();
