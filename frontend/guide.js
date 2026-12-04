(() => {
  const view = $('guideView');
  const chooseButton = $('guideChoose');
  const dropButton = $('guideDrop');
  const keywords = $('guideKeywords');
  const scanButton = $('guideScan');
  const useButton = $('guideUseFile');
  const clearButton = $('guideClear');
  const fileList = $('guideFiles');
  const hashText = $('guideHashText');
  const entryTabs = [$('guideHashTab'), $('guideFilesTab')];
  const stateLabels = { complete: '已完整检查', encrypted: '文件已加密', partial: '仅完成部分检查', unsupported: '暂不支持此格式', error: '检查失败' };
  let paths = [];
  let selected = '';
  let reports = [];
  let busy = false;

  const nameOf = path => path.split(/[\\/]/).pop() || path;
  const keyOf = path => path.replace(/\\/g, '/').toLowerCase();
  const active = () => view.classList.contains('active');
  const filesActive = () => active() && !$('guideFilesPanel').hidden;
  function chooseEntry(tab) {
    for (const item of entryTabs) {
      const chosen = item === tab;
      item.setAttribute('aria-selected', String(chosen));
      item.tabIndex = chosen ? 0 : -1;
      $(item.getAttribute('aria-controls')).hidden = !chosen;
    }
    dropButton.classList.remove('dragging');
    $('guideFilesTab').classList.remove('dragging');
  }
  function hashMessage(text, state = 'idle') {
    $('guideHashStatus').textContent = text;
    $('guideHashStatus').dataset.state = state;
  }
  function loadHash() {
    const raw = hashText.value;
    if (!raw.trim()) {
      hashMessage('请先粘贴要载入的哈希。', 'error');
      hashText.focus();
      return;
    }
    if (sourceLoadPending) {
      hashMessage('工作区正在读取或预检当前来源，请完成后再载入新的哈希。', 'error');
      return;
    }
    if (runningId !== null || launchPending || taskPreparing) {
      hashMessage('工作区有任务正在运行或启动。停止后可载入新的哈希。', 'error');
      return;
    }
    currentHash = null;
    hashFile = null;
    johnHashFile = null;
    $('filePath').value = '';
    $('credentialProfile').value = 'auto';
    $('extractInfo').style.display = 'none';
    setHashPreview('cleanedHash', '');
    setHashPreview('johnHash', '');
    $('pasteHash').value = raw;
    $('pasteHash').dispatchEvent(new Event('input', { bubbles: true }));
    refreshCredentialUi();
    const count = raw.split(/\r\n|\r|\n/).filter(line => line.trim()).length;
    $('hashListStatus').textContent = '已从直接入口载入 ' + count + ' 行。请选择算法，再按所选模式载入。';
    hashMessage('已将 ' + count + ' 行哈希载入工作区，草稿保留在此。', 'done');
    switchAppView('crack');
    $('workspaceColumns').scrollTop = 0;
    $('modeSearch').focus({ preventScroll: true });
    log('已载入 ' + count + ' 行哈希，请选择算法后点击“按所选模式载入”进行预检。', '#75aaff');
  }
  function message(text, state = 'idle') {
    $('guideStatus').textContent = text;
    $('guideStatus').dataset.state = state;
  }
  function updateControls() {
    chooseButton.disabled = busy;
    dropButton.disabled = busy;
    clearButton.disabled = busy;
    clearButton.hidden = !paths.length;
    keywords.disabled = busy;
    scanButton.disabled = busy || !paths.length || !keywords.value.trim();
    useButton.disabled = busy || !selected;
    fileList.querySelectorAll('input, button').forEach(control => { control.disabled = busy; });
    $('guideResultFiles').querySelectorAll('[data-use-path]').forEach(button => { button.disabled = busy; });
    $('guideCurrentFile').textContent = selected ? '当前文件用于工作区：' + nameOf(selected) : '选择文件后开始检查。';
    if (busy) dropButton.classList.remove('dragging');
  }
  function renderFiles() {
    fileList.replaceChildren();
    for (const path of paths) {
      const row = document.createElement('li');
      const label = document.createElement('label');
      const radio = document.createElement('input');
      radio.type = 'radio';
      radio.name = 'guideCurrentPath';
      radio.value = path;
      radio.checked = path === selected;
      radio.addEventListener('change', () => { selected = path; updateControls(); });
      const caption = document.createElement('span');
      const name = document.createElement('strong');
      name.textContent = nameOf(path);
      const location = document.createElement('small');
      location.textContent = path;
      caption.append(name, location);
      label.append(radio, caption);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'secondary';
      remove.textContent = '移除';
      remove.setAttribute('aria-label', '移除 ' + nameOf(path));
      remove.addEventListener('click', () => {
        paths = paths.filter(item => item !== path);
        reports = reports.filter(item => item.path !== path);
        if (selected === path) selected = paths[0] || '';
        renderFiles();
        renderReports();
      });
      row.append(label, remove);
      fileList.appendChild(row);
    }
    updateControls();
  }
  function addFiles(values) {
    if (busy) return;
    if (!Array.isArray(values) || values.some(path => typeof path !== 'string' || !path || /[\r\n\0]/.test(path))) {
      message('无法读取拖入的文件路径，请使用“选择文件”。', 'error');
      return;
    }
    const seen = new Set(paths.map(keyOf));
    const added = values.filter(path => {
      const key = keyOf(path);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    if (paths.length + added.length > 16) {
      message('每次最多检查 16 个文件，请先移除部分文件。', 'error');
      return;
    }
    paths.push(...added);
    selected ||= paths[0] || '';
    renderFiles();
    message(added.length ? '已添加 ' + added.length + ' 个文件，当前共 ' + paths.length + ' 个。' : '所选文件已在列表中。');
  }
  async function chooseFiles() {
    if (busy) return;
    busy = true;
    updateControls();
    let result;
    try {
      result = await dialog.open({ title: '选择本地文件', multiple: true, directory: false });
    } catch (error) {
      message('选择文件失败：' + (error.message || error), 'error');
    } finally {
      busy = false;
      updateControls();
    }
    if (result) addFiles(Array.isArray(result) ? result : [result]);
  }
  function useFile(path, automatic = false) {
    if (!path || busy) return;
    if (sourceLoadPending) {
      message('工作区正在读取或预检当前来源，请完成后再载入文件。', 'error');
      return;
    }
    if (runningId !== null || launchPending || taskPreparing) {
      message('工作区有任务正在运行或启动。停止后可将当前文件用于工作区。', 'error');
      return;
    }
    selected = path;
    renderFiles();
    currentHash = null;
    hashFile = null;
    johnHashFile = null;
    $('filePath').value = path;
    $('pasteHash').value = '';
    $('hashListStatus').textContent = '';
    $('credentialProfile').value = 'auto';
    $('extractInfo').style.display = 'none';
    setHashPreview('cleanedHash', '');
    setHashPreview('johnHash', '');
    refreshCredentialUi();
    switchAppView('crack');
    $('workspaceColumns').scrollTop = 0;
    $('filePath').focus({ preventScroll: true });
    const plainCsv = reports.find(report => report.path === path)?.result.status === 'complete' && /\.csv$/i.test(path);
    const nextStep = plainCsv ? 'CSV 是文本，请选择真正需要解锁的原文件后继续。' : '可点击“提取哈希”继续。';
    log((automatic ? '文件引导检查未命中，已带入当前文件：' : '文件引导已带入当前文件：') + path + '。' + nextStep, '#75aaff');
  }
  function renderReports() {
    const results = $('guideResultFiles');
    results.replaceChildren();
    $('guideResults').hidden = !reports.length;
    let total = 0;
    for (const { path, result } of reports) {
      const card = document.createElement('section');
      card.className = 'guide-result-file';
      const head = document.createElement('div');
      head.className = 'guide-result-head';
      const description = document.createElement('div');
      const title = document.createElement('h4');
      title.textContent = nameOf(path);
      const location = document.createElement('p');
      location.className = 'guide-result-path';
      location.textContent = path;
      const state = document.createElement('p');
      state.className = 'guide-result-state';
      state.dataset.state = result.status;
      const details = [stateLabels[result.status] || '未知状态', result.format, result.encoding].filter(Boolean);
      if (result.worksheetProtected) details.push('包含工作表保护');
      if (Number.isFinite(result.scannedRows) && result.scannedRows) details.push('已读 ' + result.scannedRows + ' 行');
      if (Number.isFinite(result.scannedCells) && result.scannedCells) details.push('已读 ' + result.scannedCells + ' 个单元格');
      if (result.truncated) details.push('结果或扫描范围受限');
      state.textContent = details.join(' · ');
      description.append(title, location, state);
      const use = document.createElement('button');
      use.type = 'button';
      use.className = 'secondary';
      use.dataset.usePath = path;
      use.textContent = '用于工作区';
      use.addEventListener('click', () => useFile(path));
      head.append(description, use);
      card.appendChild(head);
      if (result.notes?.length) {
        const notes = document.createElement('ul');
        notes.className = 'guide-result-notes';
        for (const text of result.notes) {
          const note = document.createElement('li');
          note.textContent = String(text);
          notes.appendChild(note);
        }
        card.appendChild(notes);
      }
      const matches = document.createElement('ul');
      matches.className = 'guide-matches';
      for (const match of result.matches) {
        const item = document.createElement('li');
        item.className = 'guide-match';
        const meta = document.createElement('div');
        meta.className = 'guide-match-meta';
        const keyword = document.createElement('strong');
        keyword.textContent = match.keyword;
        meta.append(keyword, document.createTextNode(match.location));
        const copy = document.createElement('button');
        copy.type = 'button';
        copy.className = 'secondary';
        copy.textContent = '复制片段';
        copy.addEventListener('click', () => copyText(match.context, copy));
        const context = document.createElement('pre');
        context.className = 'guide-match-context';
        context.tabIndex = 0;
        context.textContent = match.context;
        item.append(meta, copy, context);
        matches.appendChild(item);
      }
      total += result.matches.length;
      card.appendChild(matches);
      results.appendChild(card);
    }
    $('guideResultCount').textContent = reports.length + ' 个文件 · ' + total + ' 条线索';
    updateControls();
  }
  async function scanFiles() {
    if (busy || !paths.length) return;
    const terms = [...new Set(keywords.value.split(/\r\n|\r|\n/).map(term => term.trim()).filter(Boolean))];
    if (!terms.length || terms.length > 32 || terms.some(term => [...term].length > 128)) {
      message('请填写 1–32 项关键词或候选密码，每项最多 128 字符。', 'error');
      return;
    }
    busy = true;
    reports = [];
    renderReports();
    for (const [index, path] of paths.entries()) {
      message('正在检查 ' + (index + 1) + '/' + paths.length + ' · ' + nameOf(path), 'busy');
      let result;
      try {
        result = await invoke('scan_guidance_file', { path, keywords: terms });
        if (!result || !Object.hasOwn(stateLabels, result.status) || !Array.isArray(result.matches)) throw new Error('扫描结果格式无效');
      } catch (error) {
        result = { status: 'error', matches: [], notes: [String(error.message || error)] };
      }
      reports.push({ path, result });
      renderReports();
    }
    busy = false;
    updateControls();
    const count = reports.reduce((sum, report) => sum + report.result.matches.length, 0);
    const completed = reports.length === paths.length && reports.every(({ result }) => ['complete', 'encrypted'].includes(result.status) && !result.truncated);
    if (count) {
      message('找到 ' + count + ' 条线索。' + (completed ? '可复制片段，或选择文件进入工作区。' : '部分文件未完成检查，请同时查看结果说明。'), completed ? 'done' : 'idle');
      if (filesActive()) $('guideResultFiles').querySelector('.guide-match')?.scrollIntoView({ block: 'nearest' });
    }
    else if (!completed) message('未发现匹配，但部分文件未完成检查。请查看各文件的结果说明。', 'error');
    else {
      message('检查未命中，当前文件为 ' + nameOf(selected) + '。已保留本页结果。', 'done');
      if (filesActive()) useFile(selected, true);
    }
  }
  chooseButton.addEventListener('click', chooseFiles);
  dropButton.addEventListener('click', chooseFiles);
  scanButton.addEventListener('click', scanFiles);
  useButton.addEventListener('click', () => useFile(selected));
  $('guideLoadHash').addEventListener('click', loadHash);
  hashText.addEventListener('input', () => hashMessage(''));
  hashText.addEventListener('keydown', event => {
    if (event.ctrlKey && event.key === 'Enter' && !event.isComposing) {
      event.preventDefault();
      loadHash();
    }
  });
  entryTabs.forEach((tab, index) => {
    tab.addEventListener('click', () => chooseEntry(tab));
    tab.addEventListener('keydown', event => {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      const next = entryTabs[event.key === 'Home' ? 0 : event.key === 'End' ? 1 : 1 - index];
      chooseEntry(next);
      next.focus();
    });
  });
  keywords.addEventListener('input', updateControls);
  clearButton.addEventListener('click', () => {
    if (busy) return;
    paths = [];
    selected = '';
    reports = [];
    renderFiles();
    renderReports();
    message('');
  });
  document.querySelector('.app-nav').addEventListener('click', () => {
    if (!active()) {
      dropButton.classList.remove('dragging');
      $('guideFilesTab').classList.remove('dragging');
    }
  });
  const appWindow = window.__TAURI__.window.appWindow;
  Promise.all([
    appWindow.listen('tauri://file-drop-hover', () => {
      if (active() && !busy) $('guideFilesTab').classList.add('dragging');
      if (filesActive() && !busy) dropButton.classList.add('dragging');
    }),
    appWindow.listen('tauri://file-drop-cancelled', () => {
      dropButton.classList.remove('dragging');
      $('guideFilesTab').classList.remove('dragging');
    }),
    appWindow.listen('tauri://file-drop', event => {
      dropButton.classList.remove('dragging');
      $('guideFilesTab').classList.remove('dragging');
      if (active() && !busy) {
        chooseEntry($('guideFilesTab'));
        addFiles(event.payload);
      }
    })
  ]).catch(() => message('拖放不可用，请使用“选择文件”。', 'error'));
  updateControls();
})();
