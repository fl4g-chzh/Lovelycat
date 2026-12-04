(() => {
  const sample = $('ruleSample');
  const output = $('ruleOutputs');
  const status = $('rulePreviewStatus');
  const saveStatus = $('ruleSaveStatus');
  const characterGroup = $('ruleSampleSet');
  const character = $('ruleCharacter');
  const groups = {
    digits: '0123456789',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    symbols: Array.from({ length: 95 }, (_, index) => String.fromCharCode(32 + index))
      .filter(value => !/[0-9a-z]/i.test(value)).join('')
  };
  const ruleArgs = () => ({
    cfg: { hashcatPath: $('hcPath').value.trim(), johnPath: $('johnPath').value.trim(),
      workloadProfile: $('workload').value, optimizationLevel: $('optimizedKernel').checked, forceCPU: $('forceCPU').checked },
    rules: linesOf($('rulePath').value),
    concat: isV8() && $('rulesConcat').checked
  });
  let requestNumber = 0;
  function visibleWord(word) {
    let readable = word;
    if (/^\$HEX\[(?:[0-9a-f]{2})+\]$/i.test(word)) {
      const bytes = Uint8Array.from(word.slice(5, -1).match(/../g), pair => parseInt(pair, 16));
      try {
        const decoded = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
        if (!/[\p{C}\p{Zl}\p{Zp}]/u.test(decoded)) readable = decoded;
      } catch { return word; }
    }
    return readable === '' ? '（空字符串）' : readable.replaceAll(' ', '␠');
  }
  function clearPreview() {
    requestNumber++;
    output.replaceChildren();
    status.textContent = '';
  }
  function showCharacter() {
    sample.value = character.value;
    clearPreview();
  }
  function fillCharacters() {
    character.replaceChildren();
    for (const value of groups[characterGroup.value]) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = value === ' ' ? '空格（U+0020）' : value;
      character.appendChild(option);
    }
    const entireGroup = document.createElement('option');
    entireGroup.value = groups[characterGroup.value];
    entireGroup.textContent = '整组字符（作为一个样本）';
    character.appendChild(entireGroup);
    showCharacter();
  }
  characterGroup.onchange = fillCharacters;
  character.onchange = showCharacter;
  sample.oninput = clearPreview;
  $('rulePath').addEventListener('input', clearPreview);
  $('rulesConcat').addEventListener('change', clearPreview);
  $('hcPath').addEventListener('input', clearPreview);
  $('btnRulePreview').onclick = async () => {
    clearPreview();
    const request = requestNumber;
    const original = sample.value;
    if (!original.length) { status.textContent = '请选择一个字符，或输入样本。'; return; }
    status.textContent = '正在预览…';
    try {
      const result = await invoke('preview_rule_words', { ...ruleArgs(), sample: original });
      if (request !== requestNumber) return;
      for (const word of result.words) {
        const item = document.createElement('li');
        item.textContent = visibleWord(word);
        if (item.textContent !== word) item.title = '引擎原文：' + word;
        output.appendChild(item);
      }
      status.textContent = result.words.length
        ? JSON.stringify(original) + ' → ' + (result.truncated ? '仅显示前 ' : '共 ') + result.words.length + ' 项'
        : '该样本未产生结果。';
    } catch (error) { if (request === requestNumber) status.textContent = '预览失败：' + (error.message || error); }
  };
  $('btnRuleManual').onclick = async () => {
    try { await invoke('open_rule_manual'); }
    catch (error) { status.textContent = '打开手册失败：' + (error.message || error); }
  };
  const saveButton = $('btnSaveRuleWords');
  saveButton.onclick = async () => {
    const dictionary = $('dictPath').value.trim();
    if (!dictionary) { saveStatus.textContent = '请先选择需要变形的字典文件。'; return; }
    const args = ruleArgs();
    saveButton.disabled = true;
    try {
      const destination = await dialog.save({ title: '将完整的变形字典另存为', defaultPath: '变形字典.txt',
        filters: [{ name: '文本字典', extensions: ['txt'] }, { name: '所有文件', extensions: ['*'] }] });
      if (!destination) return;
      saveStatus.textContent = '正在导出完整字典…';
      const result = await invoke('export_rule_words', { ...args, dictionary, destination });
      saveStatus.textContent = '已导出 ' + result.lines.toLocaleString() + ' 行（' + result.bytes.toLocaleString() + ' 字节）至 ' + destination;
    } catch (error) { saveStatus.textContent = '导出失败：' + (error.message || error); }
    finally { saveButton.disabled = false; }
  };
  fillCharacters();
})();
