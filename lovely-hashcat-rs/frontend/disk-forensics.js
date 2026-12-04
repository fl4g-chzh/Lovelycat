(() => {
  const view = $('forensicsView');
  const picker = $('diskChoose');
  const drop = $('diskDrop');
  const retry = $('diskInspect');
  const volumes = $('diskExportVolume');
  const kind = $('diskCredentialType');
  const secret = $('diskCredential');
  let imagePath = '';
  let report;
  let busy = false;

  function setMessage(id, message, state = 'idle') {
    const status = $(id);
    status.textContent = message;
    status.dataset.state = state;
    status.dataset.error = String(state === 'error');
  }

  function setBusy(value) {
    busy = value;
    picker.disabled = value;
    drop.disabled = value;
    retry.disabled = value;
    $('diskExportFields').disabled = value;
    if (value) drop.classList.remove('dragging');
  }

  function showSize(element, bytes) {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
    const unit = bytes > 0 ? Math.min(units.length - 1, Math.floor(Math.log2(bytes) / 10)) : 0;
    const text = (bytes / 1024 ** unit).toLocaleString('zh-CN', { maximumFractionDigits: 2 });
    element.textContent = text + ' ' + units[unit];
    element.title = bytes.toLocaleString('zh-CN') + ' 字节';
    element.dataset.bytes = String(bytes);
  }

  function changeCredential() {
    secret.value = '';
    secret.labels[0].textContent = kind.value === 'recovery' ? '48 位恢复密钥' : '已知口令';
    setMessage('diskExportStatus', '');
  }

  function changeVolume() {
    const volume = report.partitions.find(item => String(item.index) === volumes.value);
    const allowRecovery = volume?.encryption === 'BitLocker';
    const recovery = kind.querySelector('[value="recovery"]');
    recovery.disabled = !allowRecovery;
    recovery.hidden = !allowRecovery;
    kind.value = 'passphrase';
    changeCredential();
  }

  function renderReport() {
    $('diskFormat').textContent = report.format;
    showSize($('diskSize'), report.sizeBytes);
    const rows = $('diskPartitionRows');
    const notes = $('diskNotes');
    rows.replaceChildren();
    volumes.replaceChildren();
    notes.replaceChildren();
    for (const item of report.partitions) {
      const row = rows.insertRow();
      row.dataset.index = String(item.index);
      row.insertCell().textContent = item.index;
      row.insertCell().textContent = item.startBytes;
      showSize(row.insertCell(), item.sizeBytes);
      row.insertCell().textContent = item.description || '—';
      row.insertCell().textContent = item.encryption || '未识别';
      if (item.encryption === 'BitLocker' || item.encryption === 'LUKS') {
        volumes.add(new Option('卷 ' + item.index + ' · ' + item.encryption, String(item.index)));
      }
    }
    for (const note of report.notes) {
      const entry = document.createElement('li');
      entry.textContent = note;
      notes.appendChild(entry);
    }
    notes.hidden = !notes.childElementCount;
    $('diskTableWrap').hidden = !rows.childElementCount;
    $('diskEmpty').hidden = !!rows.childElementCount;
    $('diskExportPanel').hidden = !volumes.length;
    if (volumes.length) changeVolume();
    $('diskResult').hidden = false;
  }

  async function inspect(path) {
    if (busy || !path) return;
    setBusy(true);
    imagePath = path;
    report = null;
    secret.value = '';
    $('diskFileName').textContent = path.split(/[\\/]/).pop() || path;
    $('diskImagePath').textContent = path;
    $('diskFormats').hidden = true;
    $('diskResult').hidden = true;
    $('diskExportPanel').hidden = true;
    retry.hidden = true;
    setMessage('diskStatus', '正在只读分析镜像…', 'busy');
    setMessage('diskExportStatus', '');
    try {
      report = await invoke('inspect_disk_image', { path });
      renderReport();
      retry.textContent = '重新分析';
      setMessage('diskStatus', '分析完成，共识别 ' + report.partitions.length + ' 个分区或卷。', 'done');
    } catch (error) {
      report = null;
      retry.textContent = '重试分析';
      setMessage('diskStatus', '分析失败：' + (error.message || error), 'error');
    } finally {
      retry.hidden = false;
      setBusy(false);
    }
  }

  async function choose() {
    if (busy) return;
    setBusy(true);
    let chosen;
    try {
      chosen = await dialog.open({ title: '选择证据镜像', directory: false, multiple: false, filters: [
        { name: '磁盘镜像', extensions: ['raw', 'dd', 'img', 'e01', 'vhd', 'vhdx'] },
        { name: '所有文件', extensions: ['*'] }
      ] });
    } catch (error) {
      setMessage('diskStatus', '无法打开文件选择器：' + (error.message || error), 'error');
    } finally {
      setBusy(false);
    }
    if (typeof chosen === 'string') await inspect(chosen);
  }

  $('diskExportForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (busy || !report || !secret.value || !volumes.value) return;
    setBusy(true);
    try {
      const output = await dialog.save({
        title: '将解密卷另存为新文件',
        defaultPath: 'volume-' + volumes.value + '.img',
        filters: [{ name: 'RAW 卷镜像', extensions: ['img', 'raw', 'dd'] }]
      });
      if (!output) return;
      const args = { path: imagePath, index: Number(volumes.value), credentialType: kind.value, credential: secret.value, output };
      secret.value = '';
      setMessage('diskExportStatus', '正在解密并写入卷镜像，请保持窗口开启。', 'busy');
      const pending = invoke('export_disk_volume', args);
      args.credential = '';
      const result = await pending;
      setMessage('diskExportStatus', '已导出 ' + result.bytesWritten.toLocaleString('zh-CN') + ' 字节至 ' + output, 'done');
    } catch (error) {
      setMessage('diskExportStatus', '导出失败：' + (error.message || error), 'error');
    } finally {
      secret.value = '';
      setBusy(false);
    }
  });

  picker.addEventListener('click', choose);
  drop.addEventListener('click', choose);
  retry.addEventListener('click', () => inspect(imagePath));
  kind.addEventListener('change', changeCredential);
  volumes.addEventListener('change', changeVolume);
  document.querySelector('.app-nav').addEventListener('click', () => {
    if (!view.classList.contains('active')) {
      secret.value = '';
      drop.classList.remove('dragging');
    }
  });
  const appWindow = window.__TAURI__.window.appWindow;
  Promise.all([
    appWindow.listen('tauri://file-drop-hover', () => {
      if (view.classList.contains('active') && !busy) drop.classList.add('dragging');
    }),
    appWindow.listen('tauri://file-drop-cancelled', () => drop.classList.remove('dragging')),
    appWindow.listen('tauri://file-drop', event => {
      drop.classList.remove('dragging');
      if (!view.classList.contains('active') || busy) return;
      const paths = event.payload;
      if (Array.isArray(paths) && paths.length === 1 && typeof paths[0] === 'string') inspect(paths[0]);
      else setMessage('diskStatus', '请一次拖入一个镜像文件。分段 E01 只需拖入首段。', 'error');
    })
  ]).catch(() => setMessage('diskStatus', '拖放不可用，请使用“选择镜像”。', 'error'));
})();
