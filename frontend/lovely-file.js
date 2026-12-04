(() => {
  const button = $('btnImportHashList');
  const status = $('hashListStatus');
  const field = $('pasteHash');

  button.addEventListener('click', () => withSourceLoad(async () => {
    button.disabled = true;
    try {
      const path = await dialog.open({
        title: '导入哈希文本',
        multiple: false,
        directory: false,
        filters: [
          { name: '哈希文本', extensions: ['txt', 'hash', 'hashes', 'lst'] },
          { name: '所有文件', extensions: ['*'] },
        ],
      });
      if (!path) return;
      const contents = await invoke('read_text_hash_file', { filePath: path });
      const count = contents.split(/\r\n|\r|\n/).filter(line => line.trim()).length;
      currentHash = null;
      hashFile = null;
      johnHashFile = null;
      $('filePath').value = '';
      $('credentialProfile').value = 'auto';
      $('extractInfo').style.display = 'none';
      setHashPreview('cleanedHash', '');
      setHashPreview('johnHash', '');
      field.value = contents;
      refreshCredentialUi();
      status.textContent = `已导入 ${count} 行。请选择算法，然后按所选模式载入。`;
    } catch (error) {
      status.textContent = '导入失败：' + (error.message || error);
    } finally {
      button.disabled = false;
    }
  }));
})();
