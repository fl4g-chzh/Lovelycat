(() => {
  const controls = document.querySelector('.window-controls');
  const appWindow = window.__TAURI__?.window?.appWindow;
  if (!controls || !appWindow) return;
  let updateId = 0;
  const updateWindowState = async () => {
    const currentId = ++updateId;
    try {
      const maximized = await appWindow.isMaximized();
      if (currentId !== updateId) return;
      document.body.classList.toggle('window-maximized', maximized);
      const button = controls.querySelector('[data-action="maximize"]');
      const label = maximized ? '还原' : '最大化';
      button.title = label;
      button.setAttribute('aria-label', label);
    } catch (error) {
      console.error('Could not synchronize window controls', error);
    }
  };
  for (const [action, label] of [['minimize', '最小化'], ['maximize', '最大化'], ['close', '关闭']]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'window-dot';
    button.dataset.action = action;
    button.title = label;
    button.setAttribute('aria-label', label);
    button.addEventListener('click', async () => {
      if (action !== 'maximize') return appWindow[action]();
      button.disabled = true;
      try {
        if (await appWindow.isMaximized()) await appWindow.unmaximize();
        else await appWindow.maximize();
        await updateWindowState();
      } finally {
        button.disabled = false;
      }
    });
    controls.appendChild(button);
  }
  appWindow.onResized(updateWindowState).then(updateWindowState).catch(error => console.error('Could not watch window size', error));
})();
