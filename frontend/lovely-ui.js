"use strict";

const lovelyUI = (() => {
  const node = id => document.getElementById(id);
  const tabs = [node("outputTab"), node("resultsTab")];
  const chooseTab = tab => {
    for (const item of tabs) {
      const active = item === tab;
      item.setAttribute("aria-selected", String(active));
      item.classList.toggle("active", active);
      item.tabIndex = active ? 0 : -1;
      node(item.getAttribute("aria-controls")).hidden = !active;
    }
    if (tab === tabs[0]) node("console").scrollTop = node("console").scrollHeight;
  };
  tabs.forEach((tab, index) => {
    tab.onclick = () => chooseTab(tab);
    tab.onkeydown = event => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      const next = tabs[event.key === "Home" ? 0 : event.key === "End" ? 1 : 1 - index];
      chooseTab(next);
      next.focus();
    };
  });

  let generation = 0;
  let haveTotalSpeed = false;
  function setState(state) {
    node("taskState").textContent = state;
    node("footerState").textContent = state;
  }
  function beginTask() {
    generation += 1;
    haveTotalSpeed = false;
    setState("准备中");
    node("taskProgress").removeAttribute("value");
    node("taskProgressValue").textContent = "等待进度";
    node("taskSpeed").textContent = "—";
    node("taskRecovered").textContent = "—";
    node("taskResults").textContent = "暂无本次任务结果";
    return generation;
  }
  function finishTask(state) {
    setState(state);
    if (!node("taskProgress").hasAttribute("value")) {
      node("taskProgress").value = 0;
      node("taskProgressValue").textContent = "无进度数据";
    }
  }
  function updateMetrics(line) {
    for (const raw of String(line).split(/[\r\n]+/)) {
      const text = raw.trim();
      const progress = /^Progress[.\s]*:\s*[\d,]+\s*\/\s*[\d,]+\s*\(([\d.]+)%\)/i.exec(text);
      if (progress && Number(progress[1]) <= 100) {
        node("taskProgress").value = Number(progress[1]);
        node("taskProgressValue").textContent = progress[1] + "%";
      }
      const speed = /^Speed\.?#(\d+|\*)[.\s]*:\s*([\d.,]+\s*[kMGTPE]?H\/s)\b/i.exec(text);
      if (speed && (speed[1] === "*" || !haveTotalSpeed)) {
        haveTotalSpeed = speed[1] === "*";
        node("taskSpeed").textContent = speed[2] + (haveTotalSpeed ? "" : " (#" + speed[1] + ")");
      }
      const recovered = /^Recovered[.\s]*:\s*([\d,]+\s*\/\s*[\d,]+)(?:\s*\(([\d.]+)%\))?/i.exec(text);
      if (recovered) node("taskRecovered").textContent = recovered[1] + (recovered[2] ? " (" + recovered[2] + "%)" : "");
      const status = /^Status[.\s]*:\s*(Running|Paused)\b/i.exec(text);
      if (status) setState(status[1].toLowerCase() === "paused" ? "已暂停" : "运行中");
    }
  }
  function showPasswords(passwords, taskGeneration) {
    if (generation !== taskGeneration) return;
    const list = document.createElement("ol");
    for (const password of passwords) {
      const item = document.createElement("li");
      item.textContent = password === null ? "无密码" : password === "" ? "空密码" : password;
      list.appendChild(item);
    }
    node("taskResults").replaceChildren(list);
  }

  function findModes() {
    const needle = node("modeSearch").value.trim().toLowerCase();
    const box = node("modeMatches");
    box.replaceChildren();
    box.hidden = !needle;
    if (!needle) return;
    const matching = Array.from(node("mode").options).filter(option =>
      option.text.toLowerCase().includes(needle));
    matching.sort((first, second) => Number(second.value === needle) - Number(first.value === needle));
    for (const option of matching) {
      const choice = document.createElement("button");
      choice.type = "button";
      choice.className = "secondary mode-match";
      choice.textContent = option.text;
      choice.onclick = () => {
        node("mode").value = option.value;
        node("mode").dispatchEvent(new Event("change"));
        node("modeSearch").value = "";
        findModes();
        node("mode").focus();
      };
      box.appendChild(choice);
    }
    if (!matching.length) box.textContent = "没有匹配的模式";
  }
  node("modeSearch").oninput = findModes;
  node("modeSearch").onkeydown = event => {
    if (event.key === "Escape") {
      node("modeSearch").value = "";
      findModes();
    }
    if (event.key === "ArrowDown" && node("modeMatches").firstElementChild) {
      event.preventDefault();
      node("modeMatches").firstElementChild.focus();
    }
    if (event.key === "Enter") node("modeMatches").firstElementChild?.click();
  };

  return {beginTask, finishTask, setState, updateMetrics, showPasswords, findModes};
})();
