(() => {
  const currentUrl = document.getElementById("currentPrimaryUrl");
  const message = document.getElementById("primaryServerMessage");
  const switchFeedback = document.getElementById("primarySwitchFeedback");
  const targetSelect = document.getElementById("primaryServerTarget");
  const switchButton = document.getElementById("switchPrimaryServer");
  const refreshButton = document.getElementById("refreshPrimaryServer");
  const nodeCount = document.getElementById("primaryServerNodeCount");
  const nodeList = document.getElementById("primaryServerNodes");
  const migrationSummary = document.getElementById("migrationSummary");

  function escapeHtml(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  async function requestJson(path, options = {}) {
    const response = await fetch(path, {
      credentials: "include",
      ...options,
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.ok !== true) {
      const error = new Error(data.error || `请求失败（HTTP ${response.status}）`);
      error.data = data;
      throw error;
    }
    return data;
  }

  function renderNodes(nodes) {
    const onlineCount = nodes.filter(node => node.online).length;
    nodeCount.textContent = `${onlineCount} / ${nodes.length} 在线`;
    nodeList.innerHTML = nodes.map(node => {
      const primary = node.enabled && node.state === "active";
      const switching = node.state === "switching";
      const status = primary ? "当前主服务器" : switching ? "切换中" : node.online ? "可切换节点" : "无法连接";
      const statusClass = primary ? "is-primary" : switching ? "is-switching" : node.online ? "is-online" : "is-offline";
      const detail = node.online
        ? `配置目标 ${escapeHtml(node.primaryUrl || "-")}`
        : escapeHtml(node.error || "服务器暂时无法连接");
      return `<article class="primary-server-node ${statusClass}">
        <div><strong>${escapeHtml(node.url)}</strong><p>${detail}</p></div>
        <span class="primary-server-node__status">${status}</span>
      </article>`;
    }).join("");
  }

  function render(data) {
    currentUrl.textContent = data.config.primaryUrl;
    const activeNodes = data.nodes.filter(node => node.enabled && node.state === "active");
    const unavailable = data.nodes.filter(node => !node.online);
    const switching = data.config.state === "switching" || data.nodes.some(node => node.state === "switching");
    if (switching) {
      message.textContent = "检测到尚未完成的切换状态，可选择目标节点重新执行切换。";
      message.className = "primary-server-message is-warning";
    } else if (activeNodes.length !== 1) {
      message.textContent = activeNodes.length ? "检测到多个主服务器，请先核对节点状态。" : "没有检测到可写入的主服务器。";
      message.className = "primary-server-message is-warning";
    } else if (unavailable.length) {
      message.textContent = `当前主服务器可用，${unavailable.length} 台节点离线，在线后可执行切换。`;
      message.className = "primary-server-message is-warning";
    } else {
      message.textContent = "全部节点已读取到当前配置。";
      message.className = "primary-server-message is-ready";
    }

    const selected = targetSelect.value;
    targetSelect.innerHTML = data.nodes.map(node =>
      `<option value="${escapeHtml(node.url)}">${escapeHtml(node.url)}${node.enabled ? " · 当前主服务器" : ""}</option>`
    ).join("");
    targetSelect.value = data.nodes.some(node => node.url === selected)
      ? selected
      : (data.nodes.find(node => node.enabled && node.online)?.url
        || data.nodes.find(node => node.online)?.url
        || data.config.primaryUrl);
    switchButton.disabled = !targetSelect.value || unavailable.length > 0;
    renderNodes(data.nodes);
  }

  async function load() {
    refreshButton.disabled = true;
    switchButton.disabled = true;
    targetSelect.disabled = true;
    try {
      render(await requestJson("/api/admin/primary-server-config"));
      targetSelect.disabled = switchButton.disabled;
    } catch (error) {
      nodeCount.textContent = "状态未知";
      targetSelect.replaceChildren();
      currentUrl.textContent = "读取失败";
      message.textContent = error.message;
      message.className = "primary-server-message is-error";
      nodeList.textContent = "暂时无法读取节点状态。";
    } finally {
      refreshButton.disabled = false;
    }
  }

  const receiptForm = document.getElementById("receiptForm");
  const receiptRunId = document.getElementById("receiptRunId");
  const receiptMessage = document.getElementById("receiptMessage");
  const receiptList = document.getElementById("receiptList");
  let receiptRequest = 0;
  async function loadReceipts() {
    const current = ++receiptRequest;
    const runId = receiptRunId.value.trim();
    receiptList.replaceChildren();
    receiptMessage.textContent = "正在查询执行节点回执…";
    try {
      const query = runId ? `?runId=${encodeURIComponent(runId)}` : "";
      const data = await requestJson(`/api/admin/dispatch-receipts${query}`);
      if (current !== receiptRequest) return;
      const records = data.receipts;
      receiptMessage.textContent = records.length
        ? `已确认 ${records.length} 条节点接收回执（北京时间）`
        : runId ? "全部节点未查到该编号的回执。" : "全部节点暂无可核验的回执。";
      if (data.unreadable) receiptMessage.textContent += ` 有 ${data.unreadable} 条回执无法核验。`;
      for (const record of records) {
        const row = document.createElement("li");
        const id = document.createElement("code");
        const stamp = document.createElement("time");
        const server = document.createElement("span");
        id.textContent = record.runId;
        server.textContent = record.serverUrl || location.hostname;
        stamp.dateTime = record.acceptedAt;
        stamp.textContent = record.acceptedAt.slice(0, 19).replace("T", " ");
        row.append(server, id, stamp);
        receiptList.append(row);
      }
    } catch (error) {
      if (current === receiptRequest) receiptMessage.textContent = `回执查询失败：${error.message}`;
    }
  }
  receiptForm.addEventListener("submit", event => {
    event.preventDefault();
    loadReceipts();
  });
  refreshButton.addEventListener("click", () => {
    load();
    loadReceipts();
  });
  switchButton.addEventListener("click", async () => {
    const target = targetSelect.value;
    if (!target || !window.confirm(`将主服务器切换到 ${target}？\n\n切换会先暂停全网写入，迁移当前主数据库和运行配置，并备份目标节点现有数据库。全部节点成功后才会启用新主服务器。`)) return;
    switchButton.disabled = true;
    refreshButton.disabled = true;
    targetSelect.disabled = true;
    switchFeedback.hidden = true;
    message.textContent = "正在检查节点并执行切换，请稍候…";
    message.className = "primary-server-message is-warning";
    let feedback = "";
    let failed = false;
    try {
      const result = await requestJson("/api/admin/primary-server-config/switch", {
        method: "POST",
        body: JSON.stringify({ primaryUrl: target }),
      });
      const counts = result.migratedCounts || {};
      const labels = [["schools", "学校"], ["users", "用户"], ["user_schedules", "排班"], ["renewal_profiles", "续费资料"], ["service_audits", "上报与审计"], ["reserve_results", "预约结果"]];
      migrationSummary.innerHTML = labels.map(([key, label]) => `<div><dt>${label}</dt><dd>${Number(counts[key] || 0)}</dd></div>`).join("");
      migrationSummary.hidden = false;
      feedback = `${result.message || "主服务器切换完成。"} 主数据库和环境配置已迁移，目标节点备份已生成。`;
    } catch (error) {
      feedback = error.message;
      failed = true;
      migrationSummary.hidden = true;
      migrationSummary.replaceChildren();
    } finally {
      await load();
      switchFeedback.hidden = false;
      switchFeedback.textContent = feedback;
      switchFeedback.className = `primary-server-message ${failed ? "is-error" : "is-ready"}`;
    }
  });

  load();
  loadReceipts();
})();
