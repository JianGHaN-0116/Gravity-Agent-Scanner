const state = {
  sources: [],
  selectedSource: null,
  tables: [],
  selectedTable: null,
  pageSize: 50,
  offset: 0,
};

function $(id) {
  return document.getElementById(id);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const payload = await res.json();
  if (!res.ok || !payload.ok) {
    throw new Error(payload.error || `Request failed: ${res.status}`);
  }
  return payload;
}

function setStatus(id, text, isError = false) {
  const el = $(id);
  el.textContent = text || "";
  el.style.color = isError ? "#a33b22" : "";
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function drawBarChart(canvasId, items, valueKey, labelKey) {
  const canvas = $(canvasId);
  const ctx = canvas.getContext("2d");
  const width = canvas.width = canvas.clientWidth * window.devicePixelRatio;
  const height = canvas.height = canvas.clientHeight * window.devicePixelRatio;
  ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
  ctx.clearRect(0, 0, canvas.clientWidth, canvas.clientHeight);

  if (!items.length) {
    ctx.fillStyle = "#6b706b";
    ctx.font = '14px "Avenir Next", sans-serif';
    ctx.fillText("暂无可视化数据", 20, 32);
    return;
  }

  const w = canvas.clientWidth;
  const h = canvas.clientHeight;
  const left = 18;
  const top = 18;
  const barHeight = Math.max(18, Math.floor((h - top * 2) / items.length) - 8);
  const maxValue = Math.max(...items.map((item) => Number(item[valueKey] || 0)), 1);

  items.forEach((item, index) => {
    const y = top + index * (barHeight + 8);
    const value = Number(item[valueKey] || 0);
    const label = String(item[labelKey] ?? "");
    const barWidth = ((w - 180) * value) / maxValue;

    ctx.fillStyle = "rgba(32, 93, 104, 0.12)";
    ctx.fillRect(150, y, w - 170, barHeight);

    ctx.fillStyle = index % 2 === 0 ? "#c95e37" : "#205d68";
    ctx.fillRect(150, y, Math.max(barWidth, 6), barHeight);

    ctx.fillStyle = "#1f2a30";
    ctx.font = '12px "Avenir Next", sans-serif';
    ctx.fillText(label.slice(0, 20), left, y + barHeight * 0.7);
    ctx.fillText(String(value), Math.min(w - 36, 158 + barWidth), y + barHeight * 0.7);
  });
}

function sourceIdentity(source) {
  return `${source.engine}::${source.source}`;
}

function sourceSortKey(source) {
  const raw = source.location || source.source || source.label || "";
  return String(raw).replaceAll("\\", "/").toLowerCase();
}

function normalizeSources(sources) {
  const postgres = [];
  const sqlite = [];
  for (const source of sources || []) {
    if (source.engine === "postgres") {
      postgres.push(source);
    } else if (source.engine === "sqlite") {
      sqlite.push(source);
    }
  }
  sqlite.sort((left, right) => sourceSortKey(left).localeCompare(sourceSortKey(right), "zh-CN"));
  return [...postgres, ...sqlite];
}

function sqliteGroupPath(source) {
  const value = String(source.location || source.source || source.label || "").replaceAll("\\", "/");
  const at = value.lastIndexOf("/");
  return at >= 0 ? value.slice(0, at) : "根目录";
}

function createSourceButton(source) {
  const button = document.createElement("button");
  button.className = `source-item ${
    state.selectedSource && sourceIdentity(state.selectedSource) === sourceIdentity(source) ? "active" : ""
  }`;
  button.innerHTML = `
    <strong>${escapeHtml(source.label)}</strong>
    <div class="item-meta">${escapeHtml(source.location || "")}</div>
    <div class="item-meta">${
      source.engine === "postgres"
        ? (source.reachable ? "已连接" : source.configured ? "连接失败" : "未配置")
        : "SQLite"
    }</div>
  `;
  button.addEventListener("click", () => selectSource(source));
  return button;
}

function renderSources() {
  const list = $("sourceList");
  list.innerHTML = "";
  $("sourceCountBadge").textContent = String(state.sources.length);
  $("sqliteCount").textContent = String(state.sources.filter((s) => s.engine === "sqlite").length);

  const postgresSources = state.sources.filter((source) => source.engine === "postgres");
  for (const source of postgresSources) {
    list.appendChild(createSourceButton(source));
  }

  const sqliteSources = state.sources.filter((source) => source.engine === "sqlite");
  const sqliteGroups = new Map();
  for (const source of sqliteSources) {
    const groupPath = sqliteGroupPath(source);
    if (!sqliteGroups.has(groupPath)) {
      sqliteGroups.set(groupPath, []);
    }
    sqliteGroups.get(groupPath).push(source);
  }

  const sortedGroups = Array.from(sqliteGroups.entries()).sort((left, right) => left[0].localeCompare(right[0], "zh-CN"));
  for (const [groupPath, groupSources] of sortedGroups) {
    const details = document.createElement("details");
    details.className = "source-group";
    details.open = groupSources.some((source) => state.selectedSource && sourceIdentity(state.selectedSource) === sourceIdentity(source));

    const summary = document.createElement("summary");
    summary.className = "source-group-summary";
    summary.innerHTML = `
      <span>${escapeHtml(groupPath)}</span>
      <span class="source-group-badge">${groupSources.length}</span>
    `;
    details.appendChild(summary);

    const children = document.createElement("div");
    children.className = "source-group-list";
    for (const source of groupSources) {
      children.appendChild(createSourceButton(source));
    }
    details.appendChild(children);
    list.appendChild(details);
  }

  const pg = state.sources.find((item) => item.engine === "postgres");
  $("pgStatus").textContent = pg?.reachable ? "已连接" : pg?.configured ? "失败" : "未配置";
}

function renderTables() {
  const list = $("tableList");
  list.innerHTML = "";
  $("tableCountBadge").textContent = String(state.tables.length);
  const chartItems = state.tables
    .filter((item) => item.type === "table")
    .slice(0, 10)
    .map((item) => ({ label: item.schema ? `${item.schema}.${item.table}` : item.table, value: item.row_estimate ?? 0 }));
  drawBarChart("tableChart", chartItems, "value", "label");

  for (const table of state.tables) {
    const btn = document.createElement("button");
    btn.className = `table-item ${state.selectedTable?.table === table.table && state.selectedTable?.schema === table.schema ? "active" : ""}`;
    btn.innerHTML = `
      <strong>${escapeHtml(table.schema ? `${table.schema}.${table.table}` : table.table)}</strong>
      <div class="item-meta">${escapeHtml(table.type)}</div>
      <div class="item-meta">估计行数: ${table.row_estimate ?? "-"}</div>
    `;
    btn.addEventListener("click", () => selectTable(table));
    list.appendChild(btn);
  }
}

function renderTableData(columns, rows, total) {
  const thead = $("dataTable").querySelector("thead");
  const tbody = $("dataTable").querySelector("tbody");
  thead.innerHTML = "";
  tbody.innerHTML = "";

  const columnNames = columns.map((col) => col.name || col);
  const headRow = document.createElement("tr");
  columnNames.forEach((name) => {
    const th = document.createElement("th");
    th.textContent = name;
    headRow.appendChild(th);
  });
  thead.appendChild(headRow);

  for (const row of rows) {
    const tr = document.createElement("tr");
    columnNames.forEach((name) => {
      const td = document.createElement("td");
      td.textContent = row[name] == null ? "" : String(row[name]);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }

  $("totalRowsLabel").textContent = String(total);
  $("columnCountLabel").textContent = String(columnNames.length);
  $("pageInfo").textContent = `第 ${Math.floor(state.offset / state.pageSize) + 1} 页`;
}

function renderSqlResult(columns, rows) {
  const thead = $("sqlTable").querySelector("thead");
  const tbody = $("sqlTable").querySelector("tbody");
  thead.innerHTML = "";
  tbody.innerHTML = "";
  const headRow = document.createElement("tr");
  columns.forEach((name) => {
    const th = document.createElement("th");
    th.textContent = name;
    headRow.appendChild(th);
  });
  thead.appendChild(headRow);

  for (const row of rows) {
    const tr = document.createElement("tr");
    columns.forEach((name) => {
      const td = document.createElement("td");
      td.textContent = row[name] == null ? "" : String(row[name]);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
}

async function loadConfig() {
  const payload = await api("/api/config");
  $("pgUrlInput").value = payload.postgres_url || "";
}

async function loadSources() {
  const payload = await api("/api/sources");
  state.sources = normalizeSources(payload.sources);
  if (state.selectedSource) {
    state.selectedSource =
      state.sources.find((source) => sourceIdentity(source) === sourceIdentity(state.selectedSource)) || null;
  }
  renderSources();
  if (!state.selectedSource) {
    const firstSqlite = state.sources.find((source) => source.engine === "sqlite");
    const pg = state.sources.find((source) => source.engine === "postgres" && source.reachable);
    if (pg) {
      await selectSource(pg);
    } else if (firstSqlite) {
      await selectSource(firstSqlite);
    }
  }
}

async function selectSource(source) {
  state.selectedSource = source;
  state.selectedTable = null;
  state.offset = 0;
  renderSources();
  $("selectedSourceLabel").textContent = source.label;
  $("selectedTableLabel").textContent = "未选择";
  setStatus("tableStatus", "正在加载表清单...");
  try {
    const params = new URLSearchParams({ engine: source.engine });
    if (source.engine === "sqlite") params.set("source", source.source);
    const payload = await api(`/api/tables?${params.toString()}`);
    state.tables = payload.tables;
    renderTables();
    setStatus("tableStatus", `已加载 ${payload.tables.length} 张表`);
    if (payload.tables.length) {
      await selectTable(payload.tables[0]);
    }
  } catch (err) {
    state.tables = [];
    renderTables();
    setStatus("tableStatus", err.message, true);
  }
}

async function selectTable(table) {
  state.selectedTable = table;
  state.offset = 0;
  renderTables();
  $("selectedTableLabel").textContent = table.schema ? `${table.schema}.${table.table}` : table.table;
  await loadTableData();
}

async function loadTableData() {
  if (!state.selectedSource || !state.selectedTable) return;
  const search = $("tableSearchInput").value.trim();
  setStatus("tableStatus", "正在加载表数据...");
  const params = new URLSearchParams({
    engine: state.selectedSource.engine,
    table: state.selectedTable.table,
    schema: state.selectedTable.schema || "main",
    limit: String(state.pageSize),
    offset: String(state.offset),
    search,
  });
  if (state.selectedSource.engine === "sqlite") {
    params.set("source", state.selectedSource.source);
  }
  try {
    const payload = await api(`/api/table?${params.toString()}`);
    renderTableData(payload.columns, payload.rows, payload.total);
    const select = $("distributionColumnSelect");
    select.innerHTML = payload.columns
      .map((col) => `<option value="${escapeHtml(col.name)}">${escapeHtml(col.name)}</option>`)
      .join("");
    setStatus("tableStatus", `已加载 ${payload.rows.length} 行，匹配总数 ${payload.total}`);
    await loadDistribution();
  } catch (err) {
    setStatus("tableStatus", err.message, true);
  }
}

async function loadDistribution() {
  if (!state.selectedSource || !state.selectedTable) return;
  const column = $("distributionColumnSelect").value;
  if (!column) {
    drawBarChart("distributionChart", [], "count", "bucket");
    return;
  }
  const params = new URLSearchParams({
    engine: state.selectedSource.engine,
    table: state.selectedTable.table,
    schema: state.selectedTable.schema || "main",
    column,
    limit: "12",
  });
  if (state.selectedSource.engine === "sqlite") {
    params.set("source", state.selectedSource.source);
  }
  try {
    const payload = await api(`/api/distribution?${params.toString()}`);
    drawBarChart("distributionChart", payload.rows, "count", "bucket");
  } catch (err) {
    setStatus("tableStatus", err.message, true);
  }
}

async function savePostgresConfig() {
  const postgres_url = $("pgUrlInput").value.trim();
  setStatus("configStatus", "正在测试 PostgreSQL 连接...");
  try {
    const payload = await api("/api/config", {
      method: "POST",
      body: JSON.stringify({ postgres_url }),
    });
    const status = payload.postgres_status || {};
    if (status.reachable) {
      setStatus("configStatus", `连接成功: ${status.connection.database} / ${status.connection.username}`);
    } else if (status.enabled) {
      setStatus("configStatus", `连接失败: ${status.error || "未知错误"}`, true);
    } else {
      setStatus("configStatus", "已清空 PostgreSQL 配置");
    }
    await loadSources();
  } catch (err) {
    setStatus("configStatus", err.message, true);
  }
}

async function runSql() {
  if (!state.selectedSource) return;
  const sql = $("sqlInput").value.trim();
  if (!sql) return;
  setStatus("sqlStatus", "正在执行 SQL...");
  try {
    const payload = await api("/api/query", {
      method: "POST",
      body: JSON.stringify({
        engine: state.selectedSource.engine,
        source: state.selectedSource.source,
        sql,
        limit: 200,
      }),
    });
    renderSqlResult(payload.columns, payload.rows);
    setStatus("sqlStatus", payload.truncated ? "结果已截断到 200 行" : `返回 ${payload.rows.length} 行`);
  } catch (err) {
    setStatus("sqlStatus", err.message, true);
  }
}

window.addEventListener("resize", () => {
  drawBarChart("tableChart", state.tables.slice(0, 10).map((item) => ({
    label: item.schema ? `${item.schema}.${item.table}` : item.table,
    value: item.row_estimate ?? 0,
  })), "value", "label");
});

$("savePgBtn").addEventListener("click", savePostgresConfig);
$("refreshBtn").addEventListener("click", loadSources);
$("searchBtn").addEventListener("click", () => {
  state.offset = 0;
  loadTableData();
});
$("prevPageBtn").addEventListener("click", () => {
  state.offset = Math.max(0, state.offset - state.pageSize);
  loadTableData();
});
$("nextPageBtn").addEventListener("click", () => {
  state.offset += state.pageSize;
  loadTableData();
});
$("runSqlBtn").addEventListener("click", runSql);
$("distributionColumnSelect").addEventListener("change", loadDistribution);

(async function init() {
  await loadConfig();
  await loadSources();
})();
