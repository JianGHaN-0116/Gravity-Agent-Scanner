const state = {
  lastSnapshot: null,
  timestamps: [],
  trafficRx: [],
  trafficTx: [],
  trafficTotal: [],
  rateRx: [],
  rateTx: [],
  rateTotal: [],
  trafficPlot: null,
  ratePlot: null,
  requestInFlight: false,
};

const MAX_POINTS = 240;
const PLOT_HEIGHT = 260;
const REFRESH_MS = 400;
const WINDOW_SECONDS = 120;
const CACHE_KEY = 'network_dashboard_realtime_cache_eno1';

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) node.textContent = value;
}

function safeValue(value, fallback = '-') {
  if (value === undefined || value === null || value === '') return fallback;
  return String(value);
}

function makeYRange(min, max) {
  if (!Number.isFinite(min) || !Number.isFinite(max)) return [0, 1];
  if (max <= 0) return [0, 1];
  const padding = Math.max((max - min) * 0.12, max * 0.05, 0.05);
  return [Math.max(0, min - padding), max + padding];
}

function yRangeFromSeries(seriesList) {
  const values = [];
  seriesList.forEach((list) => list.forEach((v) => values.push(v)));
  if (values.length === 0) return [0, 1];
  const min = Math.min(...values);
  const max = Math.max(...values);
  return makeYRange(min, max);
}

function createPlot(containerId, title, yLabel, tooltipId, unitLabel) {
  const container = document.getElementById(containerId);
  if (!container || typeof uPlot === 'undefined') return null;
  const tooltip = document.getElementById(tooltipId);

  const width = Math.max(320, Math.floor(container.clientWidth));

  return new uPlot(
    {
      width,
      height: PLOT_HEIGHT,
      title,
      scales: {
        x: { time: true },
        y: {
          auto: false,
          range: () => [0, 1],
        },
      },
      axes: [
        {
          size: 44,
          stroke: '#9ec4cf',
          grid: { stroke: '#2b5b69' },
          values: (u, vals) => vals.map((v) => new Date(v * 1000).toLocaleTimeString()),
        },
        {
          size: 52,
          stroke: '#9ec4cf',
          grid: { stroke: '#2b5b69' },
          label: yLabel,
        },
      ],
      series: [
        {},
        { label: '接收', stroke: '#4dabf7', width: 2 },
        { label: '发送', stroke: '#ffa94d', width: 2 },
        { label: '总量', stroke: '#63e6be', width: 2 },
      ],
      legend: { show: false },
      hooks: {
        setCursor: [
          (u) => {
            if (!tooltip) return;
            const idx = u.cursor.idx;
            if (idx == null || idx < 0 || !u.data || !u.data[0] || u.data[0].length === 0) {
              tooltip.textContent = '移动鼠标查看数据';
              return;
            }
            const ts = u.data[0][idx];
            const rx = u.data[1][idx] ?? 0;
            const tx = u.data[2][idx] ?? 0;
            const total = u.data[3][idx] ?? 0;
            tooltip.innerHTML = `${new Date(ts * 1000).toLocaleTimeString()}<br/>接收: ${rx.toFixed(3)} ${unitLabel}<br/>发送: ${tx.toFixed(3)} ${unitLabel}<br/>总量: ${total.toFixed(3)} ${unitLabel}`;
          },
        ],
      },
    },
    [[], [], [], []],
    container
  );
}

function saveCache() {
  try {
    const payload = {
      timestamps: state.timestamps,
      trafficRx: state.trafficRx,
      trafficTx: state.trafficTx,
      trafficTotal: state.trafficTotal,
      rateRx: state.rateRx,
      rateTx: state.rateTx,
      rateTotal: state.rateTotal,
      lastSnapshot: state.lastSnapshot,
      savedAt: Date.now() / 1000,
    };
    localStorage.setItem(CACHE_KEY, JSON.stringify(payload));
  } catch (_err) {}
}

function loadCache() {
  try {
    const raw = localStorage.getItem(CACHE_KEY);
    if (!raw) return;
    const payload = JSON.parse(raw);
    const now = Date.now() / 1000;
    const timestamps = Array.isArray(payload.timestamps) ? payload.timestamps : [];
    const cutoff = now - WINDOW_SECONDS;

    const filteredIdx = [];
    for (let i = 0; i < timestamps.length; i += 1) {
      if (typeof timestamps[i] === 'number' && timestamps[i] >= cutoff) {
        filteredIdx.push(i);
      }
    }

    const pick = (arr) => filteredIdx.map((i) => (Array.isArray(arr) ? Number(arr[i] ?? 0) : 0));
    state.timestamps = pick(payload.timestamps);
    state.trafficRx = pick(payload.trafficRx);
    state.trafficTx = pick(payload.trafficTx);
    state.trafficTotal = pick(payload.trafficTotal);
    state.rateRx = pick(payload.rateRx);
    state.rateTx = pick(payload.rateTx);
    state.rateTotal = pick(payload.rateTotal);

    if (payload.lastSnapshot && typeof payload.lastSnapshot.timestamp === 'number') {
      state.lastSnapshot = payload.lastSnapshot;
    }
  } catch (_err) {}
}

async function bootstrapFromHistory() {
  try {
    const resp = await fetch('/api/network/history?iface=eno1&range=1h&max_points=1800');
    if (!resp.ok) return;
    const payload = await resp.json();
    const points = Array.isArray(payload.points) ? payload.points : [];
    if (points.length === 0) return;

    const cutoff = Date.now() / 1000 - WINDOW_SECONDS;
    const recent = points.filter((item) => Number(item.timestamp) >= cutoff);
    if (recent.length === 0) return;

    state.timestamps = recent.map((item) => Number(item.timestamp));
    state.trafficRx = recent.map((item) => Number(item.rx_delta_bytes || 0) / 1024 / 1024);
    state.trafficTx = recent.map((item) => Number(item.tx_delta_bytes || 0) / 1024 / 1024);
    state.trafficTotal = recent.map((item) => Number(item.total_delta_bytes || 0) / 1024 / 1024);
    state.rateRx = recent.map((item) => (Number(item.rx_rate_bps || 0) * 8) / 1_000_000);
    state.rateTx = recent.map((item) => (Number(item.tx_rate_bps || 0) * 8) / 1_000_000);
    state.rateTotal = recent.map((item) => (Number(item.total_rate_bps || 0) * 8) / 1_000_000);

    trimSeries();
    updatePlots();
    saveCache();
  } catch (_err) {}
}

function updatePlots() {
  if (!state.trafficPlot || !state.ratePlot) return;

  state.trafficPlot.setData([
    state.timestamps,
    state.trafficRx,
    state.trafficTx,
    state.trafficTotal,
  ]);
  const [tMin, tMax] = yRangeFromSeries([state.trafficRx, state.trafficTx, state.trafficTotal]);
  state.trafficPlot.setScale('y', { min: tMin, max: tMax });
  if (state.timestamps.length > 0) {
    const xMax = state.timestamps[state.timestamps.length - 1];
    const xMin = xMax - WINDOW_SECONDS;
    state.trafficPlot.setScale('x', { min: xMin, max: Math.max(xMin + 1, xMax) });
  }

  state.ratePlot.setData([
    state.timestamps,
    state.rateRx,
    state.rateTx,
    state.rateTotal,
  ]);
  const [rMin, rMax] = yRangeFromSeries([state.rateRx, state.rateTx, state.rateTotal]);
  state.ratePlot.setScale('y', { min: rMin, max: rMax });
  if (state.timestamps.length > 0) {
    const xMax = state.timestamps[state.timestamps.length - 1];
    const xMin = xMax - WINDOW_SECONDS;
    state.ratePlot.setScale('x', { min: xMin, max: Math.max(xMin + 1, xMax) });
  }
}

function resizePlots() {
  const trafficNode = document.getElementById('rt-traffic-chart');
  const rateNode = document.getElementById('rt-rate-chart');
  if (state.trafficPlot && trafficNode) {
    state.trafficPlot.setSize({ width: Math.max(320, Math.floor(trafficNode.clientWidth)), height: PLOT_HEIGHT });
  }
  if (state.ratePlot && rateNode) {
    state.ratePlot.setSize({ width: Math.max(320, Math.floor(rateNode.clientWidth)), height: PLOT_HEIGHT });
  }
}

function trimSeries() {
  while (state.timestamps.length > MAX_POINTS) {
    state.timestamps.shift();
    state.trafficRx.shift();
    state.trafficTx.shift();
    state.trafficTotal.shift();
    state.rateRx.shift();
    state.rateTx.shift();
    state.rateTotal.shift();
  }

  if (state.timestamps.length === 0) return;
  const cutoffTs = state.timestamps[state.timestamps.length - 1] - WINDOW_SECONDS;
  while (state.timestamps.length > 1 && state.timestamps[0] < cutoffTs) {
    state.timestamps.shift();
    state.trafficRx.shift();
    state.trafficTx.shift();
    state.trafficTotal.shift();
    state.rateRx.shift();
    state.rateTx.shift();
    state.rateTotal.shift();
  }
}

function renderBaseInfo(data) {
  setText('hostname', data.host?.hostname || '-');
  setText('host-ip', data.host?.ip || '-');
  setText('uptime', data.host?.uptime_human || '-');

  setText('tcp-total', String(data.tcp?.total ?? 0));
  setText('tcp-established', String(data.tcp?.established ?? 0));
  setText('tcp-listen', String(data.tcp?.listen ?? 0));

  const eno1 = data.eno1;
  if (!eno1 || !eno1.exists) {
    setText('eno1-operstate', '未检测到 eno1');
    setText('eno1-link', '-');
    setText('eno1-mtu', '-');
    setText('eno1-errors', '-');
    return;
  }

  setText('eno1-operstate', `${safeValue(eno1.operstate)} (carrier=${safeValue(eno1.carrier)})`);
  setText('eno1-link', `${safeValue(eno1.speed_mbps)} Mbps / ${safeValue(eno1.duplex)}`);
  setText('eno1-mtu', safeValue(eno1.mtu));
  setText(
    'eno1-errors',
    `接收错误 ${eno1.rx_errors ?? 0}，发送错误 ${eno1.tx_errors ?? 0}，接收丢包 ${eno1.rx_dropped ?? 0}，发送丢包 ${eno1.tx_dropped ?? 0}`
  );
}

function appendPoint(nowTs, rxDeltaBytes, txDeltaBytes, dt) {
  const totalDelta = rxDeltaBytes + txDeltaBytes;

  state.timestamps.push(nowTs);
  state.trafficRx.push(rxDeltaBytes / 1024 / 1024);
  state.trafficTx.push(txDeltaBytes / 1024 / 1024);
  state.trafficTotal.push(totalDelta / 1024 / 1024);

  state.rateRx.push((rxDeltaBytes * 8) / dt / 1_000_000);
  state.rateTx.push((txDeltaBytes * 8) / dt / 1_000_000);
  state.rateTotal.push((totalDelta * 8) / dt / 1_000_000);

  trimSeries();
  updatePlots();
  saveCache();
}

function handleRealtimePoint(data) {
  const nowTs = data.timestamp;
  const ifaceMetrics = data.interfaces?.eno1;
  if (!ifaceMetrics) {
    state.lastSnapshot = null;
    return;
  }

  if (!state.lastSnapshot) {
    state.lastSnapshot = {
      timestamp: nowTs,
      rxBytes: ifaceMetrics.rx_bytes ?? 0,
      txBytes: ifaceMetrics.tx_bytes ?? 0,
    };
    return;
  }

  const dt = nowTs - state.lastSnapshot.timestamp;
  if (dt <= 0) {
    state.lastSnapshot = {
      timestamp: nowTs,
      rxBytes: ifaceMetrics.rx_bytes ?? 0,
      txBytes: ifaceMetrics.tx_bytes ?? 0,
    };
    return;
  }

  const rxDelta = Math.max(0, (ifaceMetrics.rx_bytes ?? 0) - state.lastSnapshot.rxBytes);
  const txDelta = Math.max(0, (ifaceMetrics.tx_bytes ?? 0) - state.lastSnapshot.txBytes);

  appendPoint(nowTs, rxDelta, txDelta, dt);

  state.lastSnapshot = {
    timestamp: nowTs,
    rxBytes: ifaceMetrics.rx_bytes ?? 0,
    txBytes: ifaceMetrics.tx_bytes ?? 0,
  };
}

async function refreshRealtime() {
  if (state.requestInFlight) {
    return;
  }
  state.requestInFlight = true;
  try {
    const resp = await fetch('/api/network/status');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    renderBaseInfo(data);
    handleRealtimePoint(data);
    setText('last-updated', `最后更新：${new Date().toLocaleString()}`);
  } catch (err) {
    setText('last-updated', `更新失败：${String(err)}`);
  } finally {
    state.requestInFlight = false;
  }
}

state.trafficPlot = createPlot('rt-traffic-chart', '实时流量（MB/采样间隔）', 'MB', 'rt-traffic-tooltip', 'MB');
state.ratePlot = createPlot('rt-rate-chart', '实时速率（Mbps）', 'Mbps', 'rt-rate-tooltip', 'Mbps');
loadCache();
trimSeries();
updatePlots();
window.addEventListener('resize', resizePlots);
resizePlots();

bootstrapFromHistory().finally(() => {
  refreshRealtime();
  setInterval(refreshRealtime, REFRESH_MS);
});
