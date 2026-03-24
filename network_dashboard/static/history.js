const state = {
  trafficPlot: null,
  ratePlot: null,
};

const PLOT_HEIGHT = 300;

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) node.textContent = value;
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
        y: { auto: false, range: () => [0, 1] },
      },
      axes: [
        {
          stroke: '#9ec4cf',
          grid: { stroke: '#2b5b69' },
          values: (u, vals) => vals.map((v) => new Date(v * 1000).toLocaleString()),
        },
        {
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

function updatePlot(plot, x, y1, y2, y3) {
  if (!plot) return;
  plot.setData([x, y1, y2, y3]);
  const [min, max] = yRangeFromSeries([y1, y2, y3]);
  plot.setScale('y', { min, max });
}

function resizePlots() {
  const trafficNode = document.getElementById('hist-traffic-chart');
  const rateNode = document.getElementById('hist-rate-chart');
  if (state.trafficPlot && trafficNode) {
    state.trafficPlot.setSize({ width: Math.max(320, Math.floor(trafficNode.clientWidth)), height: PLOT_HEIGHT });
  }
  if (state.ratePlot && rateNode) {
    state.ratePlot.setSize({ width: Math.max(320, Math.floor(rateNode.clientWidth)), height: PLOT_HEIGHT });
  }
}

function renderHistory(points) {
  const x = points.map((p) => p.timestamp);
  const trafficRx = points.map((p) => p.rx_delta_bytes / 1024 / 1024);
  const trafficTx = points.map((p) => p.tx_delta_bytes / 1024 / 1024);
  const trafficTotal = points.map((p) => p.total_delta_bytes / 1024 / 1024);

  const rateRx = points.map((p) => (p.rx_rate_bps * 8) / 1_000_000);
  const rateTx = points.map((p) => (p.tx_rate_bps * 8) / 1_000_000);
  const rateTotal = points.map((p) => (p.total_rate_bps * 8) / 1_000_000);

  updatePlot(state.trafficPlot, x, trafficRx, trafficTx, trafficTotal);
  updatePlot(state.ratePlot, x, rateRx, rateTx, rateTotal);
}

async function loadHistory() {
  const rangeNode = document.getElementById('history-range');
  const range = rangeNode ? rangeNode.value : '24h';
  setText('history-status', '正在加载历史数据...');

  try {
    const resp = await fetch(`/api/network/history?iface=eno1&range=${encodeURIComponent(range)}&max_points=720`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const payload = await resp.json();
    const points = payload.points || [];

    renderHistory(points);
    setText(
      'history-status',
      `网口 eno1：已加载 ${points.length} 个点（范围：${payload.range}，窗口：${payload.bucket_seconds}s）`
    );
  } catch (err) {
    setText('history-status', `历史加载失败：${String(err)}`);
  }
}

const btn = document.getElementById('load-history-btn');
if (btn) btn.addEventListener('click', loadHistory);

state.trafficPlot = createPlot('hist-traffic-chart', '历史流量（MB/采样间隔）', 'MB', 'hist-traffic-tooltip', 'MB');
state.ratePlot = createPlot('hist-rate-chart', '历史速率（Mbps）', 'Mbps', 'hist-rate-tooltip', 'Mbps');
window.addEventListener('resize', resizePlots);
resizePlots();

loadHistory();
