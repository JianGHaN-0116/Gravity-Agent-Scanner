const state = {
  lastSnapshot: null,
  trafficChart: null,
  rateChart: null,
};

function formatBytes(num) {
  if (!Number.isFinite(num)) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = num;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[idx]}`;
}

function formatRate(num) {
  return `${formatBytes(num)}/s`;
}

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = value;
  }
}

function safeValue(value, fallback = '-') {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  return String(value);
}

function updateInterfaceTable(interfaces) {
  const body = document.getElementById('iface-table-body');
  if (!body) return;

  const names = Object.keys(interfaces);
  if (names.length === 0) {
    body.innerHTML = '<tr><td colspan="5" class="empty-row">暂无数据</td></tr>';
    return;
  }

  body.innerHTML = names
    .sort()
    .map((name) => {
      const row = interfaces[name];
      return `
      <tr>
        <td><span class="pill">${name}</span></td>
        <td>${formatBytes(row.rx_bytes)}</td>
        <td>${formatBytes(row.tx_bytes)}</td>
        <td>${row.rx_packets.toLocaleString()}</td>
        <td>${row.tx_packets.toLocaleString()}</td>
      </tr>
    `;
    })
    .join('');
}

function renderEno1(eno1) {
  if (!eno1 || !eno1.exists) {
    setText('eno1-operstate', '未检测到 eno1');
    setText('eno1-link', '-');
    setText('eno1-mtu', '-');
    setText('eno1-mac', '-');
    setText('eno1-ipv4', '-');
    setText('eno1-ipv6', '-');
    setText('eno1-errors', '-');
    return;
  }

  setText('eno1-operstate', `${safeValue(eno1.operstate)} (carrier=${safeValue(eno1.carrier)})`);
  setText('eno1-link', `${safeValue(eno1.speed_mbps)} Mbps / ${safeValue(eno1.duplex)}`);
  setText('eno1-mtu', safeValue(eno1.mtu));
  setText('eno1-mac', safeValue(eno1.mac));
  setText('eno1-ipv4', safeValue(eno1.ipv4));
  setText('eno1-ipv6', safeValue(eno1.ipv6));
  setText(
    'eno1-errors',
    `RX err ${eno1.rx_errors ?? 0}, TX err ${eno1.tx_errors ?? 0}, RX drop ${eno1.rx_dropped ?? 0}, TX drop ${eno1.tx_dropped ?? 0}`
  );
}

function computeRate(nowSnapshot) {
  if (!state.lastSnapshot) {
    state.lastSnapshot = nowSnapshot;
    return { rxRate: 0, txRate: 0 };
  }

  const dt = nowSnapshot.timestamp - state.lastSnapshot.timestamp;
  if (dt <= 0) {
    state.lastSnapshot = nowSnapshot;
    return { rxRate: 0, txRate: 0 };
  }

  let prevRx = 0;
  let prevTx = 0;
  let currRx = 0;
  let currTx = 0;

  for (const iface of Object.keys(nowSnapshot.interfaces)) {
    const curr = nowSnapshot.interfaces[iface];
    currRx += curr.rx_bytes;
    currTx += curr.tx_bytes;

    const prev = state.lastSnapshot.interfaces[iface];
    if (prev) {
      prevRx += prev.rx_bytes;
      prevTx += prev.tx_bytes;
    }
  }

  const rxRate = Math.max(0, (currRx - prevRx) / dt);
  const txRate = Math.max(0, (currTx - prevTx) / dt);

  state.lastSnapshot = nowSnapshot;
  return { rxRate, txRate };
}

function render(data) {
  setText('hostname', data.host.hostname || '-');
  setText('host-ip', data.host.ip || '-');
  setText('uptime', data.host.uptime_human || '-');

  setText('tcp-total', String(data.tcp.total ?? 0));
  setText('tcp-established', String(data.tcp.established ?? 0));
  setText('tcp-listen', String(data.tcp.listen ?? 0));

  const { rxRate, txRate } = computeRate(data);
  setText('rx-rate', formatRate(rxRate));
  setText('tx-rate', formatRate(txRate));

  renderEno1(data.eno1);
  updateInterfaceTable(data.interfaces || {});
  setText('last-updated', `最后更新：${new Date().toLocaleString()}`);
}

function buildLineChart(canvasId, title, labels, datasets) {
  const node = document.getElementById(canvasId);
  if (!node || typeof Chart === 'undefined') return null;

  return new Chart(node, {
    type: 'line',
    data: {
      labels,
      datasets,
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { labels: { color: '#dbe6ff' } },
        title: {
          display: true,
          text: title,
          color: '#dbe6ff',
        },
      },
      scales: {
        x: {
          ticks: { color: '#94a9d8', maxTicksLimit: 8 },
          grid: { color: '#2a3c66' },
        },
        y: {
          ticks: { color: '#94a9d8' },
          grid: { color: '#2a3c66' },
        },
      },
    },
  });
}

function renderHistoryCharts(points) {
  const labels = points.map((item) => new Date(item.timestamp * 1000).toLocaleString());

  const trafficRxMB = points.map((item) => item.rx_delta_bytes / 1024 / 1024);
  const trafficTxMB = points.map((item) => item.tx_delta_bytes / 1024 / 1024);
  const trafficTotalMB = points.map((item) => item.total_delta_bytes / 1024 / 1024);

  const rateRxMbps = points.map((item) => (item.rx_rate_bps * 8) / 1_000_000);
  const rateTxMbps = points.map((item) => (item.tx_rate_bps * 8) / 1_000_000);
  const rateTotalMbps = points.map((item) => (item.total_rate_bps * 8) / 1_000_000);

  if (state.trafficChart) state.trafficChart.destroy();
  if (state.rateChart) state.rateChart.destroy();

  state.trafficChart = buildLineChart('traffic-chart', '流量（MB/采样间隔）', labels, [
    {
      label: 'RX',
      data: trafficRxMB,
      borderColor: '#4dabf7',
      backgroundColor: 'rgba(77, 171, 247, 0.15)',
      tension: 0.25,
    },
    {
      label: 'TX',
      data: trafficTxMB,
      borderColor: '#ffa94d',
      backgroundColor: 'rgba(255, 169, 77, 0.15)',
      tension: 0.25,
    },
    {
      label: 'TOTAL',
      data: trafficTotalMB,
      borderColor: '#63e6be',
      backgroundColor: 'rgba(99, 230, 190, 0.15)',
      tension: 0.25,
    },
  ]);

  state.rateChart = buildLineChart('rate-chart', '速率（Mbps）', labels, [
    {
      label: 'RX',
      data: rateRxMbps,
      borderColor: '#4dabf7',
      backgroundColor: 'rgba(77, 171, 247, 0.15)',
      tension: 0.25,
    },
    {
      label: 'TX',
      data: rateTxMbps,
      borderColor: '#ffa94d',
      backgroundColor: 'rgba(255, 169, 77, 0.15)',
      tension: 0.25,
    },
    {
      label: 'TOTAL',
      data: rateTotalMbps,
      borderColor: '#63e6be',
      backgroundColor: 'rgba(99, 230, 190, 0.15)',
      tension: 0.25,
    },
  ]);
}

async function loadHistory() {
  const rangeNode = document.getElementById('history-range');
  const statusNode = document.getElementById('history-status');
  const range = rangeNode ? rangeNode.value : '24h';

  if (statusNode) {
    statusNode.textContent = '正在加载历史数据...';
  }

  try {
    const resp = await fetch(`/api/network/history?iface=eno1&range=${encodeURIComponent(range)}`);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const payload = await resp.json();
    const points = payload.points || [];
    renderHistoryCharts(points);

    if (statusNode) {
      statusNode.textContent = `已加载 ${points.length} 个点（范围：${payload.range}，保留：${payload.retention_days} 天）`;
    }
  } catch (err) {
    if (statusNode) {
      statusNode.textContent = `历史加载失败：${String(err)}`;
    }
  }
}

async function refresh() {
  try {
    const resp = await fetch('/api/network/status');
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const payload = await resp.json();
    render(payload);
  } catch (err) {
    setText('last-updated', `更新失败：${String(err)}`);
  }
}

const loadHistoryBtn = document.getElementById('load-history-btn');
if (loadHistoryBtn) {
  loadHistoryBtn.addEventListener('click', loadHistory);
}

refresh();
loadHistory();
setInterval(refresh, 2000);
