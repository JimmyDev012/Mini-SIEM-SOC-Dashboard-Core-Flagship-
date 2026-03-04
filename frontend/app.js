const api = {
  dashboard: () => fetch('/api/dashboard').then(r => r.json()),
  alerts: () => fetch('/api/alerts').then(r => r.json()),
  cases: () => fetch('/api/cases').then(r => r.json()),
  ingest: (log_type, content) => fetch('/api/ingest', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({log_type, content})
  }).then(r => r.json()),
  createCase: (alertId, title) => fetch('/api/cases', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({alert_id: alertId, title})
  }).then(r => r.json())
};

async function loadDashboard() {
  const [dash, alerts, cases] = await Promise.all([api.dashboard(), api.alerts(), api.cases()]);
  renderKpis(dash);
  renderAlerts(alerts);
  renderCases(cases);
  renderList('topIps', dash.top_offending_ips);
  renderList('topUsers', dash.most_targeted_accounts);
  renderList('timeline', dash.timeline);
}

function renderKpis(dash) {
  const cards = [
    ['Events Ingested', dash.total_events],
    ['Critical Alerts', dash.severity_counts.Critical],
    ['High Alerts', dash.severity_counts.High],
    ['Medium Alerts', dash.severity_counts.Medium],
    ['Low Alerts', dash.severity_counts.Low],
  ];
  document.getElementById('kpis').innerHTML = cards.map(([k, v]) => `<div class="card"><div>${k}</div><div class="value">${v}</div></div>`).join('');
}

function renderAlerts(alerts) {
  const tbody = document.querySelector('#alertsTable tbody');
  tbody.innerHTML = alerts.map(a => `
    <tr>
      <td>${a.alert_id}</td><td>${a.alert_type}</td><td class="sev-${a.severity}">${a.severity}</td>
      <td>${Math.round(a.risk_score)}</td><td>${a.mitre_technique_id} / ${a.mitre_tactic}</td><td>${a.status}</td>
      <td><button onclick="openCase(${a.id}, '${a.alert_type.replace(/'/g, '')}')">Create Case</button></td>
    </tr>`).join('');
}

function renderCases(cases) {
  const tbody = document.querySelector('#casesTable tbody');
  tbody.innerHTML = cases.map(c => `<tr><td>${c.case_id}</td><td>${c.title}</td><td>${c.assigned_to}</td><td>${c.status}</td><td><a href="/api/cases/${c.id}/report" target="_blank">Export PDF</a></td></tr>`).join('');
}

function renderList(id, entries) {
  document.getElementById(id).innerHTML = entries.map(([k,v]) => `<li>${k}: ${v}</li>`).join('');
}

async function openCase(alertId, alertType) {
  const title = `Investigation - ${alertType}`;
  await api.createCase(alertId, title);
  loadDashboard();
}

async function ingestSamples() {
  const windows = await fetch('/public_data/logs/windows_security.jsonl').then(r => r.text());
  const ssh = await fetch('/public_data/logs/ssh_auth.log').then(r => r.text());
  const apache = await fetch('/public_data/logs/apache_access.log').then(r => r.text());
  await api.ingest('windows', windows);
  await api.ingest('ssh', ssh);
  await api.ingest('apache', apache);
  loadDashboard();
}

document.getElementById('loadSamples').addEventListener('click', ingestSamples);
loadDashboard();
