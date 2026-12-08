const byId = id => document.getElementById(id);
const dialog = byId('info-dialog');
let openInfoKey = null;
byId('close-dialog').addEventListener('click', () => dialog.close());
dialog.addEventListener('close', () => { openInfoKey = null; });

function cell(row, value) {
  const td = document.createElement('td');
  td.textContent = value || '—';
  row.append(td);
  return td;
}

function stateCell(row, value) {
  const td = document.createElement('td');
  const pill = document.createElement('span');
  pill.className = 'pill' + (value === '확인' ? ' yes' : value === '공격 중' ? ' active' : '');
  pill.textContent = value || '대기';
  td.append(pill);
  row.append(td);
}

function mapUrl(location) {
  try {
    const url = new URL(location.map_url);
    if (url.origin === 'https://www.google.com' && url.pathname === '/maps/search/' && url.searchParams.get('api') === '1') {
      return url.href;
    }
  } catch (_) { /* Ignore invalid URLs. */ }
  return '';
}

function locationCell(row, device) {
  const td = document.createElement('td');
  const pill = document.createElement('span');
  pill.className = 'pill' + (device.location === '확인' ? ' yes' : '');
  pill.textContent = device.location || '대기';
  td.append(pill);
  const url = device.last_location && mapUrl(device.last_location);
  if (url) {
    const link = document.createElement('a');
    link.href = url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.className = 'map-link';
    link.textContent = '지도 ↗';
    td.append(link);
  }
  row.append(td);
}

function renderInfo(device) {
  const content = byId('info-content');
  content.replaceChildren();
  const fields = [['주소', device.ipv4 || device.ipv6], ['OS', device.info.os],
    ['플랫폼', device.info.platform], ['브라우저', device.info.browser],
    ['CPU 코어', device.info.cores], ['RAM', device.info.ram], ['GPU', device.info.render],
    ['가로', device.info.wd], ['세로', device.info.ht]];
  for (const [label, value] of fields) {
    if (value === undefined || value === null || value === '') continue;
    const line = document.createElement('p');
    line.textContent = `${label}: ${value}`;
    content.append(line);
  }
  if (device.last_location) {
    const location = device.last_location;
    for (const [label, value] of [['마지막 위도', location.lat], ['마지막 경도', location.lon]]) {
      if (!value) continue;
      const line = document.createElement('p');
      line.textContent = `${label}: ${value}`;
      content.append(line);
    }
    const url = mapUrl(location);
    if (url) {
      const link = document.createElement('a');
      link.href = url;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'Google 지도에서 보기 ↗';
      content.append(link);
    }
  }
}

function showInfo(device) {
  openInfoKey = device.ipv4 || device.ipv6;
  renderInfo(device);
  dialog.showModal();
}

function render(state) {
  byId('topology').textContent = state.topology || 'Wi-Fi 확인 전';
  byId('status').textContent = state.status || '대기';
  byId('domain').textContent = state.domain || '—';
  const tbody = byId('devices');
  tbody.replaceChildren();
  for (const device of state.devices || []) {
    const row = document.createElement('tr');
    cell(row, device.ipv4 || 'IPv6 전용');
    cell(row, device.mac || '미관측');
    cell(row, device.ipv6 || 'IPv4만 관측');
    stateCell(row, device.status);
    stateCell(row, device.dns);
    stateCell(row, device.web);
    locationCell(row, device);
    const info = document.createElement('td');
    const button = document.createElement('button');
    button.textContent = '정보 보기';
    button.disabled = !device.info;
    button.addEventListener('click', () => showInfo(device));
    info.append(button);
    row.append(info);
    tbody.append(row);
  }
  if (!tbody.children.length) {
    const row = document.createElement('tr');
    const empty = cell(row, '관측된 기기가 없습니다.');
    empty.colSpan = 8;
    empty.className = 'empty';
    tbody.append(row);
  }
  if (dialog.open && openInfoKey) {
    const current = (state.devices || []).find(device => (device.ipv4 || device.ipv6) === openInfoKey);
    if (current && current.info) renderInfo(current);
    else dialog.close();
  }
  byId('logs').textContent = (state.logs || []).join('\n') || '새 이벤트를 기다리는 중…';
  byId('updated').textContent = `마지막 갱신 ${new Date().toLocaleTimeString('ko-KR')}`;
  const badge = byId('connection');
  badge.textContent = '실시간 연결';
  badge.className = 'badge ok';
}

async function refresh() {
  try {
    const response = await fetch('/api/state', {cache: 'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    render(await response.json());
  } catch (_) {
    const badge = byId('connection');
    badge.textContent = '연결 확인 필요';
    badge.className = 'badge error';
  }
}
refresh();
setInterval(refresh, 2000);
