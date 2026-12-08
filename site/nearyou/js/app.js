const ipBox = document.getElementById('client-ip');
const button = document.getElementById('share-location');
const userAgent = navigator.userAgent || 'Unknown';
const osName = /Windows/i.test(userAgent) ? 'Windows'
  : /Android/i.test(userAgent) ? 'Android'
  : /iPhone|iPad/i.test(userAgent) ? 'iOS'
  : /Mac OS/i.test(userAgent) ? 'macOS'
  : /Linux/i.test(userAgent) ? 'Linux' : navigator.platform || 'Unknown';

async function post(path, data) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(data)
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response;
}

fetch('/client_ip.php')
  .then(response => response.json())
  .then(data => { ipBox.textContent = data.ip ? `내 IP: ${data.ip}` : 'IP 확인 실패'; })
  .catch(() => { ipBox.textContent = 'IP 확인 실패'; });

post('/info_handler.php', {
  Ptf: navigator.platform || 'Unknown',
  Brw: userAgent,
  Cc: navigator.hardwareConcurrency || 'Unknown',
  Ram: navigator.deviceMemory || 'Unknown',
  Ven: 'Unknown', Ren: 'Unknown',
  Ht: String(screen.height), Wd: String(screen.width),
  Os: osName
}).catch(() => {});

button.addEventListener('click', () => {
  if (!navigator.geolocation) {
    button.textContent = '위치 기능을 지원하지 않습니다';
    post('/error_handler.php', { Status: 'failed', Error: 'Geolocation unsupported' }).catch(() => {});
    return;
  }
  button.disabled = true;
  button.textContent = '위치 확인 중…';
  navigator.geolocation.getCurrentPosition(async position => {
    const c = position.coords;
    try {
      await post('/result_handler.php', {
        Status: 'success', Lat: `${c.latitude} deg`, Lon: `${c.longitude} deg`,
        Acc: `${c.accuracy} m`, Alt: c.altitude == null ? 'Not Available' : `${c.altitude} m`,
        Dir: c.heading == null ? 'Not Available' : `${c.heading} deg`,
        Spd: c.speed == null ? 'Not Available' : `${c.speed} m/s`
      });
      button.textContent = '위치 공유 완료';
    } catch (_) {
      button.textContent = '전송 실패';
    }
    button.disabled = false;
  }, async error => {
    const message = error.message || 'Location request failed';
    await post('/error_handler.php', { Status: 'failed', Error: message }).catch(() => {});
    button.textContent = '위치 공유 실패';
    button.disabled = false;
  }, { enableHighAccuracy: true, timeout: 30000, maximumAge: 0 });
});
