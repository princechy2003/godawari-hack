(() => {
  const params = new URLSearchParams(window.location.search);
  const details = document.getElementById('details');
  function line(cls, text) {
    const p = document.createElement('p');
    p.className = cls;
    p.textContent = text;
    details.appendChild(p);
  }
  line('score', 'Risk Score: ' + (parseInt(params.get('score'), 10) || 0) + '/100');
  (params.get('reasons') || '').split('||').filter(r => r.trim()).forEach(r => line('reason', '- ' + r.trim()));
  document.getElementById('btn-back').addEventListener('click', () => window.history.back());
  document.getElementById('btn-continue').addEventListener('click', () => {
    const url = params.get('url') || '';
    if (/^https?:\/\//i.test(url)) location.replace(url); else window.history.back();
  });
})();
