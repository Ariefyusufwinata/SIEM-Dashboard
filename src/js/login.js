(function () {
  'use strict';

  var form = document.getElementById('siem-login-form');
  var userEl = document.getElementById('login-username');
  var passEl = document.getElementById('login-password');
  var errEl = document.getElementById('login-error');
  var btnEl = document.getElementById('login-submit');

  function showError(msg) {
    if (!errEl) return;
    errEl.textContent = msg;
    errEl.classList.remove('hidden');
  }

  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      if (errEl) errEl.classList.add('hidden');
      var username = userEl ? userEl.value.trim() : '';
      var password = passEl ? passEl.value : '';
      if (!username || !password) {
        showError('Username dan kata sandi wajib diisi.');
        return;
      }

      if (btnEl) btnEl.disabled = true;
      window
        .fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify({ username: username, password: password })
        })
        .then(function (res) {
          return res.json().then(function (data) {
            return { ok: res.ok, data: data };
          });
        })
        .then(function (result) {
          if (result.ok && result.data && result.data.ok) {
            window.location.href = '/';
          } else {
            showError((result.data && result.data.error) || 'Username atau kata sandi salah.');
          }
        })
        .catch(function () {
          showError('Gagal menghubungi server SIEM.');
        })
        .finally(function () {
          if (btnEl) btnEl.disabled = false;
        });
    });
  }
})();
