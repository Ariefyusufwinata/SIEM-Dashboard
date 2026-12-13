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

(function () {
  var toggleBtn = document.getElementById('toggle-password');
  var pwdInput = document.getElementById('login-password');
  if (!toggleBtn || !pwdInput) return;
  var eyeOpenSvg =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>';
  var eyeOffSvg =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line></svg>';
  toggleBtn.addEventListener('click', function () {
    var show = pwdInput.type === 'password';
    pwdInput.type = show ? 'text' : 'password';
    toggleBtn.innerHTML = show ? eyeOffSvg : eyeOpenSvg;
    toggleBtn.setAttribute('aria-pressed', show ? 'true' : 'false');
    toggleBtn.setAttribute('aria-label', show ? 'Sembunyikan kata sandi' : 'Tampilkan kata sandi');
  });
})();
