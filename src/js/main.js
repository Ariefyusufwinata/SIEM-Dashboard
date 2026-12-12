// Titik awal aplikasi. File ini dimuat paling akhir.
'use strict';

function init() {
  state.route = parseRouteFromHash();
  applyTheme(state.theme, false);
  syncRuntimeBranding();
  bindEvents();
  renderCurrentView(true);
  loadRuntimeConfig();
  loadCurrentUser();
  startTelemetryPolling();
}

window.WardenSIEM = {
  init: init,
  getState: function () {
    return state;
  }
};

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
