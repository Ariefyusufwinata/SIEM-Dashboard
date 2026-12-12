// Semua event listener (klik, input, keyboard) untuk seluruh halaman.
'use strict';

function bindEvents() {
  var logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', function () {
      if (typeof window.fetch !== 'function') return;
      window
        .fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' })
        .finally(function () {
          window.location.href = '/login';
        });
    });
  }
  window.addEventListener('hashchange', function () {
    state.route = parseRouteFromHash();
    setMobileMenu(false, false);
    renderCurrentView(true);
  });

  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape') {
      if (state.attackTreeModalOpen) {
        closeAttackTreeModal();
      } else if (state.ruleModalOpen) {
        closeRuleModal();
      } else if (state.mobileMenuOpen) {
        setMobileMenu(false, true);
      } else if (state.mobileInspectorOpen) {
        state.mobileInspectorOpen = false;
        updateTriageDynamic();
      }
    }
  });

  // Pencarian di topbar membuka Catatan aktivitas dengan kata kunci tersebut.
  var searchForm = document.getElementById('topbar-search');
  var searchInput = document.getElementById('topbar-search-input');
  if (searchForm && searchInput) {
    searchForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var term = searchInput.value.trim();
      state.logSearchQuery = term;
      state.logFacility = 'all';
      state.logAction = 'all';
      state.logSeverity = 'all';
      if (state.route !== 'logs') {
        navigateTo('logs');
      } else {
        var lInputTop = document.getElementById('log-query-input');
        if (lInputTop) lInputTop.value = term;
        updateLogsDynamic();
      }
      if (term) announce('Menyaring catatan aktivitas untuk "' + term + '".');
    });
  }
  document.addEventListener('keydown', function (ev) {
    var tag = ev.target && ev.target.tagName;
    var typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (ev.target && ev.target.isContentEditable);
    if (searchInput && ((ev.ctrlKey || ev.metaKey) && (ev.key === 'k' || ev.key === 'K'))) {
      ev.preventDefault();
      searchInput.focus();
      searchInput.select();
    } else if (searchInput && ev.key === '/' && !typing) {
      ev.preventDefault();
      searchInput.focus();
    }
  });

  var notifBtn = document.getElementById('topbar-notif-btn');
  if (notifBtn) {
    notifBtn.addEventListener('click', function () {
      state.triageDisposition = 'unacknowledged';
      state.triageSeverity = 'all';
      state.selectedHour = null;
      state.selectedHourEnd = null;
      state.triageSearch = '';
      if (state.route !== 'triage') {
        navigateTo('triage');
      } else {
        updateTriageDynamic();
      }
      var queue = document.getElementById('triage-workbench-zone');
      if (queue && typeof queue.scrollIntoView === 'function') queue.scrollIntoView({ block: 'start' });
    });
  }

  var collapseBtn = document.getElementById('rail-collapse-btn');
  if (collapseBtn) {
    collapseBtn.addEventListener('click', function () {
      state.sidebarCollapsed = !state.sidebarCollapsed;
      syncShellChrome();
    });
  }

  var mobileBtn = document.getElementById('mobile-menu-btn');
  var mobileClose = document.getElementById('mobile-menu-close');
  var mobileScrim = document.getElementById('mobile-scrim');
  if (mobileBtn) {
    mobileBtn.addEventListener('click', function () {
      setMobileMenu(!state.mobileMenuOpen, false);
    });
  }
  if (mobileClose) {
    mobileClose.addEventListener('click', function () {
      setMobileMenu(false, true);
    });
  }
  if (mobileScrim) {
    mobileScrim.addEventListener('click', function () {
      setMobileMenu(false, true);
    });
  }

  var toastDismiss = document.getElementById('toast-dismiss-btn');
  if (toastDismiss) {
    toastDismiss.addEventListener('click', clearToast);
  }

  var ruleBackdrop = document.getElementById('rule-modal-backdrop');
  var cancelTop = document.getElementById('rule-modal-cancel-top');
  var cancelBottom = document.getElementById('rule-modal-cancel-bottom');
  var ruleForm = document.getElementById('create-rule-form');
  if (ruleBackdrop) {
    ruleBackdrop.addEventListener('click', function (ev) {
      if (ev.target === ruleBackdrop) closeRuleModal();
    });
  }
  if (cancelTop) cancelTop.addEventListener('click', closeRuleModal);
  if (cancelBottom) cancelBottom.addEventListener('click', closeRuleModal);
  if (ruleForm) ruleForm.addEventListener('submit', handleRuleFormSubmit);

  var treeBackdrop = document.getElementById('attack-tree-modal-backdrop');
  var treeClose = document.getElementById('attack-tree-modal-close');
  if (treeBackdrop) {
    treeBackdrop.addEventListener('click', function (ev) {
      if (ev.target === treeBackdrop) closeAttackTreeModal();
    });
  }
  if (treeClose) treeClose.addEventListener('click', closeAttackTreeModal);

  var confirmDialog = document.getElementById('confirm-action-dialog');
  var confirmForm = document.getElementById('confirm-action-form');
  var confirmCancel = document.getElementById('confirm-action-cancel');
  if (confirmCancel && confirmDialog) {
    confirmCancel.addEventListener('click', function () {
      confirmDialog.close('cancel');
    });
  }
  if (confirmForm && confirmDialog) {
    confirmForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var pending = state.pendingConfirmAction;
      state.pendingConfirmAction = null;
      confirmDialog.close('confirm');
      if (pending) {
        runResponseAction(pending.alertId, pending.action, pending.target);
      }
    });
  }
  if (confirmDialog) {
    confirmDialog.addEventListener('click', function (ev) {
      if (ev.target !== confirmDialog) return;
      var rect = confirmDialog.getBoundingClientRect();
      var inside =
        ev.clientX >= rect.left &&
        ev.clientX <= rect.right &&
        ev.clientY >= rect.top &&
        ev.clientY <= rect.bottom;
      if (!inside) {
        confirmDialog.close('cancel');
      }
    });
    confirmDialog.addEventListener('close', function () {
      var pending = state.pendingConfirmAction;
      if (confirmDialog.returnValue !== 'confirm' && pending && pending.triggerEl && document.contains(pending.triggerEl)) {
        pending.triggerEl.focus();
      }
      state.pendingConfirmAction = null;
    });
  }

  var main = document.getElementById('main-workspace');
  if (!main) return;

  // Semua klik di area kerja ditangani di sini berdasarkan atribut data-action.
  main.addEventListener('click', function (ev) {
    var target = ev.target.closest('[data-action]');
    if (!target) return;
    var action = target.getAttribute('data-action');

    if (action === 'report-generate') {
      ev.preventDefault();
      generateReport();
      return;
    } else if (action === 'report-print') {
      ev.preventDefault();
      if (state.report) {
        var oldTitle = document.title;
        var r = state.report;
        document.title = 'Laporan-WARDEN-' + wibDateKey(Date.parse(r.period.fromUtc)) + '-sd-' + wibDateKey(Date.parse(r.period.toUtc) - 1);
        window.print();
        document.title = oldTitle;
      }
      return;
    }

    if (action === 'restore-sample') {
      setTelemetryState('sample');
    } else if (action === 'focus-urgent') {
      ev.preventDefault();
      var urgentId = target.getAttribute('data-alert-id');
      state.triageDisposition = 'unacknowledged';
      state.triageSeverity = 'all';
      state.selectedHour = null;
      state.selectedHourEnd = null;
      state.triageSearch = '';
      if (urgentId) {
        state.selectedAlertId = urgentId;
        state.mobileInspectorOpen = true;
      }
      announce('Menampilkan peringatan yang belum dicek.');
      updateTriageDynamic();
    } else if (action === 'set-triage-severity') {
      var nextSev = target.getAttribute('data-sev') || 'all';
      state.triageSeverity = state.triageSeverity === nextSev && nextSev !== 'all' ? 'all' : nextSev;
      updateTriageDynamic();
    } else if (action === 'toggle-hour') {
      var hr = target.getAttribute('data-hour');
      var hrEnd = target.getAttribute('data-hour-end');
      var hrLabel = hr && hr.indexOf('T') !== -1 ? formatWib(hr) + ' WIB' : 'pukul ' + utcHourToWib(hr) + ' WIB';
      if (state.selectedHour === hr) {
        state.selectedHour = null;
        state.selectedHourEnd = null;
        announce('Filter ' + hrLabel + ' dihapus.');
      } else {
        state.selectedHour = hr;
        state.selectedHourEnd = hrEnd || null;
        announce('Menampilkan peringatan pada ' + hrLabel + '.');
      }
      updateTriageDynamic();
    } else if (action === 'act-scroll') {
      var dir = target.getAttribute('data-dir');
      scrollActivityBy(dir === 'now' ? 'now' : Number(dir));
      return;
    } else if (action === 'set-activity-range') {
      state.actStickRight = true;
      state.actAnchorMs = null;
      state.activityRange = target.getAttribute('data-range') === '60m' ? '60m' : '24h';
      state.activityDate = '';
      state.activityFocus = null;
      state.selectedHour = null;
      state.selectedHourEnd = null;
      fetchActivity(true);
      updateTriageDynamic();
    } else if (action === 'reset-triage-filters') {
      state.triageSearch = '';
      state.triageSeverity = 'all';
      state.triageDisposition = 'all';
      state.selectedHour = null;
      state.selectedHourEnd = null;
      var sInput = document.getElementById('triage-search');
      if (sInput) sInput.value = '';
      announce('Semua filter peringatan dihapus.');
      updateTriageDynamic();
    } else if (action === 'open-recent-alert' || action === 'scroll-queue') {
      if (action === 'open-recent-alert') {
        state.selectedAlertId = target.getAttribute('data-alert-id');
        state.mobileInspectorOpen = true;
        state.triageSeverity = 'all';
        state.triageDisposition = 'all';
        state.triageSearch = '';
        state.selectedHour = null;
        state.selectedHourEnd = null;
        updateTriageDynamic();
      }
      var wbTarget = document.getElementById('triage-workbench-zone');
      if (wbTarget && typeof wbTarget.scrollIntoView === 'function') wbTarget.scrollIntoView({ block: 'start' });
    } else if (action === 'select-alert') {
      state.selectedAlertId = target.getAttribute('data-alert-id');
      state.mobileInspectorOpen = true;
      updateTriageDynamic();
    } else if (action === 'close-inspector') {
      state.mobileInspectorOpen = false;
      updateTriageDynamic();
    } else if (action === 'set-disposition') {
      var aid = target.getAttribute('data-alert-id');
      var disp = target.getAttribute('data-disposition');
      state.alerts.forEach(function (a) {
        if (a.id === aid) a.disposition = disp;
      });
      persistAlertPatch(aid, { disposition: disp });
      announce('Peringatan ' + aid + ' ditandai: ' + formatDisposition(disp) + '.');
      syncShellChrome();
      updateTriageDynamic();
    } else if (action === 'response-action') {
      openResponseConfirmDialog(
        target.getAttribute('data-alert-id'),
        target.getAttribute('data-response'),
        target.getAttribute('data-target'),
        target
      );
    } else if (action === 'toggle-isolation') {
      var isoAid = target.getAttribute('data-alert-id');
      var found = state.alerts.find(function (a) {
        return a.id === isoAid;
      });
      if (found) {
        var nextIso = !found.hostIsolated;
        state.alerts.forEach(function (a) {
          if (a.affectedHost === found.affectedHost) a.hostIsolated = nextIso;
        });
        announce(
          nextIso
            ? 'Jaringan perangkat ' + found.affectedHost + ' diputus sementara.'
            : 'Jaringan perangkat ' + found.affectedHost + ' disambungkan kembali.'
        );
        updateTriageDynamic();
      }
    } else if (action === 'promote-incident') {
      promoteAlertToIncident(target.getAttribute('data-alert-id'));
    } else if (action === 'pivot-logs') {
      state.logSearchQuery = target.getAttribute('data-query') || '';
      state.mobileInspectorOpen = false;
      announce('Membuka Catatan Aktivitas untuk "' + state.logSearchQuery + '".');
      navigateTo('logs');
    } else if (action === 'toggle-live-tail') {
      toggleLiveTail();
    } else if (action === 'export-logs') {
      exportFilteredLogsJson();
    } else if (action === 'toggle-container-filter') {
      var cTerm = target.getAttribute('data-term') || '';
      state.logSearchQuery = state.logSearchQuery === cTerm ? '' : cTerm;
      var lInputToggle = document.getElementById('log-query-input');
      if (lInputToggle) lInputToggle.value = state.logSearchQuery;
      announce(
        state.logSearchQuery
          ? 'Menyaring catatan untuk container "' + state.logSearchQuery + '".'
          : 'Menampilkan log dari semua container.'
      );
      updateLogsDynamic();
    } else if (action === 'promote-log-incident') {
      promoteLogToIncident(target.getAttribute('data-log-id'));
    } else if (action === 'quick-log-search') {
      state.logSearchQuery = target.getAttribute('data-term') || '';
      var lInput = document.getElementById('log-query-input');
      if (lInput) lInput.value = state.logSearchQuery;
      announce('Menyaring catatan aktivitas untuk "' + state.logSearchQuery + '".');
      updateLogsDynamic();
    } else if (action === 'reset-log-filters') {
      state.logSearchQuery = '';
      state.logFacility = 'all';
      state.logAction = 'all';
      state.logSeverity = 'all';
      var lInputReset = document.getElementById('log-query-input');
      if (lInputReset) lInputReset.value = '';
      announce('Filter catatan aktivitas dihapus.');
      updateLogsDynamic();
    } else if (action === 'logs-show-more') {
      state.logLimit = (state.logLimit || 100) + 100;
      updateLogsDynamic();
    } else if (action === 'toggle-log-expand') {
      var lid = target.getAttribute('data-log-id');
      state.expandedLogId = state.expandedLogId === lid ? null : lid;
      updateLogsDynamic();
    } else if (action === 'open-rule-modal') {
      openRuleModal(target);
    } else if (action === 'select-tactic') {
      var tac = target.getAttribute('data-tactic');
      state.ruleTactic = state.ruleTactic === tac ? 'all' : tac;
      updateRulesDynamic();
    } else if (action === 'clear-tactic') {
      state.ruleTactic = 'all';
      updateRulesDynamic();
    } else if (action === 'reset-rule-filters') {
      state.ruleTactic = 'all';
      state.ruleSearch = '';
      var rInputReset = document.getElementById('rule-search-input');
      if (rInputReset) rInputReset.value = '';
      updateRulesDynamic();
    } else if (action === 'toggle-rule') {
      var rid = target.getAttribute('data-rule-id');
      var nextEnabled = false;
      state.rules.forEach(function (r) {
        if (r.id === rid) {
          r.enabled = !r.enabled;
          nextEnabled = r.enabled;
        }
      });
      if (typeof window.fetch === 'function' && window.location.protocol !== 'file:') {
        window.fetch('/api/rules/' + encodeURIComponent(rid), {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify({ enabled: nextEnabled })
        }).catch(function () {});
      }
      announce('Aturan deteksi ' + rid + ' ' + (nextEnabled ? 'diaktifkan' : 'dinonaktifkan') + '.');
      syncShellChrome();
      updateRulesDynamic();
    } else if (action === 'toggle-rule-yaml') {
      var yid = target.getAttribute('data-rule-id');
      state.expandedRuleId = state.expandedRuleId === yid ? null : yid;
      updateRulesDynamic();
    } else if (action === 'set-incident-filter') {
      state.incidentStatusFilter = target.getAttribute('data-stage') || 'all';
      updateIncidentsDynamic();
    } else if (action === 'select-incident') {
      state.selectedIncidentId = target.getAttribute('data-inc-id');
      state.noteError = '';
      updateIncidentsDynamic();
    } else if (action === 'open-attack-tree-alert') {
      var treeAid = target.getAttribute('data-alert-id');
      var foundAlert = state.alerts.find(function (a) { return a.id === treeAid; });
      if (foundAlert) {
        var plain = getPlainAlertGuide(foundAlert);
        openAttackTreeModal(
          {
            targetId: foundAlert.linkedIncidentId || foundAlert.id,
            title: plain.headline,
            alerts: [foundAlert],
            rules: state.rules,
            fallbackRuleId: foundAlert.ruleId
          },
          target
        );
      }
    } else if (action === 'open-attack-tree-incident') {
      var treeIncId = target.getAttribute('data-inc-id');
      var foundInc = state.incidents.find(function (i) { return i.id === treeIncId; });
      if (foundInc) {
        var linkedAlerts = state.alerts.filter(function (a) {
          return (
            foundInc.linkedAlertIds.indexOf(a.id) !== -1 ||
            (Array.isArray(foundInc.affectedAssets) && foundInc.affectedAssets.indexOf(a.affectedHost) !== -1)
          );
        });
        // Sertakan log container terkait supaya attack tree menandai kejadian yang benar-benar terjadi.
        var seenLogRules = {};
        state.logs.forEach(function (logItem) {
          if (
            Array.isArray(foundInc.affectedAssets) &&
            foundInc.affectedAssets.length > 0 &&
            foundInc.affectedAssets.indexOf(logItem.host) === -1
          ) {
            return;
          }
          var logAnalysis = analyzeLiveLog(logItem);
          if (logAnalysis.ruleId && logAnalysis.ruleId !== 'INFO' && !seenLogRules[logAnalysis.ruleId]) {
            seenLogRules[logAnalysis.ruleId] = true;
            linkedAlerts.push({
              id: logItem.id,
              ruleId: logAnalysis.ruleId,
              affectedHost: logItem.host,
              severity: logItem.severity
            });
          }
        });
        openAttackTreeModal(
          {
            targetId: foundInc.id,
            title: foundInc.title,
            alerts: linkedAlerts,
            rules: state.rules
          },
          target
        );
      }
    }
  });

  // Baris antrean bisa dibuka dengan Enter atau Spasi.
  main.addEventListener('keydown', function (ev) {
    if (ev.key !== 'Enter' && ev.key !== ' ') return;
    var row = ev.target.closest('tr[data-action="select-alert"]');
    if (!row) return;
    ev.preventDefault();
    state.selectedAlertId = row.getAttribute('data-alert-id');
    state.mobileInspectorOpen = true;
    updateTriageDynamic();
  });

  // Input dan select. Kolom pencarian tidak dirender ulang supaya fokus tidak hilang.
  main.addEventListener('input', function (ev) {
    var id = ev.target.id;
    if (id === 'triage-search') {
      state.triageSearch = ev.target.value;
      updateTriageDynamic();
    } else if (id === 'log-query-input') {
      state.logSearchQuery = ev.target.value;
      updateLogsDynamic();
    } else if (id === 'rule-search-input') {
      state.ruleSearch = ev.target.value;
      updateRulesDynamic();
    } else if (id === 'responder-note-input') {
      state.noteDraft = ev.target.value;
    }
  });

  main.addEventListener('mouseover', function (ev) {
    var bar = ev.target.closest ? ev.target.closest('.act-bar') : null;
    if (bar) {
      state.activityHover = true;
      state.activityFocus = Number(bar.getAttribute('data-idx'));
      updateActivityReadout(state.activityFocus);
    }
  });
  main.addEventListener('focusin', function (ev) {
    var bar = ev.target.closest ? ev.target.closest('.act-bar') : null;
    if (bar) {
      state.activityHover = true;
      state.activityFocus = Number(bar.getAttribute('data-idx'));
      updateActivityReadout(state.activityFocus);
    }
  });
  main.addEventListener('focusout', function (ev) {
    var bar = ev.target.closest ? ev.target.closest('.act-bar') : null;
    if (bar && !(ev.relatedTarget && ev.relatedTarget.closest && ev.relatedTarget.closest('.act-bars'))) {
      state.activityHover = false;
      updateActivityReadout(state.activityFocus !== null ? state.activityFocus : defaultActivityIndex());
    }
  });
  main.addEventListener('mouseout', function (ev) {
    var plot = ev.target.closest ? ev.target.closest('.act-bars') : null;
    if (plot && !(ev.relatedTarget && plot.contains(ev.relatedTarget))) {
      state.activityHover = false;
      state.activityFocus = null;
      updateActivityReadout(defaultActivityIndex());
    }
  });

  main.addEventListener('change', function (ev) {
    var el = ev.target;
    if (el.name === 'report-preset') {
      state.reportPreset = el.value;
      state.reportError = '';
      updateReportDynamic();
      if (el.value !== 'custom') generateReport();
      return;
    }
    if (el.id === 'report-from' || el.id === 'report-to') {
      if (el.id === 'report-from') state.reportFrom = el.value;
      else state.reportTo = el.value;
      return;
    }
    if (el.id === 'activity-date') {
      state.actStickRight = true;
      state.actAnchorMs = null;
      if (el.value) {
        state.activityRange = 'day';
        state.activityDate = el.value;
      } else {
        state.activityRange = '24h';
        state.activityDate = '';
      }
      state.activityFocus = null;
      state.selectedHour = null;
      state.selectedHourEnd = null;
      state.activity = null;
      fetchActivity(true);
      updateTriageDynamic();
      return;
    }
    if (el.id === 'triage-severity') {
      state.triageSeverity = el.value;
      updateTriageDynamic();
    } else if (el.id === 'triage-disposition') {
      state.triageDisposition = el.value;
      updateTriageDynamic();
    } else if (el.id === 'log-facility') {
      state.logFacility = el.value;
      updateLogsDynamic();
    } else if (el.id === 'log-action') {
      state.logAction = el.value;
      updateLogsDynamic();
    } else if (el.id === 'log-severity') {
      state.logSeverity = el.value;
      updateLogsDynamic();
    } else if (el.id === 'case-stage-select') {
      var incId = el.getAttribute('data-inc-id');
      state.incidents.forEach(function (inc) {
        if (inc.id === incId) inc.status = el.value;
      });
      announce('Status kasus ' + incId + ' diubah ke ' + formatIncidentStatus(el.value) + '.');
      syncShellChrome();
      updateIncidentsDynamic();
    } else if (el.id === 'responder-station') {
      state.noteAuthor = el.value;
    } else if (el.getAttribute('data-action') === 'toggle-playbook') {
      var pbIncId = el.getAttribute('data-inc-id');
      var pbTaskId = el.getAttribute('data-task-id');
      state.incidents.forEach(function (inc) {
        if (inc.id === pbIncId) {
          inc.playbook.forEach(function (t) {
            if (t.id === pbTaskId) t.completed = el.checked;
          });
        }
      });
      updateIncidentsDynamic();
    }
  });

  main.addEventListener('submit', function (ev) {
    if (ev.target && ev.target.id === 'incident-note-form') {
      ev.preventDefault();
      var incId = ev.target.getAttribute('data-inc-id');
      var trimmed = state.noteDraft.trim();
      if (!trimmed) {
        state.noteError = 'Tulis catatan terlebih dahulu sebelum menyimpan.';
        updateIncidentsDynamic();
        return;
      }
      state.noteError = '';
      var nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      state.incidents.forEach(function (inc) {
        if (inc.id === incId) {
          inc.notes = [
            {
              id: 'NT-' + Date.now(),
              timestampUtc: nowUtc,
              authorStation: state.noteAuthor,
              body: trimmed
            }
          ].concat(inc.notes);
        }
      });
      state.noteDraft = '';
      announce('Catatan ditambahkan ke kasus ' + incId + '.');
      updateIncidentsDynamic();
    }
  });
}
