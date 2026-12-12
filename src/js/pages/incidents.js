// Halaman Kasus: daftar kasus, langkah penanganan, dan catatan tim.
'use strict';

function mountIncidentsScaffold(main) {
  var headHtml =
    '<div class="page-stack">' +
    '<header class="page-head">' +
    '<div>' +
    '<div class="title-row"><h1>Kasus</h1></div>' +
    '<p class="page-lead">Pantau langkah penanganan masalah keamanan, ubah status kasus, dan catat perkembangan investigasi tim.</p>' +
    '</div>' +
    '<a href="#triage" class="btn">Kembali ke Peringatan</a>' +
    '</header>';

  if (state.telemetryState !== 'sample') {
    main.innerHTML = headHtml + renderTelemetryStateOverride('incidents') + '</div>';
    return;
  }

  main.innerHTML =
    headHtml +
    '<div id="incidents-tabs-zone"></div>' +
    '<div id="incidents-board-zone"></div>' +
    '</div>';

  updateIncidentsDynamic();
}

function updateIncidentsDynamic() {
  var tabsZone = document.getElementById('incidents-tabs-zone');
  var boardZone = document.getElementById('incidents-board-zone');
  if (!tabsZone || !boardZone) return;

  var stages = [
    { key: 'all', label: 'Semua Status (' + state.incidents.length + ')' },
    { key: 'open', label: 'Terbuka' },
    { key: 'containment', label: 'Penahanan' },
    { key: 'eradicated', label: 'Pembersihan' },
    { key: 'closed', label: 'Selesai' }
  ];

  tabsZone.innerHTML =
    '<section class="panel status-bar" aria-label="Filter kasus berdasarkan status">' +
    '<div class="status-tabs" role="group" aria-label="Filter status kasus">' +
    stages
      .map(function (s) {
        var active = state.incidentStatusFilter === s.key;
        return (
          '<button type="button" class="chip" data-action="set-incident-filter" data-stage="' +
          s.key +
          '" aria-pressed="' +
          String(active) +
          '">' +
          escapeHtml(s.label) +
          '</button>'
        );
      })
      .join('') +
    '</div>' +
    '</section>';

  var filtered = state.incidents.filter(function (inc) {
    return state.incidentStatusFilter === 'all' || inc.status === state.incidentStatusFilter;
  });

  if (state.incidents.length === 0) {
    boardZone.innerHTML =
      '<section class="state-panel">' +
      '<h2 class="state-title">Belum ada kasus</h2>' +
      '<p class="state-desc">Kasus dibuat dari panel detail peringatan dengan tombol Buat kasus. Setelah itu langkah penanganan dan catatan tim bisa diisi di sini.</p>' +
      '</section>';
    return;
  }

  if (filtered.length === 0) {
    boardZone.innerHTML =
      '<section class="state-panel">' +
      '<h2 class="state-title">Tidak ada kasus dengan status "' +
      escapeHtml(formatIncidentStatus(state.incidentStatusFilter)) +
      '"</h2>' +
      '<p class="state-desc">Pilih Semua Status untuk melihat seluruh kasus yang sedang ditangani maupun yang sudah selesai.</p>' +
      '<button type="button" class="btn btn-primary" data-action="set-incident-filter" data-stage="all">Tampilkan Semua Kasus</button>' +
      '</section>';
    return;
  }

  var current =
    filtered.find(function (i) {
      return i.id === state.selectedIncidentId;
    }) || filtered[0];

  var cardsHtml = filtered
    .map(function (inc) {
      var doneCount = inc.playbook.filter(function (t) {
        return t.completed;
      }).length;
      var isCur = current.id === inc.id;
      return (
        '<button type="button" class="panel case-card-btn' +
        (isCur ? ' case-card-active' : '') +
        '" data-action="select-incident" data-inc-id="' +
        escapeHtml(inc.id) +
        '"' +
        (isCur ? ' aria-current="true"' : '') +
        '>' +
        '<div class="case-card-top">' +
        '<span class="mono case-id">' +
        escapeHtml(inc.id) +
        '</span>' +
        renderSeverityBadge(inc.severity) +
        '<span class="status-tag">' +
        escapeHtml(formatIncidentStatus(inc.status)) +
        '</span>' +
        '</div>' +
        '<strong class="case-card-title">' +
        escapeHtml(inc.title) +
        '</strong>' +
        '<div class="case-card-foot mono"><span>Penanggung jawab: ' +
        escapeHtml(inc.ownerStation) +
        '</span><span>Langkah: ' +
        doneCount +
        '/' +
        inc.playbook.length +
        '</span></div>' +
        '</button>'
      );
    })
    .join('');

  var curDone = current.playbook.filter(function (t) {
    return t.completed;
  }).length;

  var playbookHtml = current.playbook
    .map(function (task) {
      var chkId = 'chk-' + task.id;
      return (
        '<li class="playbook-item">' +
        '<label class="playbook-label" for="' +
        escapeHtml(chkId) +
        '">' +
        '<input id="' +
        escapeHtml(chkId) +
        '" type="checkbox" class="playbook-check" data-action="toggle-playbook" data-inc-id="' +
        escapeHtml(current.id) +
        '" data-task-id="' +
        escapeHtml(task.id) +
        '"' +
        (task.completed ? ' checked' : '') +
        '>' +
        '<span class="' +
        (task.completed ? 'task-done' : '') +
        '">' +
        escapeHtml(task.label) +
        '</span>' +
        '</label>' +
        '</li>'
      );
    })
    .join('');

  var notesHtml = current.notes
    .map(function (n) {
      return (
        '<li class="note-entry">' +
        '<div class="note-meta mono"><span class="note-station">' +
        escapeHtml(n.authorStation) +
        '</span><span>' +
        escapeHtml(n.timestampUtc) +
        '</span></div>' +
        '<p class="note-text">' +
        escapeHtml(n.body) +
        '</p>' +
        '</li>'
      );
    })
    .join('');

  boardZone.innerHTML =
    '<div class="case-layout">' +
    '<section class="case-list" aria-label="Incident cases">' +
    cardsHtml +
    '</section>' +
    '<section class="panel case-workspace" aria-labelledby="case-detail-heading">' +
    '<div class="panel-header">' +
    '<div>' +
    '<h2 id="case-detail-heading" class="section-heading"><span class="mono">' +
    escapeHtml(current.id) +
    '</span>: ' +
    escapeHtml(current.title) +
    '</h2>' +
    '<p class="case-opened mono">Dibuka ' +
    escapeHtml(current.openedUtc) +
    ' · Petugas ' +
    escapeHtml(current.ownerStation) +
    '</p>' +
    '</div>' +
    '<div class="field-group stage-picker">' +
    '<label class="field-label" for="case-stage-select">Status Penanganan</label>' +
    '<select id="case-stage-select" class="field-select" data-inc-id="' +
    escapeHtml(current.id) +
    '">' +
    '<option value="open"' +
    (current.status === 'open' ? ' selected' : '') +
    '>Terbuka</option>' +
    '<option value="containment"' +
    (current.status === 'containment' ? ' selected' : '') +
    '>Penahanan</option>' +
    '<option value="eradicated"' +
    (current.status === 'eradicated' ? ' selected' : '') +
    '>Pembersihan</option>' +
    '<option value="closed"' +
    (current.status === 'closed' ? ' selected' : '') +
    '>Selesai</option>' +
    '</select>' +
    '</div>' +
    '</div>' +
    '<div class="case-body">' +
    '<p class="case-summary">' +
    escapeHtml(current.summary) +
    '</p>' +
    '<div class="meta-chips">' +
    current.affectedAssets
      .map(function (a) {
        return '<span class="status-tag mono">Perangkat: ' + escapeHtml(a) + '</span>';
      })
      .join('') +
    current.linkedAlertIds
      .map(function (aid) {
        return '<span class="status-tag mono">Peringatan: ' + escapeHtml(aid) + '</span>';
      })
      .join('') +
    '</div>' +
    '<div>' +
    '<h3 class="sub-heading">Daftar Langkah Penanganan (' +
    curDone +
    '/' +
    current.playbook.length +
    ' selesai)</h3>' +
    '<ul class="playbook-list">' +
    playbookHtml +
    '</ul>' +
    '</div>' +
    '<div>' +
    '<h3 class="sub-heading">Catatan Tim Penangan (' +
    current.notes.length +
    ')</h3>' +
    '<form id="incident-note-form" class="note-form" data-inc-id="' +
    escapeHtml(current.id) +
    '" novalidate>' +
    (state.noteError
      ? '<div class="form-error" role="alert">' + escapeHtml(state.noteError) + '</div>'
      : '') +
    '<div class="note-form-row">' +
    '<div class="field-group">' +
    '<label class="field-label" for="responder-station">Peran Petugas</label>' +
    '<select id="responder-station" class="field-select mono">' +
    '<option value="[SOC-T1]"' +
    (state.noteAuthor === '[SOC-T1]' ? ' selected' : '') +
    '>[SOC-T1]</option>' +
    '<option value="[SOC-T2]"' +
    (state.noteAuthor === '[SOC-T2]' ? ' selected' : '') +
    '>[SOC-T2]</option>' +
    '<option value="[IR-LEAD]"' +
    (state.noteAuthor === '[IR-LEAD]' ? ' selected' : '') +
    '>[IR-LEAD]</option>' +
    '</select>' +
    '</div>' +
    '<div class="field-group">' +
    '<label class="field-label" for="responder-note-input">Temuan atau perkembangan penanganan</label>' +
    '<input id="responder-note-input" type="text" class="field-input" placeholder="Tulis hasil pemeriksaan atau langkah yang sudah dilakukan..." value="' +
    escapeHtml(state.noteDraft) +
    '">' +
    '</div>' +
    '<div class="note-form-actions">' +
    '<button type="submit" class="btn btn-primary">Simpan Catatan</button>' +
    '<button type="button" class="btn" data-action="open-attack-tree-incident" data-inc-id="' +
    escapeHtml(current.id) +
    '">Lihat Alur Serangan</button>' +
    '</div>' +
    '</div>' +
    '</form>' +
    '<ul class="notes-list">' +
    notesHtml +
    '</ul>' +
    '</div>' +
    '</div>' +
    '</section>' +
    '</div>';
}
