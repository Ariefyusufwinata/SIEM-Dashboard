// State aplikasi di browser dan ikon yang dipakai bersama.
'use strict';

var state = {
  route: 'triage',
  mountedRoute: null,
  mountedTelemetryState: null,
  theme: 'dark',
  runtimeConfig: {
    appName: 'WARDEN',
    environment: 'standalone',
    defaultTheme: 'dark',
    liveTailIntervalMs: 2500,
    retentionWindow: '30 hari',
    upstreamConfigured: false
  },
  currentUser: '',
  currentRole: '',
  connectionOk: true,
  lastSyncAt: 0,
  telemetryState: 'sample',
  sidebarCollapsed: false,
  mobileMenuOpen: false,
  ruleModalOpen: false,
  attackTreeModalOpen: false,
  lastModalTrigger: null,
  liveTailRunning: false,
  liveTimerId: null,
  externalLogs: {
    url: '',
    name: '',
    saveUrl: false,
    sources: [],
    sourcesLoaded: false,
    loading: false,
    error: '',
    sourceUrl: '',
    generatedAt: '',
    windowMinutes: null,
    summary: null,
    logs: [],
    levelFilter: 'all',
    serviceFilter: 'all',
    expandedLogId: null,
    live: false,
    liveTimerId: null,
    intervalMs: 5000
  },

  alerts: [],
  activity: null,
  kpiActivity: null,
  kpiLoading: false,
  kpiLastFetch: 0,
  activityRange: '24h',
  activityDate: '',
  activityFocus: null,
  activityLastFetch: 0,
  activityLoading: false,
  selectedHourEnd: null,
  report: null,
  reportLoading: false,
  reportError: '',
  reportPreset: '24h',
  reportFrom: '',
  reportTo: '',
  logs: [],
  rules: [],
  actionPending: false,
  incidents: [],
  attackTrees: (window.WARDEN_ATTACK_TREE_RULES && window.WARDEN_ATTACK_TREE_RULES.treeTemplates) || [],

  triageSearch: '',
  triageSeverity: 'all',
  triageDisposition: 'all',
  selectedHour: null,
  selectedAlertId: null,
  mobileInspectorOpen: false,

  logSearchQuery: '',
  logFacility: 'all',
  logAction: 'all',
  logSeverity: 'all',
  expandedLogId: null,

  ruleTactic: 'all',
  ruleSearch: '',
  expandedRuleId: null,

  incidentStatusFilter: 'all',
  selectedIncidentId: null,
  noteAuthor: '[SOC-T1]',
  noteDraft: '',
  noteError: ''
};



var COLLAPSE_RAIL_SVG =
  '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
  '<rect x="2" y="2.5" width="12" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.25"/>' +
  '<path d="M6 2.5v11M10.5 6l-2 2 2 2" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>' +
  '</svg>';

var EXPAND_RAIL_SVG =
  '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
  '<rect x="2" y="2.5" width="12" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.25"/>' +
  '<path d="M6 2.5v11M8.5 6l2 2-2 2" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>' +
  '</svg>';

var lastTelemetryUpdatedAt = '';

var telemetryPollTimerId = null;
