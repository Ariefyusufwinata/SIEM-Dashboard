// Diagram attack tree untuk peringatan dan kasus.
'use strict';

function formatRelationBadge(rel) {
  if (rel === 'AND') return 'LANJUTAN (DAN)';
  if (rel === 'OR') return 'JALUR ALTERNATIF (ATAU)';
  return 'LANGKAH AWAL';
}

function wrapSvgLabel(text, maxChars) {
  var words = String(text || '').split(/\s+/);
  var lines = [];
  var cur = '';
  words.forEach(function (w) {
    if (!cur) {
      cur = w;
    } else if ((cur + ' ' + w).length <= maxChars) {
      cur += ' ' + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  });
  if (cur) lines.push(cur);
  return lines.slice(0, 2);
}

function renderSchneierTreeSvg(rootNode) {
  if (!rootNode) return '';
  var BOX_W = 138;
  var BOX_H = 56;
  var H_GAP = 16;
  var V_GAP = 42;
  var PAD_X = 20;
  var PAD_Y = 16;

  function measureWidth(node) {
    if (!node.children || node.children.length === 0) {
      node._subW = BOX_W;
      return BOX_W;
    }
    var sum = 0;
    node.children.forEach(function (c, i) {
      if (i > 0) sum += H_GAP;
      sum += measureWidth(c);
    });
    node._subW = Math.max(BOX_W, sum);
    return node._subW;
  }

  var totalW = measureWidth(rootNode) + PAD_X * 2;
  var maxDepth = 1;

  function assignCoords(node, leftX, depth) {
    if (depth > maxDepth) maxDepth = depth;
    node._cx = leftX + node._subW / 2;
    node._x = node._cx - BOX_W / 2;
    node._y = PAD_Y + (depth - 1) * (BOX_H + V_GAP);
    if (node.children && node.children.length > 0) {
      var childLeft = leftX;
      var childrenSum = 0;
      node.children.forEach(function (c, i) {
        if (i > 0) childrenSum += H_GAP;
        childrenSum += c._subW;
      });
      if (childrenSum < node._subW) {
        childLeft += (node._subW - childrenSum) / 2;
      }
      node.children.forEach(function (c) {
        assignCoords(c, childLeft, depth + 1);
        childLeft += c._subW + H_GAP;
      });
    }
  }

  assignCoords(rootNode, PAD_X, 1);
  var totalH = PAD_Y + maxDepth * BOX_H + Math.max(0, maxDepth - 1) * V_GAP + 52;

  var linesSvg = [];
  var boxesSvg = [];

  function walkDraw(node) {
    var px = node._cx;
    var py = node._y + BOX_H;

    if (node.children && node.children.length > 0) {
      node.children.forEach(function (c) {
        linesSvg.push(
          '<line class="stree-line" x1="' +
          px.toFixed(1) +
          '" y1="' +
          py.toFixed(1) +
          '" x2="' +
          c._cx.toFixed(1) +
          '" y2="' +
          c._y.toFixed(1) +
          '" />'
        );
        walkDraw(c);
      });

      if (node.gate === 'AND' && node.children.length >= 2) {
        var firstC = node.children[0];
        var lastC = node.children[node.children.length - 1];
        var t = 0.34;
        var ax1 = px + (firstC._cx - px) * t;
        var ay1 = py + (firstC._y - py) * t;
        var ax2 = px + (lastC._cx - px) * t;
        var ay2 = py + (lastC._y - py) * t;
        var ctrlY = Math.max(ay1, ay2) + 8;
        linesSvg.push(
          '<path class="stree-and-arc" d="M ' +
          ax1.toFixed(1) +
          ' ' +
          ay1.toFixed(1) +
          ' Q ' +
          px.toFixed(1) +
          ' ' +
          ctrlY.toFixed(1) +
          ' ' +
          ax2.toFixed(1) +
          ' ' +
          ay2.toFixed(1) +
          '" />' +
          '<text class="stree-and-label" x="' +
          px.toFixed(1) +
          '" y="' +
          (ctrlY + 11).toFixed(1) +
          '" text-anchor="middle">and</text>'
        );
      }
    }

    var sevKey = node.severity || 'low';
    var treeLevel = sevKey === 'critical' ? 'kritis' : (sevKey === 'low' ? 'rendah' : 'sedang');
    var boxCls = 'stree-box stree-box-' + treeLevel;
    var labelCls = 'stree-label stree-label-tree';

    var wrapped = wrapSvgLabel(node.label, 18);
    var textStartY = node._y + (wrapped.length === 1 ? 32 : 24);
    var tspans = wrapped
      .map(function (ln, i) {
        return (
          '<tspan x="' +
          node._cx.toFixed(1) +
          '" dy="' +
          (i === 0 ? '0' : '14') +
          '">' +
          escapeHtml(ln) +
          '</tspan>'
        );
      })
      .join('');

    boxesSvg.push(
      '<g class="stree-node">' +
      '<rect class="' +
      boxCls +
      '" x="' +
      node._x.toFixed(1) +
      '" y="' +
      node._y.toFixed(1) +
      '" width="' +
      BOX_W +
      '" height="' +
      BOX_H +
      '" rx="6" />' +
      '<text class="' +
      labelCls +
      '" x="' +
      node._cx.toFixed(1) +
      '" y="' +
      textStartY.toFixed(1) +
      '" text-anchor="middle">' +
      tspans +
      '</text>' +
      '</g>'
    );
  }

  walkDraw(rootNode);

  var legendY = totalH - 22;
  var legendItems = [
    { cls: 'stree-box-kritis', label: 'Kritis', x: PAD_X },
    { cls: 'stree-box-sedang', label: 'Sedang', x: PAD_X + 78 },
    { cls: 'stree-box-rendah', label: 'Rendah', x: PAD_X + 162 }
  ];
  var legendSvg =
    '<g class="stree-legend">' +
    legendItems
      .map(function (item) {
        return (
          '<rect class="' +
          item.cls +
          '" x="' +
          item.x +
          '" y="' +
          (legendY - 10) +
          '" width="12" height="12" rx="3" />' +
          '<text x="' +
          (item.x + 17) +
          '" y="' +
          legendY +
          '">' +
          item.label +
          '</text>'
        );
      })
      .join('') +
    '</g>';

  return (
    '<div class="schneier-tree-wrap">' +
    '<h3 class="sub-heading">Attack Tree</h3>' +
    '<div class="schneier-tree-scroll" role="region" aria-label="Diagram pohon serangan">' +
    '<svg class="schneier-svg" viewBox="0 0 ' +
    totalW.toFixed(0) +
    ' ' +
    totalH.toFixed(0) +
    '" width="' +
    totalW.toFixed(0) +
    '" height="' +
    totalH.toFixed(0) +
    '">' +
    linesSvg.join('') +
    boxesSvg.join('') +
    legendSvg +
    '</svg>' +
    '</div>' +
    '</div>'
  );
}

function renderAttackTreeDiagram(tree) {
  var stepsHtml = tree.steps
    .map(function (step) {
      var matchedBadge = step.matchedAlertId
        ? '<span class="status-tag status-ok">Terdeteksi (' + escapeHtml(step.matchedAlertId) + ')</span>'
        : '';
      return (
        '<li class="tree-node' +
        (step.matchedAlertId ? ' tree-node-matched' : '') +
        '">' +
        '<div class="tree-node-rail" aria-hidden="true">' +
        '<span class="tree-node-num mono">' +
        step.order +
        '</span>' +
        '</div>' +
        '<div class="tree-node-card">' +
        '<div class="tree-node-top">' +
        '<span class="tree-rel-tag mono">' +
        escapeHtml(formatRelationBadge(step.relation)) +
        '</span>' +
        '<span class="status-tag">' +
        escapeHtml(step.stage) +
        '</span>' +
        renderSeverityBadge(step.severity) +
        matchedBadge +
        '</div>' +
        '<strong class="tree-node-title">' +
        escapeHtml(step.title) +
        '</strong>' +
        '<p class="tree-node-desc">' +
        escapeHtml(step.detail) +
        '</p>' +
        '<div class="tree-node-meta mono">' +
        '<span>Aturan: ' +
        escapeHtml(step.ruleId || '-') +
        '</span>' +
        '<span>MITRE: ' +
        escapeHtml(step.mitreId) +
        '</span>' +
        (step.thresholdText
          ? '<span>Pemicu: ' + escapeHtml(step.thresholdText) + '</span>'
          : '') +
        '</div>' +
        '</div>' +
        '</li>'
      );
    })
    .join('');

  var corrHtml = tree.correlationNote
    ? '<p class="tree-corr-note">' + escapeHtml(tree.correlationNote) + '</p>'
    : '';

  return (
    '<div class="attack-tree-box">' +
    '<div class="tree-goal-banner">' +
    '<div class="tree-goal-top">' +
    '<span class="mono tree-goal-tag">TUJUAN PENYERANG</span>' +
    renderSeverityBadge(tree.severity) +
    '</div>' +
    '<p class="tree-goal-text">' +
    escapeHtml(tree.goal) +
    '</p>' +
    corrHtml +
    '</div>' +
    renderSchneierTreeSvg(tree.rootNode) +
    '<h3 class="sub-heading">Rincian Langkah &amp; Aturan</h3>' +
    '<ol class="attack-tree-list">' +
    stepsHtml +
    '</ol>' +
    '</div>'
  );
}

function openAttackTreeModal(options, triggerEl) {
  if (!window.WARDEN_ATTACK_TREE_RULES) return;
  var analyzed = window.WARDEN_ATTACK_TREE_RULES.analyze(options);
  state.attackTreeModalOpen = true;
  state.lastModalTrigger = triggerEl || document.activeElement;

  var titleEl = document.getElementById('attack-tree-modal-title');
  var subEl = document.getElementById('attack-tree-modal-sub');
  var bodyEl = document.getElementById('attack-tree-modal-body');
  var backdrop = document.getElementById('attack-tree-modal-backdrop');
  var closeBtn = document.getElementById('attack-tree-modal-close');

  if (titleEl) {
    titleEl.textContent = 'Alur Serangan: ' + analyzed.title;
  }
  if (subEl) {
    subEl.textContent =
      'Dianalisa otomatis dari rule base (' +
      analyzed.steps.length +
      ' tahapan, ' +
      analyzed.matchedCount +
      ' cocok dengan kejadian saat ini)';
  }
  if (bodyEl) {
    bodyEl.innerHTML = renderAttackTreeDiagram(analyzed);
  }
  if (backdrop) {
    backdrop.hidden = false;
  }
  if (closeBtn) {
    closeBtn.focus();
  }
}

function closeAttackTreeModal() {
  state.attackTreeModalOpen = false;
  var backdrop = document.getElementById('attack-tree-modal-backdrop');
  if (backdrop) backdrop.hidden = true;
  if (state.lastModalTrigger && typeof state.lastModalTrigger.focus === 'function') {
    state.lastModalTrigger.focus();
  }
}
