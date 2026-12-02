/**
 * GhidraMCP shareable view links (pure, no DOM).
 *
 * Encodes the analysis tab into a shareable query string (?tab=) and
 * parses it back with a strict allowlist. Prefill only — pure client-side
 * view state, never loads a binary.
 *
 * UMD: works as window.GhidraShare in the browser and as a CommonJS module
 * under node for unit tests.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.GhidraShare = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var TABS = ['disasm-panel', 'sections-panel', 'hex-panel', 'strings-panel', 'mcp-panel'];

  function parseGhidraView(search) {
    var p;
    try {
      p = new URLSearchParams(search || '');
    } catch (e) {
      return null;
    }
    if (!p.has('tab')) return null;
    var t = p.get('tab');
    return TABS.indexOf(t) >= 0 ? { tab: t } : null;
  }

  function buildGhidraQuery(tab) {
    if (TABS.indexOf(tab) <= 0) return '';
    return '?tab=' + tab;
  }

  return {
    TABS: TABS,
    parseGhidraView: parseGhidraView,
    buildGhidraQuery: buildGhidraQuery
  };
}));
