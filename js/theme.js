/*
 * theme.js — the brand palette (global `Theme`): AI Agents 007, the default, or KIS. One setting for every page,
 * kept in this browser; pages open in other tabs follow it. The stored keys remain stable for existing browser data.
 */
(function (global) {
  'use strict';

  const doc = global.document;
  const root = doc.documentElement;
  const KEY = 'threatsim.colourTheme';
  const THEMES = { azure: 'AI Agents 007', crimson: 'KIS' };
  const DEFAULT = 'azure';

  const known = name => (Object.prototype.hasOwnProperty.call(THEMES, name) ? name : DEFAULT);
  /** The stored choice as it is stored (null if none), or undefined when storage can't be read. */
  function read() {
    try { return global.localStorage.getItem(KEY); } catch (_) { return undefined; }
  }

  let picker = null;
  let seen = read();   // the stored value this page last took up

  function apply(name) {
    const theme = known(name);
    root.setAttribute('data-colour', theme);
    if (picker) picker.value = theme;
    return theme;
  }

  /** Choose a theme: this page at once, and every page, open or not, from the stored choice. */
  function choose(name) {
    const theme = apply(name);
    try { global.localStorage.setItem(KEY, theme); } catch (_) { /* storage blocked: this page only */ }
    seen = read();
    return theme;
  }

  /** Take up a choice made in another tab, or while this page was kept in the back-forward cache. */
  function sync() {
    const stored = read();
    if (stored !== seen) { seen = stored; apply(stored); }
  }

  function mount() {
    const bar = doc.querySelector('header .wrap');
    if (!bar || picker) return;
    picker = doc.createElement('select');
    picker.className = 'colour-pick';
    picker.title = 'Brand palette';   // its accessible name too
    picker.autocomplete = 'off';     // back in history, the browser must not put back the value it last had
    for (const [value, label] of Object.entries(THEMES)) picker.add(new Option(label, value));
    picker.value = root.getAttribute('data-colour');
    picker.addEventListener('change', () => choose(picker.value));
    bar.append(picker);   // after the account controls: auth.js adds them first, its observer being the older one
  }

  /** Add the dropdown as soon as the header is parsed, before the page first paints (as auth.js does). */
  function mountWhenReady() {
    const ready = () => { const hd = doc.querySelector('header'); return !!hd && (!!hd.nextElementSibling || doc.readyState !== 'loading'); };
    if (ready()) { mount(); return; }
    const mo = new MutationObserver(() => { if (ready()) { mo.disconnect(); mount(); } });
    mo.observe(root, { childList: true, subtree: true });
    doc.addEventListener('DOMContentLoaded', () => { mo.disconnect(); mount(); });
  }

  apply(seen);
  global.addEventListener('storage', e => { if (e.key === KEY || e.key === null) sync(); });
  global.addEventListener('pageshow', () => { sync(); if (picker) picker.value = root.getAttribute('data-colour'); });
  mountWhenReady();

  global.Theme = { get: () => root.getAttribute('data-colour'), set: choose };
})(window);
