/*
 * tm-build-worker.js — the rules and the DFD check off the page's thread (SPEC2 §3.10).
 *
 * Started by the page from a blob: URL (TMLoad.startWorker), which sets self.TV_BASE to the app's address: every
 * script is loaded by its absolute URL. Plain JS, no eval; what comes in and goes out is structured-cloned data.
 *
 * Messages in:  { id, cmd: 'build', scene, opts }   → DfdBuild.build(scene, opts)
 *               { id, cmd: 'check', model, opts }   → DfdCheck.check(model, opts)
 *               { id, cmd: 'isDfd', scene, model }  → DfdBuild.isDfdScene(scene, model)
 *               { id, cmd: 'ping' }                 → 'pong'
 * Messages out: { id, ok: true, result, ms } or { id, ok: false, error, code }. On start: { ready: true }.
 * The page keeps it while the comparison is open and terminates it on the next upload, on Cancel, after 5 minutes
 * idle and on pagehide.
 */
'use strict';
(function () {
  const base = String(self.TV_BASE || '');
  if (!/^https?:\/\//.test(base)) throw new Error('tm-build-worker.js needs self.TV_BASE (start it with TMLoad.startWorker)');
  // attack-surface.js gives the crown-jewel proposals the same zone trust the threat model uses (pure, no DOM)
  importScripts(base + 'js/tm-scene.js', base + 'js/attack-surface.js', base + 'js/tm-dfd-build.js', base + 'js/tm-dfdcheck.js');
  const now = () => (self.performance ? performance.now() : Date.now());
  const run = {
    build: m => self.DfdBuild.build(m.scene, m.opts || {}),
    check: m => self.DfdCheck.check(m.model, m.opts || {}),
    isDfd: m => self.DfdBuild.isDfdScene(m.scene, m.model),
    ping: () => 'pong',
  };
  self.onmessage = e => {
    const m = e.data || {};
    const t = now();
    if (!Object.prototype.hasOwnProperty.call(run, m.cmd)) { self.postMessage({ id: m.id, ok: false, error: 'unknown command' }); return; }
    try {
      self.postMessage({ id: m.id, ok: true, result: run[m.cmd](m), ms: Math.round(now() - t) });
    } catch (err) {
      self.postMessage({ id: m.id, ok: false, error: String((err && err.message) || err), code: (err && err.code) || null });
    }
  };
  self.postMessage({ ready: true });
}());
