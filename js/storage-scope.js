/*
 * Temporary per-account namespace for browser-held HuntVision state.
 * This reduces accidental cross-account exposure on a shared browser, but it is not tenant storage:
 * data remains on this device and is not shared with other members of the customer's workspace.
 * Public reference catalogs stay in shared IndexedDB databases.
 */
(function (global) {
  'use strict';

  const rawUser = String(global.document.documentElement.dataset.user || '').trim();
  if (!rawUser) throw new Error('Authenticated user context is required for customer-state storage.');
  const scope = encodeURIComponent(rawUser.toLocaleLowerCase('en-US'));

  global.HuntVisionStorage = Object.freeze({
    key(name) {
      const localKey = String(name || '').trim();
      if (!localKey) throw new TypeError('A storage key name is required.');
      return 'huntvision.user.' + scope + '.' + localKey;
    },
  });
})(window);
