/* Navigation drawer shared by the standalone, browser-backed HuntVision pages. */
(function () {
  'use strict';
  const toggle = document.querySelector('[data-sidebar-toggle]');
  const scrim = document.querySelector('[data-sidebar-close]');
  const sidebar = document.getElementById('product-sidebar');
  if (!toggle || !scrim || !sidebar) return;

  const setOpen = open => {
    document.body.classList.toggle('product-menu-open', open);
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
    scrim.hidden = !open;
  };
  toggle.addEventListener('click', () => setOpen(toggle.getAttribute('aria-expanded') !== 'true'));
  scrim.addEventListener('click', () => setOpen(false));
  sidebar.querySelectorAll('a').forEach(link => link.addEventListener('click', () => setOpen(false)));
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && toggle.getAttribute('aria-expanded') === 'true') {
      setOpen(false);
      toggle.focus();
    }
  });
  window.addEventListener('resize', () => { if (window.innerWidth > 1100) setOpen(false); });
})();
