/* Legal pages: language switcher only (theme is applied by theme-init.js). */
(function () {
  'use strict';

  const I18N = window.DriveRadarI18n;

  document.addEventListener('DOMContentLoaded', () => {
    if (!I18N) return;
    I18N.applyStatic();
    const select = document.querySelector('#lang-select');
    if (!select) return;
    select.value = I18N.getLang();
    select.addEventListener('change', (event) => {
      I18N.setLang(event.target.value);
      I18N.applyStatic();
    });
  });
})();
