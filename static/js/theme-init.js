/* Runs synchronously in <head> to apply the saved theme before first paint (no flash). */
(function () {
  'use strict';
  var KEY = 'driveradar-theme';
  var pref = 'system';
  try {
    var saved = localStorage.getItem(KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'system') pref = saved;
  } catch (_) { /* storage unavailable */ }
  var dark = pref === 'dark' || (pref === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  document.documentElement.dataset.themePref = pref;
})();
