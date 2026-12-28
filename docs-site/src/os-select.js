// "Commands for" selection. Loaded in <head> so the choice applies before the
// first paint. With no script, or an unknown platform, every variant stays
// visible and labelled.
(() => {
  const names = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
  const key = 'lasa-docs-os';
  const root = document.documentElement;
  const valid = value => Object.hasOwn(names, value) ? value : '';
  const stored = () => { try { return valid(localStorage.getItem(key)); } catch { return ''; } };
  const store = value => {
    try { value ? localStorage.setItem(key, value) : localStorage.removeItem(key); } catch { /* storage is blocked */ }
  };

  // Only clear desktop platforms are recognised. Phones, tablets (including
  // iPadOS, which reports a Mac) and ChromeOS get no guess.
  function detect() {
    const agent = navigator.userAgent || '';
    const platform = navigator.userAgentData?.platform || navigator.platform || '';
    if (/Android|iPhone|iPad|iPod|CrOS|Mobile/i.test(agent + ' ' + platform)) return '';
    if (/^Win/i.test(platform)) return 'windows';
    if (/^Mac/i.test(platform)) return navigator.maxTouchPoints > 1 ? '' : 'macos';
    if (/^Linux/i.test(platform)) return 'linux';
    return '';
  }

  let saved = stored();
  let override = valid(new URLSearchParams(location.search).get('os'));

  function apply() {
    const shown = override || saved || detect();
    if (shown) root.dataset.os = shown; else delete root.dataset.os;
    for (const button of document.querySelectorAll('[data-os-choice]')) {
      button.setAttribute('aria-pressed', String(button.dataset.osChoice === shown));
    }
    for (const select of document.querySelectorAll('select[data-os-select]')) {
      select.value = override || saved || 'auto';
    }
  }

  function choose(value) {
    override = '';
    saved = valid(value);
    store(saved);
    const url = new URL(location.href);
    if (url.searchParams.has('os')) {
      url.searchParams.delete('os');
      history.replaceState(history.state, '', url);
    }
    apply();
    const status = document.getElementById('lasa-os-status');
    if (status) status.textContent = saved ? `Showing ${names[saved]} commands.` : 'Command platform is automatic.';
  }

  // A link to a heading or line inside another platform's variant must show it.
  function revealTarget() {
    let target;
    if (!location.hash) return;
    try { target = document.getElementById(decodeURIComponent(location.hash.slice(1))); } catch { return; }
    const block = target?.closest('.os-block');
    if (!block) return;
    override = block.dataset.os;
    apply();
    target.scrollIntoView();
  }

  root.classList.add('os-js');
  apply();
  document.addEventListener('DOMContentLoaded', () => {
    const status = document.createElement('p');
    status.id = 'lasa-os-status';
    status.className = 'sr-only';
    status.setAttribute('role', 'status');
    document.body.append(status);
    apply();
    revealTarget();
  });
  document.addEventListener('click', event => {
    const button = event.target.closest?.('[data-os-choice]');
    if (!button) return;
    const top = button.getBoundingClientRect().top;
    choose(button.dataset.osChoice);
    // Other variants changed height; keep the pressed control in place.
    const visible = [...button.closest('.os-switch').querySelectorAll('button')].find(b => b === button);
    if (visible) window.scrollBy(0, visible.getBoundingClientRect().top - top);
  });
  document.addEventListener('change', event => {
    if (event.target.matches?.('select[data-os-select]')) choose(event.target.value);
  });
  window.addEventListener('hashchange', revealTarget);
  window.addEventListener('pageshow', () => { saved = stored(); apply(); });
  window.addEventListener('storage', event => { if (event.key === key) { saved = stored(); apply(); } });
})();
