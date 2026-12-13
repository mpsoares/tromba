// Copy buttons on code blocks and the screenshot tabs on the landing page. Progressive enhancement only.
document.querySelectorAll('pre').forEach(pre => {
  const b = document.createElement('button');
  b.className = 'copy'; b.type = 'button'; b.textContent = 'Copy';
  b.addEventListener('click', () => copy(pre.querySelector('code')?.innerText ?? pre.innerText, b));
  pre.appendChild(b);
});
document.querySelectorAll('[data-copy]').forEach(b => b.addEventListener('click', () => copy(b.getAttribute('data-copy'), b)));
function copy(text, button) {
  navigator.clipboard?.writeText(text.trimEnd()).then(() => {
    const old = button.textContent; button.textContent = 'Copied';
    setTimeout(() => { button.textContent = old; }, 1400);
  });
}
document.querySelectorAll('[role="tablist"]').forEach(list => {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const select = t => tabs.forEach(x => {
    const on = x === t;
    x.setAttribute('aria-selected', on);
    document.getElementById(x.getAttribute('aria-controls')).hidden = !on;
  });
  tabs.forEach(t => t.addEventListener('click', () => select(t)));
});
