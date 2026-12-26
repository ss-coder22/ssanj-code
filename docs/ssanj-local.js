// Reuse the homepage installer and its keyboard navigation.
document.getElementById('sl-source')?.addEventListener('click', (event) => {
  const tab = document.getElementById('tab-npm');
  if (!tab) return;
  event.preventDefault();
  tab.click();
  tab.focus({preventScroll: true});
  document.getElementById('install')?.scrollIntoView({block: 'center'});
});
