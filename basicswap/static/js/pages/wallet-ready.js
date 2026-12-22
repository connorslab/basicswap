// Replace only the cards that were waiting for their first balance scan.
(() => {
  const pending = '[data-wallet][data-pending], section[data-pending]';
  async function refresh() {
    if (!document.querySelector(pending)) return;
    if (!document.hidden) {
      try {
        const response = await fetch(location.pathname, { cache: 'no-store' });
        if (response.redirected) return location.replace(response.url);
        if (response.ok) {
          const next = new DOMParser().parseFromString(await response.text(), 'text/html');
          let changed = false;
          for (const card of document.querySelectorAll(pending)) {
            if (!card.dataset.wallet) {
              if (next.querySelector('#main_deposit_address, [data-confirm-withdrawal]')) {
                return location.replace(location.pathname);
              }
              continue;
            }
            const ready = next.querySelector('[data-wallet="' + CSS.escape(card.dataset.wallet) + '"]:not([data-pending])');
            if (ready) {
              card.replaceWith(ready);
              changed = true;
            }
          }
          if (changed) window.WalletManager?.updatePrices?.(true);
        }
      } catch {
        // A temporary network failure should leave the current cards intact.
      }
    }
    if (document.querySelector(pending)) setTimeout(refresh, 10000);
  }
  if (document.querySelector(pending)) setTimeout(refresh, 5000);
})();
