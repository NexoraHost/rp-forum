(function () {
  const searchDataEl = document.getElementById('docs-search-data');
  const searchItems = searchDataEl ? JSON.parse(searchDataEl.textContent || '[]') : [];
  const basePath = document.querySelector('.docs-sidebar-brand')?.getAttribute('href') || '/docs';

  const toggleBtn = document.getElementById('docs-mobile-toggle');
  const overlay = document.getElementById('docs-overlay');

  function setMenuOpen(open) {
    document.body.classList.toggle('docs-menu-open', open);
  }

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => setMenuOpen(!document.body.classList.contains('docs-menu-open')));
  }
  if (overlay) {
    overlay.addEventListener('click', () => setMenuOpen(false));
  }

  document.querySelectorAll('.docs-nav-parent').forEach(btn => {
    btn.addEventListener('click', () => {
      const group = btn.closest('.docs-nav-group');
      if (!group) return;
      group.classList.toggle('is-open');
      btn.setAttribute('aria-expanded', group.classList.contains('is-open') ? 'true' : 'false');
    });
  });

  function normalizeQuery(q) {
    return (q || '').trim().toLowerCase();
  }

  function scoreItem(item, query) {
    const title = (item.title || '').toLowerCase();
    const excerpt = (item.excerpt || '').toLowerCase();
    if (title === query) return 100;
    if (title.startsWith(query)) return 80;
    if (title.includes(query)) return 60;
    if (excerpt.includes(query)) return 40;
    return 0;
  }

  function renderSearchResults(container, query) {
    if (!container) return;
    const q = normalizeQuery(query);
    if (!q) {
      container.innerHTML = '';
      container.hidden = true;
      return;
    }
    const hits = searchItems
      .map(item => ({ item, score: scoreItem(item, q) }))
      .filter(row => row.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 12);

    if (!hits.length) {
      container.innerHTML = '<p class="thread-meta" style="margin:0;">Keine Treffer.</p>';
      container.hidden = false;
      return;
    }

    container.innerHTML = hits.map(({ item }) => (
      `<a class="docs-search-hit" href="${basePath}/${encodeURIComponent(item.slug)}">` +
      `<strong>${escapeHtml(item.title)}</strong>` +
      (item.excerpt ? `<span>${escapeHtml(item.excerpt)}</span>` : '') +
      '</a>'
    )).join('');
    container.hidden = false;
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function bindSearch(input, resultsHost) {
    if (!input || !resultsHost) return;
    input.addEventListener('input', () => renderSearchResults(resultsHost, input.value));
  }

  const mainSearch = document.getElementById('docs-main-search');
  const mainResults = document.getElementById('docs-main-search-results');
  bindSearch(mainSearch, mainResults);

  const sidebarSearch = document.getElementById('docs-sidebar-search');
  if (sidebarSearch) {
    sidebarSearch.addEventListener('input', () => {
      const q = normalizeQuery(sidebarSearch.value);
      document.querySelectorAll('.docs-nav-link, .docs-nav-parent span').forEach(el => {
        const row = el.closest('.docs-nav-group, .docs-nav-home') || el;
        if (!q) {
          row.style.display = '';
          return;
        }
        const text = (el.textContent || '').toLowerCase();
        const match = text.includes(q);
        if (el.classList.contains('docs-nav-parent')) {
          const group = el.closest('.docs-nav-group');
          if (group && match) group.style.display = '';
        } else if (el.classList.contains('docs-nav-link')) {
          el.style.display = match ? '' : 'none';
        }
      });
      if (q && mainSearch) {
        mainSearch.value = sidebarSearch.value;
        renderSearchResults(mainResults, q);
      }
    });
  }

  const article = document.querySelector('.doc-content');
  const toc = document.getElementById('docs-toc-list');
  if (article && toc) {
    const headings = article.querySelectorAll('h2, h3');
    if (!headings.length) {
      toc.closest('.docs-toc')?.remove();
    } else {
      const frag = document.createDocumentFragment();
      headings.forEach((heading, index) => {
        if (!heading.id) heading.id = `docs-section-${index}`;
        const li = document.createElement('li');
        if (heading.tagName === 'H3') li.className = 'depth-3';
        const a = document.createElement('a');
        a.href = `#${heading.id}`;
        a.textContent = heading.textContent;
        li.appendChild(a);
        frag.appendChild(li);
      });
      toc.appendChild(frag);
    }
  }
})();
