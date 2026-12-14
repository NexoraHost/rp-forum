(function () {
  const projectSlug = document.body.dataset.docsProjectSlug;
  const csrfToken = document.body.dataset.docsCsrf || '';
  const statusEl = document.getElementById('docs-order-status');

  if (!projectSlug) return;

  function setStatus(text, isError) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.style.color = isError ? '#f87171' : '';
  }

  function refreshPositionNumbers(list) {
    list.querySelectorAll('.docs-sort-item').forEach((item, index) => {
      const input = item.querySelector('.docs-position-input');
      if (input) input.value = String(index);
    });
  }

  document.querySelectorAll('.docs-order-list').forEach(list => {
    let draggedItem = null;
    const parentId = list.dataset.parentId || '';

    list.querySelectorAll('.draggable-item').forEach(item => {
      item.addEventListener('dragstart', event => {
        draggedItem = item;
        item.classList.add('dragging');
        event.dataTransfer.effectAllowed = 'move';
        try {
          event.dataTransfer.setData('text/plain', item.dataset.docId || '');
        } catch (e) { /* ignore */ }
      });

      item.addEventListener('dragend', () => {
        draggedItem = null;
        item.classList.remove('dragging');
        list.querySelectorAll('.draggable-item').forEach(el => el.classList.remove('drag-over'));
      });

      item.addEventListener('dragover', event => {
        event.preventDefault();
        event.dataTransfer.dropEffect = 'move';
        item.classList.add('drag-over');
      });

      item.addEventListener('dragleave', () => item.classList.remove('drag-over'));

      item.addEventListener('drop', event => {
        event.preventDefault();
        item.classList.remove('drag-over');
        if (!draggedItem || draggedItem === item) return;
        const bounding = item.getBoundingClientRect();
        const offset = event.clientY - bounding.top;
        list.insertBefore(draggedItem, offset < bounding.height / 2 ? item : item.nextSibling);
        refreshPositionNumbers(list);
        saveOrder(list, parentId);
      });
    });

    refreshPositionNumbers(list);
  });

  function saveOrder(list, parentId) {
    const order = Array.from(list.querySelectorAll('.draggable-item'))
      .map(el => el.dataset.docId)
      .filter(Boolean)
      .join(',');

    if (!order) return;

    setStatus('Speichere Reihenfolge …');

    fetch(`/admin/project/${projectSlug}/docs/reorder`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken
      },
      body: JSON.stringify({
        order,
        parent_id: parentId === '' ? null : parentId
      })
    })
      .then(response => {
        if (!response.ok) throw new Error('save failed');
        return response.json();
      })
      .then(data => {
        if (data && Array.isArray(data.positions)) {
          const byId = new Map(data.positions.map(row => [String(row.id), row.position]));
          list.querySelectorAll('.docs-sort-item').forEach(item => {
            const input = item.querySelector('.docs-position-input');
            const id = item.dataset.docId;
            if (input && byId.has(id)) input.value = String(byId.get(id));
          });
        }
        setStatus('Reihenfolge gespeichert — Nummern aktualisiert.');
      })
      .catch(() => setStatus('Reihenfolge konnte nicht gespeichert werden. Bitte Seite neu laden.', true));
  }
})();
