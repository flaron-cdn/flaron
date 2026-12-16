/* Flaron admin: table sort & filter mixin */

/**
 * Spread into any Alpine component to add sort/filter to a DOM-rendered table.
 *
 * Usage:
 *   function domainManager() {
 *     return {
 *       ...tableMixin({ id: 'domain-rows', sort: 'domain' }),
 *       // rest of component...
 *     };
 *   }
 *
 * Each <tr> in the target tbody needs:
 *   data-search="searchable text"
 *   data-sort-{key}="sort value"    (one per sortable column)
 *
 * For card grids, pass mode: 'grid' and target the grid container id.
 * Each card needs the same data-search/data-sort-* attributes.
 */

const EMPTY_RESULTS_HTML = `
  <div class="table__empty">
    <div class="table__empty-title">No matching results</div>
    <div class="table__empty-desc">Try a different search term.</div>
  </div>`;

function tableMixin(config) {
  const containerId = config.id;
  const defaultSort = config.sort || '';
  const defaultDir  = config.dir  || 'asc';
  const mode        = config.mode || 'table';
  const childSel    = mode === 'grid' ? '[data-search]' : 'tr[data-search]';

  return {
    search: '',
    sortCol: defaultSort,
    sortDir: defaultDir,
    visibleCount: 0,
    totalCount: 0,

    get countLabel() {
      if (this.totalCount === 0) return '';
      if (this.visibleCount === this.totalCount) return `${this.totalCount} total`;
      return `Showing ${this.visibleCount} of ${this.totalCount}`;
    },

    initTable() {
      this.$nextTick(() => this.applySortFilter());
      document.body.addEventListener('htmx:afterSwap', (e) => {
        if (e.detail.target && e.detail.target.id === containerId) {
          this.$nextTick(() => this.applySortFilter());
        }
      });
    },

    setSort(col) {
      if (this.sortCol === col) {
        this.sortDir = this.sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        this.sortCol = col;
        this.sortDir = 'asc';
      }
      this.applySortFilter();
    },

    _filterItems(items, query) {
      let visibleCount = 0;
      items.forEach(el => {
        const text = (el.dataset.search || '').toLowerCase();
        const match = !query || text.includes(query);
        el.classList.toggle('is-filtered', !match);
        if (match) visibleCount++;
      });
      return visibleCount;
    },

    _sortItems(items, container) {
      if (!this.sortCol) return;
      const col = this.sortCol;
      const dir = this.sortDir;
      const key = `sort${col.charAt(0).toUpperCase()}${col.slice(1)}`;
      items.sort((a, b) => {
        const aRaw = a.dataset[key] || '';
        const bRaw = b.dataset[key] || '';
        const aNum = parseFloat(aRaw);
        const bNum = parseFloat(bRaw);
        let cmp;
        if (!isNaN(aNum) && !isNaN(bNum)) {
          cmp = aNum - bNum;
        } else {
          cmp = aRaw.localeCompare(bRaw, undefined, { sensitivity: 'base' });
        }
        return dir === 'desc' ? -cmp : cmp;
      });
      items.forEach(el => container.appendChild(el));
    },

    _updateEmptyState(container, query, visibleCount, totalCount) {
      let emptyRow = container.querySelector('.table__filter-empty');
      const shouldShow = query && visibleCount === 0 && totalCount > 0;
      if (shouldShow) {
        if (!emptyRow) {
          emptyRow = document.createElement(mode === 'grid' ? 'div' : 'tr');
          emptyRow.className = 'table__filter-empty';
          if (mode === 'table') {
            const colspan = container.closest('table').querySelector('thead tr').children.length;
            emptyRow.innerHTML = `<td colspan="${colspan}">${EMPTY_RESULTS_HTML}</td>`;
          } else {
            emptyRow.innerHTML = EMPTY_RESULTS_HTML;
          }
          container.appendChild(emptyRow);
        }
        emptyRow.classList.remove('is-filtered');
      } else if (emptyRow) {
        emptyRow.classList.add('is-filtered');
      }
    },

    applySortFilter() {
      const container = document.getElementById(containerId);
      if (!container) return;
      const items = Array.from(container.querySelectorAll(childSel));
      this.totalCount = items.length;
      if (items.length === 0) { this.visibleCount = 0; return; }
      const q = this.search.toLowerCase().trim();
      const visibleCount = this._filterItems(items, q);
      this.visibleCount = visibleCount;
      this._sortItems(items, container);
      this._updateEmptyState(container, q, visibleCount, items.length);
    }
  };
}
