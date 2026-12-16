/* Flaron admin: shared Alpine stores */

const DEFAULT_TOAST_MS = 4000;
const DEFAULT_UNDO_MS = 5000;
const MAX_TOASTS = 4;

document.addEventListener('alpine:init', () => {

  /* --- confirmation dialog store --- */
  Alpine.store('confirm', {
    open: false,
    title: '',
    message: '',
    confirmLabel: 'Confirm',
    danger: false,
    _resolve: null,

    show(opts) {
      this.title = opts.title || 'Confirm';
      this.message = opts.message || 'Are you sure?';
      this.confirmLabel = opts.confirmLabel || 'Confirm';
      this.danger = opts.danger !== undefined ? opts.danger : false;
      this.open = true;
      return new Promise(resolve => { this._resolve = resolve; });
    },

    accept() {
      this.open = false;
      if (this._resolve) this._resolve(true);
      this._resolve = null;
    },

    cancel() {
      this.open = false;
      if (this._resolve) this._resolve(false);
      this._resolve = null;
    }
  });


  /* --- toast notification store --- */
  Alpine.store('toasts', {
    items: [],
    _nextId: 0,

    success(message) { return this._add('success', message); },
    error(message)   { return this._add('error', message); },
    warning(message) { return this._add('warning', message); },

    /* undoable toast: shows an Undo button for `timeoutMs`, runs undoFn if clicked */
    undoable(message, undoFn, timeoutMs) {
      return this._add('success', message, {
        actionLabel: 'Undo',
        action: undoFn,
        timeoutMs: timeoutMs || DEFAULT_UNDO_MS,
        showCountdown: true,
      });
    },

    _add(type, message, opts) {
      const id = ++this._nextId;
      const item = { id, type, message };
      if (opts) {
        item.actionLabel = opts.actionLabel || null;
        item.action = opts.action || null;
        item.timeoutMs = opts.timeoutMs || DEFAULT_TOAST_MS;
        item.showCountdown = opts.showCountdown || false;
        item.actionTaken = false;
      } else {
        item.timeoutMs = DEFAULT_TOAST_MS;
      }
      this.items.push(item);
      if (this.items.length > MAX_TOASTS) {
        const removed = this.items.shift();
        if (removed && removed._timer) clearTimeout(removed._timer);
      }
      if (type !== 'error' || opts) {
        item._timer = setTimeout(() => this.dismiss(id), item.timeoutMs);
      }
      return id;
    },

    runAction(id) {
      const item = this.items.find(t => t.id === id);
      if (!item || item.actionTaken) return;
      item.actionTaken = true;
      if (item.action) {
        try {
          item.action();
        } catch (e) {
          console.error('toast action failed:', e);
        }
      }
      this.dismiss(id);
    },

    dismiss(id) {
      const item = this.items.find(t => t.id === id);
      if (item && item._timer) clearTimeout(item._timer);
      this.items = this.items.filter(t => t.id !== id);
    }
  });

});

/* --- htmx nav tracking: update sidebar active state + topbar title on fragment swap --- */
document.body.addEventListener('navUpdate', function(e) {
  var d = e.detail;
  document.querySelectorAll('.sidebar__link.is-active').forEach(function(el) {
    el.classList.remove('is-active');
  });
  var target = document.querySelector('.sidebar__link[href="/' + d.nav + '"]');
  if (target) target.classList.add('is-active');
  if (d.title) {
    var h = document.querySelector('.topbar__title');
    if (h) h.textContent = d.title;
    document.title = d.title + ' \u2014 Flaron';
  }
});
