function refilter() {
  clearFields();
  demo.mobile = 'list';
  demo.cursor = subset(matching()).indexOf(current());
  if (demo.cursor < 0) {
    demo.cursor = 0;
    demo.selected = null;
  }
  updateStage();
  document.querySelectorAll('.results').forEach((el) => (el.scrollTop = 0));
}
function select(id) {
  clearFields();
  demo.selected = id;

  demo.mobile = 'detail';
  demo.recent = [id, ...demo.recent.filter((n) => n !== id)].slice(0, 5);
  demo.cursor = subset(matching()).indexOf(current());
  updateStage();
  document.querySelectorAll('.detailbody').forEach((el) => (el.scrollTop = 0));
}
function act(action, origin) {
  const [k, v] = action.split(':');
  if (['style', 'pickLogo', 'pickPalette'].includes(k)) return changeStyle(k, v);
  if (Object.hasOwn(options, k)) {
    if (k === 'device' && v === 'compare') setSplit(false);
    opt[k] = v;
    return render();
  }
  switch (k) {
    case 'stay':
      return dialog.close();
    case 'discard':
      dialog.close();
      demo.dirty = false;
      return pendingAction();
    case 'reset':
      return confirmLeave(() => {
        target = 'A';
        resetData();
        demo = null;
        opt = { ...defaults };
        openPage('vault');
      });
    case 'go':
      return confirmLeave(() => openPage(v));
    case 'resume':
      if (opt.state === 'empty' && inVault()) return confirmLeave(() => openPage('editor'));
      opt.state = 'filled';
      return render();
    case 'cat':
      demo.category = v;
      return refilter();
    case 'panel':
      if (v === 'sync' && ['nav', 'navSync'].includes(demo.panel)) {
        demo.panel = demo.panel === 'nav' ? 'navSync' : 'nav';
      } else demo.panel = demo.panel === v ? '' : v;
      updateStage();
      if (demo.panel === 'gen') $('.gen').scrollIntoView({ block: 'nearest' });
      if (demo.panel === 'history') $('.detailbody article').scrollIntoView({ block: 'nearest' });
      return;
    case 'range':
      demo.range = Number(v);
      return refilter();
    case 'period': {
      const days = origin.closest('.dates').querySelector('input');
      if (!days.reportValidity()) return;
      return act('range:' + days.value);
    }
    case 'clear':
      demo.q = '';
      demo.range = 0;
      return refilter();
    case 'select':
      if (!inVault()) openPage('vault');
      return select(Number(v));
    case 'back':
      demo.mobile = 'list';
      clearFields();
      break;
    case 'star':
      current().star = !current().star;
      if (!subset(matching()).includes(current())) return refilter();
      break;
    case 'sync':
      demo.pending = false;
      demo.panel = '';
      notify('Демо · синхронизировано');
      break;
    case 'showSaved':
      demo.q = '';
      demo.category = 'all';
      demo.range = 0;
      $('#toast').replaceChildren();
      return select(demo.lastSaved);
    case 'copy':
      demo.copied = v;
      notify('Демо · скопировано · очистка через 30 с');
      clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        if (demo.copied) {
          demo.copied = '';
          document
            .querySelectorAll('[data-do="copy:' + v + '"] .icon path')
            .forEach((el) => el.setAttribute('d', paths.copy));
        }
      }, 1800);
      break;
    case 'reveal':
      demo.reveal = demo.reveal === v ? '' : v;
      clearTimeout(revealTimer);
      revealTimer = setTimeout(() => {
        hideValue();
      }, 10000);
      break;
    case 'new':
      return beginEdit();
    case 'edit':
      return beginEdit(current());
    case 'extra':
      demo.extra = !demo.extra;
      break;
    case 'save':
      return save();
    case 'cancel':
      return confirmLeave(() => finishEdit());
    case 'refresh':
      demo.sample = (demo.sample + 1) % samples.length;
      break;
    case 'use': {
      const value = example();
      if (page !== 'editor') beginEdit();
      demo.panel = '';
      demo.dirty = true;
      demo.draft.password = value;
      demo.reveal = '';
      updateStage();
      $('.password').scrollIntoView({ block: 'nearest' });
      return;
    }
    case 'backup':
      demo.backup = v;
      break;
    case 'backupDone':
      demo.backup = '';
      notify('Демонстрация завершена · файлы не изменены');
      break;
    case 'fill':
      demo.filled = v ? records[Number(v)].user : '';
      break;
  }
  updateStage();
}
