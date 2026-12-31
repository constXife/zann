// Serialized into Chrome's isolated world for both surfaces. No imports, page
// messages, submission or page-provided origin authority.
export function pageFields(command) {
  const current = () => location.href === command.frameURL && top.location.href === command.topURL;
  const changed = { ok: false, error: 'Form changed. Refresh before continuing.' };
  const inline = command.namespace === 'inline';
  const key = inline ? '__zannInlineFieldsV1' : '__zannPopupFieldsV1';
  if (inline && command.operation === 'clear') { delete globalThis[key]; return { ok: true }; }
  if (!current()) return { ok: false, error: 'Page changed.' };
  const visible = field => field.isConnected && !field.matches(':disabled') && !field.readOnly &&
    !field.closest('[inert]') && field.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) &&
    field.getClientRects().length > 0;
  const has = (field, token) => field.autocomplete.split(/\s+/).includes(token);
  const owner = field => field.form ?? field.getRootNode();
  const short = text => typeof text === 'string' ? text.slice(0, 120) : '';
  const label = field => short(field.labels?.[0]?.textContent).trim();
  const hints = field => [field.id, field.name, field.placeholder, field.getAttribute('aria-label'), label(field)]
    .map(short).join(' ').toLowerCase();
  const usernameHint = /\b(user[ _-]?(name|id)|log[ _-]?in|sign[ _-]?in)\b|логин|имя пользователя/i;
  const mailHint = /\be[ _-]?mail\b|почт/i;
  const signIn = /\b(sign[ -]?in|log[ -]?in|next|continue)\b|войти|вход|далее|продолжить/i;
  const unrelated = /newsletter|subscri|mailing[ -]?list|sign[ -]?up|register|search|рассыл|подпис|регистрац|поиск/i;
  function classify(group, { fields, context: nearby }) {
    const passwords = fields.filter(field => field.type === 'password' && !has(field, 'one-time-code'));
    const codes = fields.filter(field => has(field, 'one-time-code'));
    const totp = codes.length === 1 ? codes[0] : null;
    const text = fields.filter(field => ['text', 'email', 'tel'].includes(field.type) && !codes.includes(field) &&
      !has(field, 'new-password') && !has(field, 'current-password'));
    const explicit = text.filter(field => has(field, 'username') || has(field, 'email') || field.type === 'email');
    let username = null;
    if (passwords.length) {
      if (explicit.length === 1) username = explicit[0];
      else if (!explicit.length) username = fields.slice(0, fields.indexOf(passwords[0])).filter(field => text.includes(field) && (field.type === 'text' || field.type === 'tel')).at(-1) ?? null;
    } else if (!codes.length && text.length === 1) {
      // An email field alone is also common in newsletters and contact forms.
      const field = text[0], hint = hints(field);
      const context = [short(group.id), group instanceof Element ? short(Element.prototype.getAttribute.call(group, 'aria-label')) : '', ...nearby].join(' ');
      if (!unrelated.test(hint + ' ' + context) && (has(field, 'username') || usernameHint.test(hint) ||
          ((explicit.length || mailHint.test(hint)) && signIn.test(context)))) username = field;
    }
    if (!passwords.length && !totp && !username) return null;
    const fresh = passwords.filter(field => has(field, 'new-password'));
    const login = passwords.filter(field => !fresh.includes(field));
    let kind;
    if (login.length > 1) kind = 'ambiguous';
    else if (login.length) kind = 'login';
    else if (fresh.length) kind = 'new-password';
    else kind = totp ? 'otp' : 'username';
    const roles = [...passwords, username, totp].filter(Boolean)
      .map(field => ({ field, type: field.type, autocomplete: field.autocomplete }));
    return { group, passwords, fresh, login, username, totp, kind, roles };
  }
  // Discovery retains no field references or labels. Identifier-only forms
  // are classified on demand, never a reason to preload credentials.
  function inspect(detect = false) {
    let concealed = false, found = false, login = false;
    const groups = new Map(), roots = [document];
    let visited = 0, inputs = 0;
    for (let index = 0; index < roots.length; index++) {
      const walker = document.createTreeWalker(roots[index], NodeFilter.SHOW_ELEMENT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (++visited > 5000) return null;
        if (node.shadowRoot) {
          if (roots.length > 100) return null;
          roots.push(node.shadowRoot);
        }
        const input = node instanceof HTMLInputElement, button = node instanceof HTMLButtonElement;
        if (detect) {
          if (!input) continue;
          const otp = has(node, 'one-time-code');
          const password = node.type === 'password';
          if (!visible(node)) { if (otp || password) concealed = true; continue; }
          if (++inputs > 200) return null;
          if (otp || password) found = true;
          if (otp || (password && !has(node, 'new-password'))) login = true;
          continue;
        }
        const heading = !input && !button && node.matches('h1,h2,h3,[role=heading]');
        if (!(input || button || heading) || !visible(node)) continue;
        if (input && ++inputs > 200) return null;
        const group = heading ? node.closest('form') ?? node.getRootNode() : owner(node);
        if (!groups.has(group)) groups.set(group, { fields: [], context: [] });
        const entry = groups.get(group);
        if (heading || button || ['submit', 'button'].includes(node.type)) {
          if (entry.context.length < 24) entry.context.push(short(input ? node.value : node.textContent));
        } else entry.fields.push(node);
      }
    }
    if (detect) return { ok: true, roots, found, concealed, login };
    const forms = [];
    for (const [group, entry] of groups) {
      const form = classify(group, entry);
      if (form) forms.push(form);
    }
    return forms;
  }
  if (command.operation === 'detect') return inspect(true) ?? { ok: false };
  if (command.operation === 'scan') {
    delete globalThis[key];
    const forms = inspect();
    if (!forms) return { ok: false, error: 'Page is too large to inspect safely.' };
    const token = crypto.randomUUID();
    globalThis[key] = { token, forms };
    return { ok: true, token, forms: forms.map((form, index) => ({
      index, kind: form.kind, totp: Boolean(form.totp), password: Boolean(form.passwords.length),
      label: `Form ${index + 1}${form.username ? ' · ' + (label(form.username) || form.username.name || 'username').slice(0, 60) : ''}`
    })) };
  }
  const state = globalThis[key];
  if (!state || state.token !== command.token) return changed;
  function actionKind(form, field) {
    if (field === form.totp) return 'otp';
    if (form.fresh.includes(field)) return 'new-password';
    if (field === form.username && !form.login.length) return 'username';
    return form.kind;
  }
  if (command.operation === 'locate') {
    const index = state.forms.findIndex(form => form.username === command.field || form.passwords.includes(command.field) || form.totp === command.field);
    if (index < 0 || !visible(command.field)) return { ok: false, error: 'No login form.' };
    state.focus = { form: index, field: command.field };
    return { ok: true, form: index, kind: actionKind(state.forms[index], command.field) };
  }
  const form = state.forms[command.form];
  // Reclassify before dispatch and again before insertion, even on SPAs that
  // keep the same URL and reuse the same input for different steps.
  const unchanged = () => {
    if (!form || !current()) return false;
    if (form.roles.some(({ field, type, autocomplete }) =>
      field.type !== type || field.autocomplete !== autocomplete)) return false;
    const now = inspect()?.find(candidate => candidate.group === form.group);
    return now?.kind === form.kind && now.username === form.username && now.totp === form.totp &&
      ['login', 'fresh'].every(role => now[role].length === form[role].length && now[role].every((field, i) => field === form[role][i]));
  };
  if (!unchanged()) return changed;
  let kind = form.kind;
  if (inline) {
    if (state.focus?.form !== command.form || !visible(state.focus.field)) return changed;
    kind = actionKind(form, state.focus.field);
  }
  if (command.operation === 'context') return { ok: true, kind };
  if (command.operation === 'capture' && !inline) {
    const passwords = form.passwords.map(field => field.value);
    if (!passwords[0] || !passwords.every(value => value === passwords[0]) || passwords[0].length > 4096) return { ok: false, error: 'Enter one password or matching confirmation fields first.' };
    return { ok: true, username: form.username?.value ?? '', password: passwords[0] };
  }
  const writes = [];
  if (command.operation === 'generate' && (kind === 'new-password' || !inline)) {
    if (form.fresh.length > 2) return { ok: false, error: 'Choose one new password and at most one confirmation.' };
    const targets = form.fresh.length ? form.fresh : form.passwords.length === 1 ? form.passwords : [];
    for (const field of targets) writes.push([field, command.value]);
  } else if (command.operation === 'otp' && kind === 'otp') {
    writes.push([form.totp, command.totp]);
  } else if (command.operation === 'username' && kind === 'username') {
    writes.push([form.username, command.username]);
  } else if (command.operation === 'fill' && kind === 'login') {
    if (form.username && command.username) writes.push([form.username, command.username]);
    writes.push([form.login[0], command.value]);
    if (command.totp) writes.push([form.totp, command.totp]);
  }
  if (!writes.length || writes.some(([field, value]) => !field || !value)) return { ok: false, error: 'Select an unambiguous login form.' };
  for (const [index, [field, value]] of writes.entries()) {
    // Input handlers may synchronously replace/retype later destinations.
    if (index && !unchanged()) return changed;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    field.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  }
  return { ok: true };
}
