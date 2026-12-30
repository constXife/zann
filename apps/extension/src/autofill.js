import { PageError } from './browser.js';
import { continuation } from './continuation.js';
import { withIdentity } from './identity.js';
import { fillAndRemember, UsageWriteError } from './usage.js';

// For metadata actions the selected row came from a checked directory. A
// new authenticated revision check covers lock, selection and payload edits.
async function usernameAction({ native, revision, kind, page, target, selection, item, identity, assertCurrent }) {
  if (!item.username) throw new PageError('This login has no username.');
  const reply = await native.request({ method: 'login_revision', revision, watch: false });
  if (reply.status !== 'login_revision' || !reply.current) throw new PageError('Login changed. Refresh before continuing.');
  await withIdentity(chrome, identity, navigator.locks, async () => {
    await assertCurrent();
    if (kind === 'copy') {
      try { await navigator.clipboard.writeText(item.username); }
      catch (cause) { throw new PageError('Chrome could not copy the username.', { cause }); }
    } else await page.fields(target, 'username', { ...selection, username: item.username });
  });
}

export async function applyLogin(options) {
  const { native, kind, page, target, selection, item, identity, scope, assertCurrent, exchange } = options;
  if (kind !== 'copy') {
    const context = await page.fields(target, 'context', selection);
    if (context.kind !== kind) throw new PageError('Form changed. Refresh before continuing.');
  }
  await withIdentity(chrome, identity, navigator.locks, assertCurrent);
  if (kind === 'username' || kind === 'copy') {
    await usernameAction(options);
    if (kind === 'copy') return;
  } else {
    if (kind !== 'login' && kind !== 'otp') throw new PageError('Choose a login field first.');
    await fillAndRemember(chrome, identity, navigator.locks, scope, item.item_id, async () => {
      const reply = await native.request({ method: 'fill', context: target.context, item_id: item.item_id,
        gesture: true, include_totp: kind === 'otp' || options.includeTotp === true });
      try {
        if (reply.status !== 'filled') throw new Error('Unexpected fill reply.');
        await assertCurrent();
        if (kind === 'otp') {
          reply.value = '';
          if (!reply.totp) throw new PageError('This login has no verification code.');
          await page.fields(target, 'otp', { ...selection, totp: reply.totp });
        } else {
          await page.fields(target, 'fill', { ...selection, value: reply.value, username: item.username, totp: reply.totp });
        }
      } finally { reply.value = ''; reply.totp = null; }
    });
  }
  try { await continuation(target, identity, scope, item.item_id, exchange); }
  catch (cause) { throw new UsageWriteError('Fields filled. Could not remember the account for the next step.', { cause }); }
}
