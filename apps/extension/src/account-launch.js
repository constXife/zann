export async function showPendingAccount(chrome, native, section, label, button) {
  section.hidden = true;
  button.onclick = null;
  const reply = await native.request({ method: 'account_ceremony_status' });
  if (reply.status !== 'account_ceremony_pending') throw new Error('Unexpected account status.');
  if (!reply.prompt) return;
  label.textContent = `Continue the request from Zann for ${reply.prompt.options.rp_name}.`;
  section.hidden = false;
  button.disabled = false;
  button.onclick = event => {
    if (!event.isTrusted) return;
    button.disabled = true;
    void chrome.runtime.sendMessage({ type: 'zann-account-open' }).then(reply => {
      if (!reply?.accepted) { label.textContent = 'Could not open confirmation. Reopen the toolbar to try again.'; button.disabled = false; }
      else window.close();
    });
  };
}
