import { allHttps, siteGrants, sitePattern } from './sites.js';

export async function siteSettings(chrome) {
  const globalButton = document.getElementById('all-sites-toggle');
  const siteButton = document.getElementById('site-toggle');
  const globalStatus = document.getElementById('all-sites-status');
  const siteStatus = document.getElementById('site-status');
  const autofillButton = document.getElementById('browser-autofill-toggle');
  const autofillStatus = document.getElementById('browser-autofill-status');
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const pattern = tab?.url?.startsWith('https:') ? sitePattern(tab.url) : null;
  if (pattern) document.getElementById('site-host').textContent = new URL(tab.url).hostname;
  else siteStatus.textContent = 'Open an HTTPS website to manage this site.';

  async function updateAutofill() {
    if (!autofillButton || !autofillStatus) return;
    const { permissions = [] } = await chrome.permissions.getAll();
    const hasPrivacy = permissions.includes('privacy');
    const setting = hasPrivacy ? chrome.privacy?.services?.passwordSavingEnabled : null;
    if (setting) {
      const { value, levelOfControl } = await setting.get({});
      if (levelOfControl === 'not_controllable' || levelOfControl === 'controlled_by_other_extensions') {
        autofillButton.dataset.enabled = 'false';
        autofillButton.textContent = 'Disable';
        autofillButton.disabled = true;
        autofillStatus.textContent = 'Managed by policy or another extension.';
        return;
      }
      const active = value === false && levelOfControl === 'controlled_by_this_extension';
      autofillButton.dataset.enabled = String(active);
      autofillButton.textContent = active ? 'Restore' : 'Disable';
      autofillButton.disabled = false;
      autofillStatus.textContent = active
        ? 'Chrome will not offer to save new passwords.'
        : 'Stop Chrome from offering to save passwords.';
      return;
    }
    autofillButton.dataset.enabled = 'false';
    autofillButton.textContent = 'Disable';
    autofillButton.disabled = false;
    autofillStatus.textContent = 'Stop Chrome from offering to save passwords.';
  }

  async function update() {
    const { allSuggestions, sites } = await siteGrants(chrome);
    globalButton.dataset.enabled = String(allSuggestions);
    globalButton.textContent = allSuggestions ? 'Turn off' : 'Enable';
    globalButton.disabled = false;
    globalStatus.textContent = allSuggestions ? 'Enabled on all HTTPS sites.' : 'Allow inline suggestions on all HTTPS sites.';
    await updateAutofill();
    if (!pattern) return;
    const enabled = sites.includes(pattern);
    siteButton.dataset.enabled = String(enabled);
    siteButton.textContent = enabled ? 'Disable' : 'Enable';
    siteButton.disabled = false;
    siteStatus.textContent = allSuggestions
      ? (enabled ? 'Passkeys enabled on this site.' : 'Enable passkeys on this site.')
      : (enabled ? 'Suggestions & passkeys enabled.' : 'Enable suggestions & passkeys.');
  }

  function bind(button, origin, status) {
    button.addEventListener('click', async event => {
      if (!event.isTrusted || button.disabled) return;
      button.disabled = true;
      const permission = { origins: [origin] };
      try {
        // Chrome requires the permission request inside the trusted click.
        const granted = button.dataset.enabled === 'true'
          ? await chrome.permissions.remove(permission) : await chrome.permissions.request(permission);
        await update();
        if (!granted) status.textContent = 'Chrome did not change site access.';
      } catch (error) {
        status.textContent = error.message;
        button.disabled = false;
      }
    });
  }
  bind(globalButton, allHttps, globalStatus);
  if (pattern) bind(siteButton, pattern, siteStatus);
  if (autofillButton && autofillStatus) {
    autofillButton.addEventListener('click', async event => {
      if (!event.isTrusted || autofillButton.disabled) return;
      autofillButton.disabled = true;
      const permission = { permissions: ['privacy'] };
      try {
        if (autofillButton.dataset.enabled === 'true') {
          await chrome.privacy?.services?.passwordSavingEnabled?.clear({});
          await chrome.permissions.remove(permission);
        } else {
          const granted = await chrome.permissions.request(permission);
          if (!granted) {
            await updateAutofill();
            autofillStatus.textContent = 'Chrome did not grant privacy permission.';
            return;
          }
          await chrome.privacy?.services?.passwordSavingEnabled?.set({ value: false });
        }
        await updateAutofill();
      } catch (error) {
        autofillStatus.textContent = error.message;
        autofillButton.disabled = false;
      }
    });
  }
  chrome.permissions.onAdded.addListener(update);
  chrome.permissions.onRemoved.addListener(update);
  await update();
}
