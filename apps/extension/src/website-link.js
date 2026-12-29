// Only the toolbar owns this flow. Neither a form nor an injected script
// provides the website, the login choice or confirmation.
import { $, notice, options } from './ui.js';

export class WebsiteLinkError extends Error {}

export function websiteLink({ action, click, current, check, connection, linked }) {
  let review, revision = 0;
  const method = () => $('link-method').querySelector('input:checked')?.value;
  function resetReview() {
    revision++;
    review = null;
    $('link-review').hidden = true;
    options('link-account', []);
    $('link-path').textContent = $('link-origin').textContent = '';
    for (const input of $('link-method').querySelectorAll('input')) input.checked = false;
    $('confirm-link').disabled = true;
  }
  function clear() {
    resetReview();
    $('link-search').reset();
  }
  function update() {
    const account = $('link-account');
    // Show the complete path if the select would truncate the account.
    const path = $('link-path');
    path.textContent = account.value ? account.selectedOptions[0].textContent : '';
    path.hidden = false;
    path.style.width = 'max-content';
    path.hidden = path.offsetWidth <= account.clientWidth - 48;
    path.style.removeProperty('width');
    $('confirm-link').disabled = !(account.value && method());
  }
  $('link-account').addEventListener('change', update);
  $('link-method').addEventListener('change', update);
  $('link-name').addEventListener('input', () => { resetReview(); notice(''); });
  $('link-search').addEventListener('submit', event => {
    event.preventDefault();
    if (!event.isTrusted) return;
    void action(async () => {
      resetReview();
      const search = $('link-name').value.trim();
      if (!search) return notice('Enter a login name or folder.', true);
      const selected = current(), version = revision;
      const channel = await connection();
      await check(selected);
      if (version !== revision) return;
      const reply = await channel.request({ method: 'find_logins', context: selected.context, search, gesture: true });
      if (reply.status !== 'link_choices') throw new Error('Unexpected login search reply.');
      await check(selected);
      if (version !== revision) return;
      if (!reply.choices.length) return notice('No logins found in the selected vault. Try another name.');
      review = { selected, channel };
      options('link-account', [['', 'Select a login…'], ...reply.choices.map(row => [row.ticket, row.path])]);
      $('link-origin').textContent = reply.origin;
      $('link-review').hidden = false;
      notice(reply.more ? 'Showing the first matches. Narrow your search to find more.' : '');
    });
  });
  click('confirm-link', async () => {
    if (!review || !method() || !$('link-account').value) return;
    const { selected, channel } = review;
    const ticket = $('link-account').value, mode = method();
    await check(selected);
    if (review?.selected !== selected) return;
    resetReview();
    if (channel.closed) return notice('Selection expired. Search again to confirm.', true);
    let reply;
    try {
      reply = await channel.request({ method: 'link_website', context: selected.context, ticket, mode, gesture: true });
    } catch (error) {
      if (error.code === 'locked' || error.code === 'unpaired') throw error;
      // A lost acknowledgement is ambiguous. Never replay the write.
      throw new WebsiteLinkError(error.code === 'refused' ? 'Selection expired or changed. Search again to review.' :
        'Link not confirmed. Check the login in Zann before trying again.', { cause: error });
    }
    if (current() !== selected) return;
    if (reply.status !== 'website_linked') throw new Error('Unexpected website link reply.');
    if (reply.outcome === 'already_listed') return notice('Website already listed. Edit its sign-in method in Zann.');
    if (reply.outcome === 'item_too_large') return notice('This login has reached the item size limit. Free up space in the login before linking a website.', true);
    if (reply.outcome !== 'linked') throw new Error('Unexpected website link outcome.');
    clear();
    await linked();
    notice(mode === 'sso' ? 'Linked via SSO. This login will not be filled here.' : 'Website linked. You can fill this login on a sign-in form.');
  });
  return { clear };
}
