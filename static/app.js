'use strict';
const $ = (selector, scope = document) => scope.querySelector(selector);
const $$ = (selector, scope = document) => [...scope.querySelectorAll(selector)];
// Back/forward cache must not restore an obsolete signed-in identity after logout.
window.addEventListener('pageshow', event => {
  if (event.persisted && document.body.dataset.userId) location.reload();
});
function formatTimes(scope = document) {
  $$('time[datetime]', scope).forEach(time => {
    const date = new Date(time.dateTime);
    if (Number.isNaN(date.getTime())) return;
    time.textContent = new Intl.DateTimeFormat(undefined, {
      month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit',
    }).format(date);
    time.title = new Intl.DateTimeFormat(undefined, { dateStyle: 'full', timeStyle: 'long' }).format(date);
  });
}
formatTimes();
let toastTimer;
function toast(message) {
  const el = $('#toast');
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4000);
}
function showLabFlags(header) {
  const notice = $('#lab-discoveries');
  if (!notice || !header) return;
  const list = $('.lab-flag-list', notice);
  header.split(',').map(flag => flag.trim()).forEach(flag => {
    if (!/^COMMON\{[a-z0-9_]+\}$/.test(flag)) return;
    if ($$('code', list).some(code => code.textContent === flag)) return;
    const item = document.createElement('li');
    const code = document.createElement('code');
    code.textContent = flag;
    item.append(code);
    list.append(item);
  });
  notice.hidden = !list.children.length;
}
// GraphQL is the only data API. User-supplied text travels as variables, never
// embedded in the query string.
async function gql(query, variables = {}, { announceFlags = true } = {}) {
  const response = await fetch('/api/graphql', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': $('meta[name="csrf-token"]').content },
    body: JSON.stringify({ query, variables }),
  });
  const result = await response.json().catch(() => ({}));
  if (announceFlags) showLabFlags(response.headers.get('X-Lab-Flags'));
  if (response.status === 401) {
    location.assign('/login');
    throw new Error('Your session ended. Sign in again.');
  }
  if (result.errors && result.errors.length) throw new Error(result.errors[0].message);
  if (!response.ok) throw new Error('Couldn’t finish that. Refresh and try again.');
  return result.data || {};
}
// Plain REST, used only for the authentication endpoints (2FA toggle).
async function api(path, method = 'GET', data) {
  const response = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': $('meta[name="csrf-token"]').content },
    ...(data === undefined ? {} : { body: JSON.stringify(data) }),
  });
  const result = await response.json().catch(() => ({}));
  if (response.status === 401) { location.assign('/login'); throw new Error('Your session ended. Sign in again.'); }
  if (!response.ok) throw new Error(result.error || 'Couldn’t finish that. Refresh and try again.');
  return result;
}
function onForm(selector, handler) {
  const form = $(selector);
  form?.addEventListener('submit', async event => {
    event.preventDefault();
    const button = $('button[type="submit"], button', form);
    if (form.getAttribute('aria-busy') === 'true') return;
    form.setAttribute('aria-busy', 'true');
    if (button) button.disabled = true;
    const originalChildren = button && [...button.childNodes];
    if (button && form.dataset.pendingLabel) button.textContent = form.dataset.pendingLabel;
    try { await handler(form, Object.fromEntries(new FormData(form))); }
    catch (error) { toast(error.message); }
    finally {
      form.removeAttribute('aria-busy');
      if (button) {
        button.disabled = false;
        if (form.dataset.pendingLabel) button.replaceChildren(...originalChildren);
      }
    }
  });
}
onForm('#compose-form', async (form, data) => {
  await gql('mutation($body:String!,$visibility:String!){ createPost(body:$body, visibility:$visibility){ id } }',
    { body: data.body, visibility: data.visibility });
  // Non-public posts belong on your own profile, not in the public feed.
  if (data.visibility !== 'public') location.href = '/people/' + document.querySelector('.account small').textContent.slice(1);
  else location.reload();
});
onForm('#settings-form', async (form, data) => {
  const result = await gql(
    'mutation($id:Int!,$name:String!,$bio:String!,$location:String!,$email:String!){ updateUser(id:$id, name:$name, bio:$bio, location:$location, email:$email){ id username name bio location email } }',
    { id: Number(form.dataset.id), name: data.name, bio: data.bio, location: data.location, email: data.email });
  const user = result.updateUser;
  if (!user || !Number.isInteger(user.id)) {
    throw new Error('The server did not identify the updated account. Refresh to verify your changes.');
  }
  if (user.id !== Number(form.dataset.id) || user.id !== Number(document.body.dataset.userId)) {
    toast(`Changes saved to @${user.username} (account #${user.id}), not your signed-in account.`);
    return;
  }
  ['name', 'bio', 'location', 'email'].forEach(key => {
    if (typeof user[key] === 'string') form.elements.namedItem(key).value = user[key];
  });
  $$('[data-current-user-name]').forEach(label => { label.textContent = user.name; });
  const words = user.name.trim().split(/\s+/);
  const initials = Array.from(words[0])[0] + Array.from(words[words.length - 1])[0];
  $$('.account .avatar, .top-avatar .avatar, .settings-avatar .avatar').forEach(avatar => {
    avatar.textContent = initials;
  });
  $('.top-avatar')?.setAttribute('aria-label', `Your profile: ${user.name}`);
  toast(`Changes saved for @${user.username} (account #${user.id}).`);
});
function authorLabel(author) {
  return author.username ? `${author.name} · @${author.username}` : author.name;
}
function bindPostActions(scope = document) {
$$('[data-action]', scope).forEach(button => button.addEventListener('click', async () => {
  button.disabled = true;
  try {
    const result = await gql('mutation($id:Int!,$action:String!){ toggleReaction(postId:$id, action:$action){ active count } }',
      { id: Number(button.dataset.id), action: button.dataset.action });
    const reaction = result.toggleReaction;
    button.classList.toggle('selected', reaction.active);
    button.setAttribute('aria-pressed', String(reaction.active));
    if (button.dataset.action === 'like') $('span', button).textContent = reaction.count;
    else toast(reaction.active ? 'Saved for another day.' : 'Removed from saved posts.');
  } catch (error) { toast(error.message); }
  finally { button.disabled = false; }
}));
function drawComments(panel, comments) {
  const list = $('.comment-list', panel);
  list.replaceChildren();
  if (!comments.length) {
    const p = document.createElement('p'); p.textContent = 'Start the conversation.'; list.append(p);
  }
  comments.forEach(comment => {
    const p = document.createElement('p');
    const name = document.createElement('strong'); name.textContent = authorLabel(comment);
    p.append(name, document.createTextNode(comment.body)); list.append(p);
  });
}
$$('.show-comments', scope).forEach(button => button.addEventListener('click', async () => {
  const panel = $(`[data-comments="${button.dataset.id}"]`);
  if (!panel.hidden) { panel.hidden = true; return; }
  try {
    const result = await gql('query($id:Int!){ comments(postId:$id){ body userId name username } }', { id: Number(button.dataset.id) });
    drawComments(panel, result.comments); panel.hidden = false;
  }
  catch (error) { toast(error.message); }
}));
$$('.comment-form', scope).forEach(form => form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('button', form); button.disabled = true;
  try {
    const result = await gql('mutation($id:Int!,$body:String!){ addComment(postId:$id, body:$body){ body userId name username } }',
      { id: Number(form.dataset.id), body: Object.fromEntries(new FormData(form)).body });
    const comments = result.addComment;
    drawComments(form.parentElement, comments); form.reset();
    const count = $(`.show-comments[data-id="${form.dataset.id}"] > span`);
    count.textContent = `${comments.length} ${comments.length === 1 ? 'comment' : 'comments'}`;
  } catch (error) { toast(error.message); }
  finally { button.disabled = false; }
}));
$$('.delete-post', scope).forEach(button => button.addEventListener('click', async () => {
  if (!confirm('Delete this post? This can’t be undone.')) return;
  button.disabled = true;
  try {
    const result = await gql('mutation($id:Int!){ deletePost(id:$id){ id } }', { id: Number(button.dataset.id) });
    const id = result.deletePost?.id;
    if (!Number.isInteger(id)) throw new Error('The server did not identify the deleted post. Refresh to verify.');
    $(`#post-${id}`)?.remove();
    toast(`Post #${id} deleted.`);
  } catch (error) { toast(error.message); }
  finally { button.disabled = false; }
}));
}
bindPostActions();
let activeConversation;
let conversationRequest = 0;
async function loadConversation(id) {
  const requestId = ++conversationRequest;
  activeConversation = undefined;
  $('#conversation-content').hidden = true;
  $('#conversation-empty').hidden = false;
  const result = await gql('query($id:Int!){ conversation(id:$id){ subject messages { body senderId name username } } }', { id: Number(id) });
  const thread = result.conversation;
  if (requestId !== conversationRequest) return;
  activeConversation = id;
  $('#conversation-empty').hidden = true;
  $('#conversation-content').hidden = false;
  $('#conversation-title').textContent = thread.subject;
  $$('.thread').forEach(button => button.classList.toggle('active', button.dataset.id === String(id)));
  const list = $('#message-list'); list.replaceChildren();
  thread.messages.forEach(message => {
    const bubble = document.createElement('div'); bubble.className = 'message';
    const name = document.createElement('strong'); name.textContent = authorLabel(message);
    const text = document.createElement('p'); text.textContent = message.body;
    bubble.append(name, text); list.append(bubble);
  });
  list.scrollTop = list.scrollHeight;
}
$('.thread-list')?.addEventListener('click', event => {
  const button = event.target.closest('.thread');
  if (button) loadConversation(button.dataset.id).catch(error => toast(error.message));
});
onForm('#message-form', async (form, data) => {
  const id = activeConversation;
  if (id === undefined) return;
  await gql('mutation($id:Int!,$body:String!){ sendMessage(conversationId:$id, body:$body){ id } }', { id: Number(id), body: data.body });
  if (activeConversation === id) {
    form.reset();
    await loadConversation(id);
  }
});
onForm('#search-form', async () => {
  const results = $('#search-results');
  const { users } = await gql('query($q:String!){ users(q:$q){ username name } }', { q: $('#search').value });
  results.replaceChildren();
  users.forEach(user => {
    const link = document.createElement('a'); link.href = '/people/' + encodeURIComponent(user.username);
    link.textContent = `${user.name} · @${user.username}`; results.append(link);
  });
  if (!users.length) { const p = document.createElement('p'); p.textContent = 'No neighbors found. Try another name.'; results.append(p); }
  results.hidden = false;
});
document.addEventListener('click', event => { if (!event.target.closest('.search') && $('#search-results')) $('#search-results').hidden = true; });
document.addEventListener('keydown', event => { if (event.key === 'Escape' && $('#search-results')) $('#search-results').hidden = true; });

$('#start-message')?.addEventListener('click', async event => {
  const button = event.currentTarget; button.disabled = true;
  try {
    const result = await gql('mutation($id:Int!){ startConversation(userId:$id){ id } }', { id: Number(button.dataset.userId) });
    location.assign('/messages?conversation=' + result.startConversation.id);
  } catch (error) { toast(error.message); button.disabled = false; }
});
// Open a conversation linked by ?conversation= on the messages page.
(function openDeepLinkedConversation() {
  if (!$('.thread-list')) return;
  const id = new URLSearchParams(location.search).get('conversation');
  if (id && $(`.thread[data-id="${id}"]`)) loadConversation(id).catch(error => toast(error.message));
})();
$$('.resolve-report').forEach(button => button.addEventListener('click', async () => {
  try { await gql('mutation($id:Int!){ resolveReport(id:$id){ id } }', { id: Number(button.dataset.id) }); location.reload(); }
  catch (error) { toast(error.message); }
}));
onForm('#twofa-form', async form => {
  const enabled = form.dataset.enabled === '1';
  if (enabled) {
    await api('/api/2fa/disable', 'POST', {});
    toast('Two-step verification turned off.');
    location.reload();
    return;
  }
  const result = await api('/api/2fa/enable', 'POST', {});
  form.dataset.enabled = '1';
  $('#twofa-status').textContent = 'Two-step verification is on. Add this secret to your authenticator app:';
  const secret = $('#twofa-secret');
  secret.textContent = result.secret;
  secret.hidden = false;
  toast('Two-step verification turned on.');
});
