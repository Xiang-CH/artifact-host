'use strict';
const element = id => document.getElementById(id);
let offset = 0;
let files = [];
let category = 'active';
let listGeneration = 0;
const theme = element('theme');
try { theme.value = localStorage.getItem('artifact-theme') || 'system'; } catch (_) {}
function applyTheme() {
  document.documentElement.dataset.theme = theme.value === 'system' ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : theme.value;
}
applyTheme();
theme.addEventListener('change', () => { applyTheme(); try { localStorage.setItem('artifact-theme', theme.value); } catch (_) {} });
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);
async function api(method, path, body) {
  const response = await fetch(path, {method, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    headers: {'X-Artifact-UI':'1', ...(body === undefined ? {} : {'Content-Type':'application/json'}), ...(element('key').value ? {Authorization: 'Bearer ' + element('key').value} : {})}});
  if (!response.ok) throw new Error(response.status === 401 ? '凭证无效或已撤销，请检查 Owner token。' : '操作失败：HTTP ' + response.status);
  return response.status === 204 ? null : response.json();
}
function action(label, fn) {
  const button = document.createElement('button'); button.textContent = label;
  button.addEventListener('click', () => run(fn)); return button;
}
async function run(fn) {
  try { element('status').textContent = ''; await fn(); }
  catch (error) { element('status').textContent = error.message; }
}
function text(tag, value, className) {
  const node = document.createElement(tag); node.textContent = value;
  if (className) node.className = className;
  return node;
}
function state(file) { return file.revoked ? 'revoked' : file.expires && file.expires <= Date.now()/1000 ? 'expired' : 'active'; }
function render() {
  const query = element('search').value.trim().toLowerCase();
  const filter = element('filter').value;
  const visible = files.filter(file => (filter === 'all' || state(file) === filter) &&
    [file.entry,file.short_slug,file.slug].some(value => (value || '').toLowerCase().includes(query)));
  element('artifacts').replaceChildren();
  element('count').textContent = visible.length + ' 项';
  element('empty').hidden = visible.length > 0;
  element('empty').textContent = '没有符合条件的内容。';
  for (const file of visible) {
    const row = document.createElement('p'); row.className = 'file-row';
    const kind = (file.entry.split('.').pop() || 'FILE').toUpperCase();
    const info = document.createElement('span'); info.className = 'file-info';
    info.append(text('span',kind.slice(0,4),'file-icon'));
    const name = document.createElement('span'); name.className = 'file-text';
    name.append(text('span',file.short_slug || file.entry,'file-name'));
    name.append(text('span',file.short_slug ? '/' + file.short_slug + '/' : file.entry,'file-path'));
    info.append(name);row.append(info,text('span',kind,'muted'));
    row.append(text('span',file.size >= 1048576 ? (file.size/1048576).toFixed(1)+' MB' : Math.ceil(file.size/1024)+' KB','muted'));
    const status = state(file);
    row.append(text('span',{active:file.password_protected ? '密码保护' : '公开',revoked:'已撤销',expired:'已到期'}[status],'state-'+status));
    const controls = document.createElement('span'); controls.className = 'row-actions';
    if (status === 'active') {
      const link = document.createElement('a'); link.textContent = '查看'; link.href = file.url;
      link.target = '_blank'; link.rel = 'noopener noreferrer';controls.append(link);
      controls.append(action('权限', () => openReadAccess(file)));
    }
    const remove = action(file.revoked ? '清理文件' : '撤销', async () => {
      if (window.confirm('撤销这个分享链接并删除文件？已下载的副本无法收回。')) {
        await api('DELETE', '/api/artifacts/' + encodeURIComponent(file.id)); await load();
      }
    });
    remove.disabled = !!file.revoked && file.size === 0;
    controls.append(remove);row.append(controls);element('artifacts').append(row);
  }
}
async function load() {
  const generation = ++listGeneration;
  const artifacts = await api('GET', '/api/artifacts?category=' + category + '&offset=' + offset);
  const tokens = await api('GET', '/api/tokens');
  if (generation !== listGeneration) return;
  files = artifacts;render();element('tokens').replaceChildren();
  element('connection').textContent = '已登录 · Owner';
  element('login-panel').classList.add('connected');
  element('previous').disabled = offset === 0;
  element('next').disabled = artifacts.length < 100;
  element('page-label').textContent = '第 ' + (Math.floor(offset/100)+1) + ' 页 · 当前页 ' + artifacts.length + ' 项';
  for (const token of tokens) {
    const row = document.createElement('p'); row.className = 'token-row';
    const info = text('span', '', 'token-info');
    info.append(text('strong', token.name || '未命名'), text('span', token.id + (token.owner ? ' · Owner' : ' · Agent'), 'token-id'));
    const actions = text('span', '', 'token-actions');
    const rename = action('编辑名称', () => openTokenEditor(token));
    rename.className = 'token-rename';
    actions.append(rename);
    if (!token.owner) {
      const revoke = action('撤销凭证', async () => {
        if (window.confirm('撤销此 Agent token？它将无法继续上传或管理文件。')) {
          await api('DELETE', '/api/tokens/' + encodeURIComponent(token.id)); await load();
        }
      });
      revoke.className = 'token-revoke';
      actions.append(revoke);
    }
    row.append(info, actions);
    element('tokens').append(row);
  }
}
element('load').addEventListener('click', () => run(async () => { await api('POST','/api/session'); element('key').value=''; await load(); }));
element('refresh').addEventListener('click', () => run(load));
element('search').addEventListener('input',render);
element('filter').addEventListener('change', () => run(async () => { category = element('filter').value === 'active' ? 'active' : 'archive'; offset=0; await load(); }));
function chooseCategory(value) { category=value;offset=0;element('filter').value=value==='active'?'active':'all';element('files-nav').classList.toggle('active',value==='active');element('archive-nav').classList.toggle('active',value==='archive');return load(); }
element('files-nav').addEventListener('click', () => run(() => chooseCategory('active')));
element('archive-nav').addEventListener('click', () => run(() => chooseCategory('archive')));
const tokenEditor = element('token-editor');
const tokenName = element('token-name');
const tokenSave = element('token-save');
const tokenCancel = element('token-cancel');
const tokenError = element('token-error');
let editingToken;
function openTokenEditor(token) {
  editingToken = token;
  element('token-editor-title').textContent = token ? '编辑凭证名称' : '创建 Agent token';
  element('token-editor-id').textContent = token ? token.id : '';
  tokenName.value = token?.name || '';
  tokenSave.textContent = token ? '保存' : '创建';
  tokenError.textContent = '';
  tokenEditor.showModal();
}
element('new-token').addEventListener('click', () => openTokenEditor());
tokenCancel.addEventListener('click', () => tokenEditor.close());
tokenEditor.addEventListener('cancel', event => {
  if (tokenSave.disabled) event.preventDefault();
});
element('token-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (tokenSave.disabled) return;
  const name = tokenName.value.trim();
  if ([...name].length > 80) {
    tokenError.textContent = '凭证名称最多 80 个字符。';
    return;
  }
  tokenError.textContent = '';
  tokenSave.disabled = tokenCancel.disabled = tokenName.disabled = true;
  let status;
  try {
    if (editingToken) {
      await api('PATCH', '/api/tokens/' + encodeURIComponent(editingToken.id), {name});
      status = '已保存凭证名称。';
    } else {
      const token = await api('POST', '/api/tokens', {name});
      status = '请立即保存，token 仅显示一次：' + token.token;
    }
    tokenEditor.close();
  } catch (error) {
    tokenError.textContent = error.message;
    return;
  } finally {
    tokenSave.disabled = tokenCancel.disabled = tokenName.disabled = false;
  }
  element('status').textContent = status;
  try { await load(); }
  catch (_) {
    if (element('status').textContent === status) {
      element('status').append(' 列表刷新失败，请手动刷新。');
    }
  }
});
element('forget').addEventListener('click', () => run(async () => {
  await api('DELETE','/api/session');
  listGeneration++;
  element('login-panel').classList.remove('connected');
  element('key').value = ''; files = [];element('artifacts').replaceChildren();
  element('tokens').replaceChildren();element('status').textContent = '';offset = 0;
  element('connection').textContent = '尚未连接';element('count').textContent = '—';
  element('empty').textContent = '连接后，在这里查看你的文件和分享链接。';element('empty').hidden = false;
}));
element('previous').addEventListener('click', () => run(async () => { offset = Math.max(0, offset - 100); await load(); }));
element('next').addEventListener('click', () => run(async () => { offset += 100; await load(); }));

(async () => { try { await api('GET','/api/identity'); await load(); } catch (_) { /* First visit needs login. */ } })();

let accessFile;
let accessGeneration = 0;
function openReadAccess(file) {
  accessGeneration++;
  accessFile = file;
  element('access-save').disabled = false;
  element('access-name').textContent = file.short_slug || file.entry;
  element('read-private').checked = !!file.password_protected;
  element('read-password').value = '';
  element('access-error').textContent = '';
  updateReadInput();element('read-access').showModal();
}
function updateReadInput() {
  element('read-password').disabled = !element('read-private').checked;
  element('read-password').required = element('read-private').checked;
}
element('read-private').addEventListener('change', updateReadInput);
function closeReadAccess() {
  accessGeneration++;
  element('read-access').close();
  element('read-password').value='';
  element('access-save').disabled=false;
}
element('access-cancel').addEventListener('click', closeReadAccess);
element('read-access').addEventListener('cancel', event => {event.preventDefault();closeReadAccess();});
element('read-access').addEventListener('close', () => {
  // A queued close event for A may arrive after B has already been opened.
  if (!element('read-access').open) {
    accessGeneration++;
    element('read-password').value='';
    element('access-save').disabled=false;
  }
});
element('read-access-form').addEventListener('submit', async event => {
  event.preventDefault();const submit = event.submitter || element('access-save');submit.disabled=true;
  const generation = accessGeneration;
  const fileId = accessFile.id;
  try {
    await api('POST','/api/artifacts/'+encodeURIComponent(fileId)+'/access', {password:element('read-private').checked ? element('read-password').value : ''});
    await load();
    if (generation === accessGeneration) closeReadAccess();
  } catch (error) {
    if (generation === accessGeneration) element('access-error').textContent=error.message;
  } finally {
    if (generation === accessGeneration) {element('read-password').value='';submit.disabled=false;}
  }
});
