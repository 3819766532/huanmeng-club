'use strict';

const SALT = 'huanmeng-club-balance-v1';
const ADMIN_SALT = 'huanmeng-club-admin-recovery-v1';
const EDIT_SALT = 'huanmeng-club-admin-edits-v1';
const ITER = 100000;
const MAX_DATA_BYTES = 25 * 1024 * 1024;
const EDIT_STORAGE_KEY = 'huanmeng_admin_edits_v1';
const EDIT_FIELDS = ['name', 'code_name', 'phone', 'basic', 'likes', 'dislikes', 'note'];
const EDIT_LIMITS = { name: 60, code_name: 60, phone: 30, basic: 1000, likes: 1000, dislikes: 1000, note: 1200 };
const EDIT_MULTILINE = new Set(['basic', 'likes', 'dislikes', 'note']);
const norm = c => (c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const $ = id => document.getElementById(id);
let querySeq = 0;
let adminProfiles = [];
let adminEditKey = null;
let adminEdits = {};
let editingProfileKey = null;
let editLastFocus = null;
let savingEdit = false;
let viewerImages = [];
let viewerIndex = 0;
let viewerLastFocus = null;
let dataCache = null;
let dataCacheAt = 0;
let dataPromise = null;
const guard = { failures: 0, lockedUntil: 0 };
const humanChecks = {};

async function sha(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function deriveKey(secret, admin = false, iterations = ITER) {
  const raw = admin ? secret.trim() : norm(secret);
  const rounds = Math.max(100000, Math.min(2000000, Number(iterations) || ITER));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(raw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: new TextEncoder().encode(admin ? ADMIN_SALT : SALT), iterations: rounds, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

async function deriveEditKey(secret) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret.trim()), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: new TextEncoder().encode(EDIT_SALT), iterations: ITER, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function b64ToBytes(b64) {
  const s = atob(String(b64).replace(/\s/g, ''));
  const arr = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) arr[i] = s.charCodeAt(i);
  return arr;
}

async function decryptData(ciphertext, secret, admin = false, iterations = ITER) {
  const key = await deriveKey(secret, admin, iterations);
  const bytes = b64ToBytes(ciphertext);
  if (bytes.length < 29) throw new Error('decrypt');
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12));
  return JSON.parse(new TextDecoder().decode(plain));
}

async function verifyAdminMetadata(adminData, secret, iterations) {
  if (!adminData || typeof adminData.m !== 'string') throw new Error('decrypt');
  const metadata = await decryptData(adminData.m, secret, true, iterations);
  const rounds = Number(metadata.rounds);
  if (!/^[a-f0-9]{24}$/.test(String(metadata.kid || '')) || rounds < 100000 || rounds > 2000000) {
    throw new Error('decrypt');
  }
  return metadata;
}

function embeddedData() {
  const node = document.getElementById('bootData');
  if (!node) return null;
  try {
    const text = node.textContent.trim();
    if (!text) return null;
    const data = JSON.parse(new TextDecoder().decode(b64ToBytes(text)));
    if (!data || !Array.isArray(data.entries)) return null;
    return data;
  } catch (e) {
    return null;
  }
}

async function loadData() {
  if (dataCache && Date.now() - dataCacheAt < 30000) return dataCache;
  const embedded = embeddedData();
  if (embedded) {
    dataCache = embedded;
    dataCacheAt = Date.now();
    return embedded;
  }
  if (dataPromise) return dataPromise;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  dataPromise = (async () => {
    try {
      const resp = await fetch('./data.json', { cache: 'no-store', signal: controller.signal });
      if (!resp.ok) throw new Error('nodata');
      const length = Number(resp.headers.get('content-length') || 0);
      if (length > MAX_DATA_BYTES) throw new Error('nodata');
      const text = await resp.text();
      if (text.length > MAX_DATA_BYTES) throw new Error('nodata');
      const data = JSON.parse(text);
      if (!data || !Array.isArray(data.entries)) throw new Error('nodata');
      dataCache = data;
      dataCacheAt = Date.now();
      return data;
    } finally {
      clearTimeout(timer);
      dataPromise = null;
    }
  })();
  return dataPromise;
}

function money(n) {
  return Number(n || 0).toLocaleString('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

function showMsg(text) {
  const m = $('msg');
  m.className = 'msg err';
  m.textContent = text;
}

function clearMsg() {
  $('msg').className = 'msg';
}

function showView(id) {
  ['hero', 'result', 'adminView'].forEach(v => $(v).classList.toggle('hide', v !== id));
  window.scrollTo({ top: 0, behavior: 'auto' });
}

function cleanText(value, max, multiline = false) {
  let s = String(value ?? '').replace(/\r\n?/g, '\n');
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  if (!multiline) s = s.replace(/\s+/g, ' ');
  else s = s.replace(/[ \t]+\n/g, '\n');
  return s.trim().slice(0, max);
}

function legacyProfileKey(p) {
  const basis = [p.applied_at || '', p.name || '', p.code_name || '', p.phone || ''].join('\u0001');
  let h = 0x811c9dc5;
  for (let i = 0; i < basis.length; i++) {
    h ^= basis.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return 'p-' + (h >>> 0).toString(16).padStart(8, '0');
}

function profileKey(p) {
  if (p.id) return 'id-' + String(p.id).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64);
  return legacyProfileKey(p);
}

function findProfile(key) {
  return adminProfiles.find(p => p._key === key) || null;
}

function safeImage(im) {
  return im && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(String(im.data || ''));
}

function safeImages(p) {
  return (Array.isArray(p && p.images) ? p.images : []).slice(0, 6).filter(safeImage);
}

function applyAdminEdits(profiles) {
  for (const p of profiles) {
    p._key = profileKey(p);
    const edit = adminEdits[p._key] || (p.id ? adminEdits[legacyProfileKey(p)] : null);
    if (edit) {
      for (const field of EDIT_FIELDS) {
        if (typeof edit[field] === 'string') p[field] = cleanText(edit[field], EDIT_LIMITS[field], EDIT_MULTILINE.has(field));
      }
    }
    if (typeof p.note !== 'string') p.note = p.note ? cleanText(p.note, EDIT_LIMITS.note, true) : '';
  }
}

async function loadAdminEdits() {
  adminEdits = {};
  if (!adminEditKey) return;
  try {
    const raw = localStorage.getItem(EDIT_STORAGE_KEY);
    if (!raw) return;
    const bytes = b64ToBytes(raw);
    if (bytes.length < 29) return;
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, adminEditKey, bytes.slice(12));
    const obj = JSON.parse(new TextDecoder().decode(plain));
    if (!obj || obj.v !== 1 || !obj.edits || typeof obj.edits !== 'object' || Array.isArray(obj.edits)) return;
    const clean = {};
    for (const [key, value] of Object.entries(obj.edits).slice(0, 1000)) {
      if (!/^[A-Za-z0-9_-]{1,72}$/.test(key) || !value || typeof value !== 'object' || Array.isArray(value)) continue;
      const item = {};
      for (const field of EDIT_FIELDS) {
        if (typeof value[field] === 'string') item[field] = cleanText(value[field], EDIT_LIMITS[field], EDIT_MULTILINE.has(field));
      }
      clean[key] = item;
    }
    adminEdits = clean;
  } catch (e) {
    adminEdits = {};
  }
}

async function persistAdminEdits() {
  if (!adminEditKey) return false;
  try {
    const payload = new TextEncoder().encode(JSON.stringify({ v: 1, updated: new Date().toISOString(), edits: adminEdits }));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, adminEditKey, payload);
    const merged = new Uint8Array(iv.length + cipher.byteLength);
    merged.set(iv, 0);
    merged.set(new Uint8Array(cipher), iv.length);
    let binary = '';
    for (let i = 0; i < merged.length; i += 0x8000) binary += String.fromCharCode.apply(null, merged.subarray(i, i + 0x8000));
    localStorage.setItem(EDIT_STORAGE_KEY, btoa(binary));
    return true;
  } catch (e) {
    return false;
  }
}

function hideAdminStatus() {
  clearTimeout(showAdminStatus.timer);
  const el = $('adminStatus');
  el.className = 'admin-status';
  el.textContent = '';
}

function showAdminStatus(text, warn = false) {
  const el = $('adminStatus');
  el.textContent = text;
  el.className = 'admin-status show' + (warn ? ' warn' : '');
  clearTimeout(showAdminStatus.timer);
  showAdminStatus.timer = setTimeout(hideAdminStatus, 5200);
}

function showEditMsg(text) {
  const el = $('profileEditMsg');
  el.textContent = text;
  el.className = 'form-msg show';
}

function clearEditMsg() {
  const el = $('profileEditMsg');
  el.textContent = '';
  el.className = 'form-msg';
}

function anyDialogOpen() {
  return !$('profileModal').classList.contains('hide') || !$('imageViewer').classList.contains('hide');
}

function syncModalState() {
  const open = anyDialogOpen();
  document.body.classList.toggle('modal-open', open);
  const wrap = document.querySelector('.wrap');
  if (wrap && 'inert' in wrap) wrap.inert = open;
}

function openEditModal(p) {
  editingProfileKey = p._key;
  editLastFocus = document.activeElement;
  savingEdit = false;
  $('editName').value = p.name || '';
  $('editCodeName').value = p.code_name || '';
  $('editPhone').value = p.phone || '';
  $('editBasic').value = p.basic || '';
  $('editLikes').value = p.likes || '';
  $('editDislikes').value = p.dislikes || '';
  $('editNote').value = p.note || '';
  clearEditMsg();
  $('profileSave').disabled = false;
  $('profileSave').textContent = '保存修改';
  $('profileModal').classList.remove('hide');
  syncModalState();
  $('editName').focus();
}

function closeProfileModal(restoreFocus = true) {
  editingProfileKey = null;
  savingEdit = false;
  $('profileModal').classList.add('hide');
  clearEditMsg();
  const btn = $('profileSave');
  if (btn) { btn.disabled = false; btn.textContent = '保存修改'; }
  syncModalState();
  if (restoreFocus && editLastFocus && typeof editLastFocus.focus === 'function' && document.contains(editLastFocus)) {
    editLastFocus.focus();
  }
  editLastFocus = null;
}

function updateViewer() {
  const im = viewerImages[viewerIndex];
  if (!im) return;
  $('viewerImg').src = im.data;
  $('viewerImg').alt = `${$('viewerTitle').textContent} 第 ${viewerIndex + 1} 张`;
  $('viewerName').textContent = im.name || '充值图片';
  $('viewerCounter').textContent = `${viewerIndex + 1} / ${viewerImages.length}`;
  $('viewerPrev').disabled = viewerImages.length < 2;
  $('viewerNext').disabled = viewerImages.length < 2;
}

function openImageViewer(p, index) {
  viewerImages = safeImages(p);
  if (!viewerImages.length) return;
  const total = viewerImages.length;
  viewerIndex = ((Number(index) || 0) % total + total) % total;
  viewerLastFocus = document.activeElement;
  $('viewerTitle').textContent = `${p.name || p.code_name || '老板'} · 充值图片`;
  updateViewer();
  $('imageViewer').classList.remove('hide');
  syncModalState();
  $('viewerClose').focus();
}

function closeImageViewer(restoreFocus = true) {
  $('imageViewer').classList.add('hide');
  $('viewerImg').removeAttribute('src');
  $('viewerName').textContent = '—';
  $('viewerCounter').textContent = '0 / 0';
  viewerImages = [];
  viewerIndex = 0;
  syncModalState();
  if (restoreFocus && viewerLastFocus && typeof viewerLastFocus.focus === 'function' && document.contains(viewerLastFocus)) {
    viewerLastFocus.focus();
  }
  viewerLastFocus = null;
}

function stepViewer(delta) {
  if (viewerImages.length < 2) return;
  viewerIndex = (viewerIndex + delta + viewerImages.length) % viewerImages.length;
  updateViewer();
}

async function saveProfileEdit(event) {
  event.preventDefault();
  if (savingEdit) return;
  const p = findProfile(editingProfileKey);
  if (!p) { closeProfileModal(); return; }
  const values = {
    name: cleanText($('editName').value, EDIT_LIMITS.name),
    code_name: cleanText($('editCodeName').value, EDIT_LIMITS.code_name),
    phone: cleanText($('editPhone').value, EDIT_LIMITS.phone),
    basic: cleanText($('editBasic').value, EDIT_LIMITS.basic, true),
    likes: cleanText($('editLikes').value, EDIT_LIMITS.likes, true),
    dislikes: cleanText($('editDislikes').value, EDIT_LIMITS.dislikes, true),
    note: cleanText($('editNote').value, EDIT_LIMITS.note, true)
  };
  if (!values.name && !values.code_name) {
    showEditMsg('姓名和老板代号至少填写一项。');
    $('editName').focus();
    return;
  }
  const changed = EDIT_FIELDS.some(field => String(p[field] || '') !== values[field]);
  if (!changed) {
    closeProfileModal(true);
    showAdminStatus('没有改动。');
    return;
  }
  savingEdit = true;
  const btn = $('profileSave');
  btn.disabled = true;
  btn.textContent = '保存中';
  for (const field of EDIT_FIELDS) p[field] = values[field];
  adminEdits[p._key] = { ...values };
  const persisted = await persistAdminEdits();
  savingEdit = false;
  closeProfileModal(false);
  renderFilteredAdmin();
  const editBtn = document.querySelector(`[data-edit-profile="${p._key}"]`);
  if (editBtn) editBtn.focus();
  else if (document.activeElement && typeof document.activeElement.blur === 'function') document.activeElement.blur();
  if (persisted) showAdminStatus('已保存：身份信息与备注已加密保存在当前浏览器。');
  else showAdminStatus('已在当前页面应用，但当前浏览器无法持久保存，刷新后会丢失。', true);
}

function trapFilled(ids) {
  return ids.some(id => {
    const el = $(id);
    return Boolean(el && el.value.trim());
  });
}

function isBlocked() {
  const remaining = Math.ceil((guard.lockedUntil - Date.now()) / 1000);
  if (remaining <= 0) return false;
  showMsg(`尝试过于频繁，请在 ${remaining} 秒后再试。`);
  return true;
}

function noteFailure() {
  guard.failures += 1;
  const f = guard.failures;
  if (f === 1) guard.lockedUntil = Date.now() + 3000;
  else if (f === 2) guard.lockedUntil = Date.now() + 10000;
  else if (f < 5) guard.lockedUntil = Date.now() + 10000;
  else if (f < 10) guard.lockedUntil = Date.now() + 30000;
  else guard.lockedUntil = Date.now() + 300000;
  resetHumanCheck('boss');
}

function noteSuccess() {
  guard.failures = 0;
  guard.lockedUntil = 0;
}

function paintHuman(kind, value) {
  const state = humanChecks[kind];
  if (!state) return;
  state.progress = Math.max(0, Math.min(100, value));
  const travel = Math.max(1, state.track.clientWidth - 50);
  state.fill.style.width = state.progress + '%';
  state.handle.style.transform = `translateX(${state.progress / 100 * travel}px)`;
  state.handle.setAttribute('aria-valuenow', String(Math.round(state.progress)));
  state.placeholder.style.opacity = state.progress > 22 && !state.verified ? '0' : '1';
}

function resetHumanCheck(kind) {
  const state = humanChecks[kind];
  if (!state) return;
  state.verified = false;
  state.verifiedAt = 0;
  state.dragging = false;
  state.track.classList.remove('verified');
  state.stateText.textContent = '待检测';
  state.handle.textContent = '›';
  state.placeholder.textContent = '按住滑块，拖动到最右侧';
  paintHuman(kind, 0);
}

function passHumanCheck(kind) {
  const state = humanChecks[kind];
  state.verified = true;
  state.verifiedAt = Date.now();
  state.dragging = false;
  state.track.classList.add('verified');
  state.stateText.textContent = '检测通过';
  state.handle.textContent = '✓';
  state.placeholder.textContent = '验证有效 2 分钟';
  paintHuman(kind, 100);
}

function requireHuman(kind) {
  const state = humanChecks[kind];
  if (state && state.verified && Date.now() - state.verifiedAt <= 120000) return true;
  const expired = Boolean(state && state.verified);
  resetHumanCheck(kind);
  showMsg(expired ? '人机检测已过期，请重新拖动滑块。' : '请先完成滑块人机检测，再尝试登录。');
  return false;
}

function setupHumanCheck(kind) {
  const prefix = kind === 'admin' ? 'admin' : 'boss';
  const state = {
    track: $(prefix + 'HumanTrack'),
    fill: $(prefix + 'HumanFill'),
    handle: $(prefix + 'HumanHandle'),
    stateText: $(prefix + 'HumanState'),
    placeholder: $(prefix + 'HumanPlaceholder'),
    verified: false,
    verifiedAt: 0,
    dragging: false,
    pointerId: null,
    startedAt: 0,
    moves: 0,
    progress: 0
  };
  humanChecks[kind] = state;

  function move(event) {
    if (!state.dragging || event.pointerId !== state.pointerId || !event.isTrusted) return;
    const rect = state.track.getBoundingClientRect();
    const travel = Math.max(1, rect.width - 50);
    const next = (event.clientX - rect.left - 25) / travel * 100;
    if (Math.abs(next - state.progress) > 0.5) state.moves += 1;
    paintHuman(kind, next);
  }

  state.handle.addEventListener('pointerdown', event => {
    if (!event.isTrusted || state.verified || event.button !== 0) return;
    state.dragging = true;
    state.pointerId = event.pointerId;
    state.startedAt = Date.now();
    state.moves = 0;
    state.handle.setPointerCapture(event.pointerId);
    event.preventDefault();
  });
  state.handle.addEventListener('pointermove', move);
  state.handle.addEventListener('pointerup', event => {
    if (!state.dragging || event.pointerId !== state.pointerId || !event.isTrusted) return;
    move(event);
    const elapsed = Date.now() - state.startedAt;
    const completed = state.progress >= 98 && elapsed >= 350 && state.moves >= 4;
    state.dragging = false;
    if (state.handle.hasPointerCapture(event.pointerId)) state.handle.releasePointerCapture(event.pointerId);
    if (completed) {
      passHumanCheck(kind);
      clearMsg();
    } else {
      resetHumanCheck(kind);
      state.stateText.textContent = '请重试';
      showMsg('请按住滑块，完整地拖动到最右侧。');
    }
  });
  state.handle.addEventListener('pointercancel', () => resetHumanCheck(kind));
  state.handle.addEventListener('keydown', event => {
    if (!event.isTrusted || state.verified) return;
    let next = state.progress;
    if (event.key === 'ArrowRight') next += 10;
    else if (event.key === 'ArrowLeft') next -= 10;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = 100;
    else return;
    event.preventDefault();
    paintHuman(kind, next);
    if (next >= 100) {
      passHumanCheck(kind);
      clearMsg();
    } else {
      state.stateText.textContent = '继续操作';
    }
  });
  paintHuman(kind, 0);
}

function invalidSecret() {
  showMsg('密钥不正确，或账户尚未开通。请向俱乐部核对。');
}

async function lookup(code, silent) {
  const c = (code || '').trim();
  if (!c) {
    if (!silent) showMsg('请先输入密钥');
    return;
  }
  if (c.length > 128) {
    invalidSecret();
    return;
  }
  if (isBlocked()) return;
  if (trapFilled(['contactUrl', 'secondaryCheck'])) {
    noteFailure();
    invalidSecret();
    return;
  }
  if (!requireHuman('boss')) return;
  const seq = ++querySeq;
  const btn = $('go');
  btn.disabled = true;
  btn.textContent = '正在私密解密';
  let data;
  try {
    data = await loadData();
    const id = (await sha(norm(c))).slice(0, 20);
    const item = data.entries.slice(0, 10000).find(e => e && e.id === id && typeof e.d === 'string');
    if (item) {
      try {
        const payload = await decryptData(item.d, c);
        if (seq !== querySeq) return;
        noteSuccess();
        render(payload, data.updated);
        clearMsg();
        return;
      } catch (e) {
        // 继续尝试管理员密钥，避免在入口区分老板与管理员身份
      }
    }
    if (!data.admin || typeof data.admin.d !== 'string') throw new Error('decrypt');
    const iterations = Number(data.admin.iterations) || ITER;
    await verifyAdminMetadata(data.admin, c, iterations);
    const adminPayload = await decryptData(data.admin.d, c, true, iterations);
    if (seq !== querySeq) return;
    const profiles = Array.isArray(adminPayload.profiles) ? adminPayload.profiles.slice(0, 500) : [];
    adminEditKey = await deriveEditKey(c).catch(() => null);
    await loadAdminEdits();
    adminProfiles = profiles;
    applyAdminEdits(adminProfiles);
    noteSuccess();
    renderAdmin(data.updated);
    clearMsg();
  } catch (e) {
    if (seq === querySeq) {
      noteFailure();
      if (e instanceof TypeError || String(e && e.message) === 'nodata' || String(e && e.name) === 'AbortError') {
        showMsg('数据暂时无法加载，请稍后再试。');
      } else {
        invalidSecret();
      }
    }
  } finally {
    if (seq === querySeq) {
      btn.disabled = false;
      btn.textContent = '开启我的账户';
    }
  }
}

function render(p, updated) {
  showView('result');
  $('who').textContent = p.name || '—';
  $('balance').textContent = money(p.balance);
  $('charge').textContent = '¥' + money(p.charge);
  $('spend').textContent = '¥' + money(p.spend);
  $('updated').textContent = updated || '—';
  const box = $('records');
  const recs = Array.isArray(p.records) ? p.records.slice(0, 50) : [];
  box.scrollLeft = 0;
  if (!recs.length) {
    box.innerHTML = '<div class="empty">暂无流水记录<br>充值后由俱乐部录入系统即可显示</div>';
    $('sliderActions').classList.add('hide');
    $('slideProgress').style.width = '0';
    return;
  }
  $('sliderActions').classList.remove('hide');
  box.innerHTML = recs.map((r, i) => {
    const charge = Number(r.charge || 0);
    const spend = Number(r.spend || 0);
    let amount = '<div class="a">—</div>';
    if (charge > 0) amount = '<div class="a plus">+' + money(charge) + '</div>';
    else if (spend > 0) amount = '<div class="a minus">-' + money(spend) + '</div>';
    const bal = r.balance == null ? '' : '<div class="b">余额<br>¥' + money(r.balance) + '</div>';
    return `<article class="rec"><div class="rec-top"><span class="rec-index">RECORD ${String(i + 1).padStart(2, '0')}</span><span class="d">${escapeHtml(r.date || '')}</span></div><div class="n">${escapeHtml(r.note || '充卡记录')}</div><div class="rec-bottom">${amount}${bal}</div></article>`;
  }).join('');
  requestAnimationFrame(updateSlider);
}

function updateSlider() {
  const box = $('records');
  const cards = box.querySelectorAll('.rec');
  const n = cards.length;
  if (!n) return;
  const max = Math.max(1, box.scrollWidth - box.clientWidth);
  const ratio = Math.min(1, Math.max(0, box.scrollLeft / max));
  $('slideProgress').style.width = (100 / n + ratio * (100 - 100 / n)) + '%';
  const current = Math.round(ratio * (n - 1)) + 1;
  $('slideCount').textContent = String(current).padStart(2, '0') + ' / ' + String(n).padStart(2, '0');
  $('prev').disabled = box.scrollLeft <= 2;
  $('next').disabled = box.scrollLeft >= max - 2;
}

function slide(dir) {
  const box = $('records');
  const card = box.querySelector('.rec');
  if (!card) return;
  box.scrollBy({
    left: dir * (card.getBoundingClientRect().width + 14),
    behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'
  });
}

function profileCard(p) {
  const images = safeImages(p);
  const phoneText = String(p.phone || '').slice(0, 30);
  const phone = phoneText ? `<a href="tel:${escapeHtml(phoneText)}">${escapeHtml(phoneText)}</a>` : '<span>未填写电话</span>';
  const field = (k, v) => `<div class="profile-field"><div class="k">${k}</div><div class="v">${escapeHtml(v || '未填写')}</div></div>`;
  const note = String(p.note || '').trim();
  const modified = Boolean(adminEdits[p._key]);
  const recordCount = Array.isArray(p.records) ? Math.min(p.records.length, 50) : 0;
  const thumbs = images.map((im, i) => `<button type="button" class="gallery-thumb" data-profile-key="${escapeHtml(p._key)}" data-gallery-index="${i}" aria-label="查看第 ${i + 1} 张老板充值图片"><img src="${escapeHtml(im.data)}" alt="" loading="lazy"></button>`).join('');
  const gallery = `<div class="profile-gallery"><div class="k">老板充值图片 · ${images.length ? images.length + ' 张' : '暂无'}</div>${images.length ? `<div class="gallery-grid">${thumbs}</div>` : '<div class="gallery-empty">暂未上传充值图片</div>'}</div>`;
  return `<article class="profile" data-profile-key="${escapeHtml(p._key)}"><div class="profile-body"><div class="profile-title"><h2>${escapeHtml(p.name || p.code_name || '未命名老板')}${modified ? '<span class="profile-badge">已修改</span>' : ''}</h2>${phone}</div><div class="profile-balance">¥${money(p.balance)}</div>${field('老板代号', p.code_name)}${field('基本信息', p.basic)}${field('喜点', p.likes)}${field('雷点', p.dislikes)}<div class="profile-note"><div class="k">管理员备注</div><div class="v${note ? '' : ' empty-note'}">${note ? escapeHtml(note) : '暂无备注'}</div></div>${gallery}<div class="profile-actions"><button type="button" class="admin-btn" data-edit-profile="${escapeHtml(p._key)}">编辑身份信息与备注</button></div><div class="profile-meta">申请：${escapeHtml(p.applied_at || '—')}<br>审核：${escapeHtml(p.approved_at || '—')}<br>图片 ${images.length} 张 · 流水 ${recordCount} 条</div></div></article>`;
}

function renderAdminList(list) {
  $('adminList').innerHTML = list.length ? list.map(profileCard).join('') : '<div class="admin-empty">没有匹配的老板资料</div>';
}

function renderFilteredAdmin() {
  const q = $('adminSearch').value.trim().toLowerCase();
  if (!q) { renderAdminList(adminProfiles); return; }
  renderAdminList(adminProfiles.filter(p => [p.name, p.code_name, p.phone, p.note].join(' ').toLowerCase().includes(q)));
}

function renderAdmin(updated) {
  showView('adminView');
  $('adminCount').textContent = String(adminProfiles.length);
  $('adminCharge').textContent = '¥' + money(adminProfiles.reduce((s, p) => s + Number(p.charge || 0), 0));
  $('adminSpend').textContent = '¥' + money(adminProfiles.reduce((s, p) => s + Number(p.spend || 0), 0));
  $('adminUpdated').textContent = updated || '—';
  $('adminSearch').value = '';
  hideAdminStatus();
  renderFilteredAdmin();
}

function clearSession() {
  closeImageViewer(false);
  closeProfileModal(false);
  querySeq++;
  adminProfiles = [];
  adminEdits = {};
  adminEditKey = null;
  $('code').value = '';
  $('adminSearch').value = '';
  $('adminList').innerHTML = '';
  clearMsg();
  hideAdminStatus();
  $('adminUpdated').textContent = '—';
  $('adminCount').textContent = '0';
  $('adminCharge').textContent = '¥0.00';
  $('adminSpend').textContent = '¥0.00';
  $('go').disabled = false;
  $('go').textContent = '开启我的账户';
  resetHumanCheck('boss');
}

setupHumanCheck('boss');

$('go').addEventListener('click', () => lookup($('code').value));
$('code').addEventListener('keydown', e => { if (e.key === 'Enter') lookup($('code').value); });
$('again').addEventListener('click', () => {
  querySeq++;
  $('code').value = '';
  clearMsg();
  $('go').disabled = false;
  $('go').textContent = '开启我的账户';
  resetHumanCheck('boss');
  showView('hero');
});
$('records').addEventListener('scroll', () => requestAnimationFrame(updateSlider), { passive: true });
$('prev').addEventListener('click', () => slide(-1));
$('next').addEventListener('click', () => slide(1));
window.addEventListener('resize', updateSlider);
$('adminExit').addEventListener('click', () => { clearSession(); showView('hero'); });
$('adminSearch').addEventListener('input', renderFilteredAdmin);
$('adminList').addEventListener('click', event => {
  const editBtn = event.target.closest('[data-edit-profile]');
  if (editBtn) {
    const p = findProfile(editBtn.getAttribute('data-edit-profile'));
    if (p) openEditModal(p);
    return;
  }
  const thumb = event.target.closest('[data-gallery-index]');
  if (thumb) {
    const p = findProfile(thumb.getAttribute('data-profile-key'));
    if (p) openImageViewer(p, Number(thumb.getAttribute('data-gallery-index')) || 0);
  }
});
$('profileClose').addEventListener('click', () => closeProfileModal());
$('profileCancel').addEventListener('click', () => closeProfileModal());
$('profileForm').addEventListener('submit', saveProfileEdit);
$('profileModal').addEventListener('click', event => { if (event.target === $('profileModal')) closeProfileModal(); });
$('viewerClose').addEventListener('click', () => closeImageViewer());
$('viewerPrev').addEventListener('click', () => stepViewer(-1));
$('viewerNext').addEventListener('click', () => stepViewer(1));
$('imageViewer').addEventListener('click', event => { if (event.target === $('imageViewer')) closeImageViewer(); });
document.addEventListener('keydown', event => {
  const viewerOpen = !$('imageViewer').classList.contains('hide');
  const profileOpen = !$('profileModal').classList.contains('hide');
  if (!viewerOpen && !profileOpen) return;
  if (event.key === 'Escape') {
    event.preventDefault();
    if (viewerOpen) closeImageViewer();
    else closeProfileModal();
  } else if (viewerOpen && event.key === 'ArrowLeft') {
    event.preventDefault();
    stepViewer(-1);
  } else if (viewerOpen && event.key === 'ArrowRight') {
    event.preventDefault();
    stepViewer(1);
  }
});

(function init() {
  const k = new URLSearchParams(location.search).get('k');
  if (k) {
    $('code').value = k.slice(0, 128);
    lookup(k, true);
  }
})();
