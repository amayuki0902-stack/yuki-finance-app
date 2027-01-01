(() => {
  'use strict';

  const ENC_DATA_URL = './finance-data.enc.json';

  const state = {
    data: null,
    activeTab: 'overview',
    selectedMonthKey: null,
    selectedDay: null,
    expandedCategories: new Set(),
    expandedBills: new Set(),
    billFilter: 'all',
    unlocked: false,
    encPackage: null,
    unlockError: '',
    // In-memory only after unlock; never written to localStorage / disk
    unlockPassword: null,
    refreshInFlight: false
  };

  const els = {
    title: document.getElementById('app-title'),
    subtitle: document.getElementById('app-subtitle'),
    networkBadge: document.getElementById('network-badge'),
    monthSwitcher: document.getElementById('month-switcher'),
    main: document.getElementById('app-main'),
    tabButtons: Array.from(document.querySelectorAll('.tab-btn'))
  };

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatHKD(amount) {
    if (typeof amount !== 'number' || !Number.isFinite(amount)) {
      return '—';
    }
    const absVal = Math.abs(amount);
    const formatted = new Intl.NumberFormat('zh-HK', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    }).format(absVal);
    return amount < 0 ? `-$${formatted}` : `$${formatted}`;
  }

  function formatCompactHKD(amount) {
    if (typeof amount !== 'number' || !Number.isFinite(amount) || amount === 0) {
      return '';
    }
    if (amount >= 1000) {
      return `$${(amount / 1000).toFixed(1).replace(/\.0$/, '')}k`;
    }
    return Number.isInteger(amount) ? `$${amount}` : `$${amount.toFixed(0)}`;
  }

  function formatDateZh(dateStr) {
    const parts = String(dateStr || '').split('-');
    if (parts.length !== 3) return dateStr || '';
    return `${Number(parts[0])}年${Number(parts[1])}月${Number(parts[2])}日`;
  }


  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveAesKey(password, saltBytes, iterations) {
    const enc = new TextEncoder();
    const material = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations,
        hash: 'SHA-256'
      },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  }

  async function decryptFinancePackageV1(password, pkg) {
    const iterations = Number(pkg.iterations) || 600000;
    const salt = b64ToBytes(pkg.salt);
    const iv = b64ToBytes(pkg.iv);
    const cipher = b64ToBytes(pkg.ciphertext);
    const key = await deriveAesKey(password, salt, iterations);
    let plainBuf;
    try {
      plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    } catch (e) {
      const err = new Error('BAD_PASSWORD');
      err.code = 'BAD_PASSWORD';
      throw err;
    }
    const text = new TextDecoder('utf-8').decode(plainBuf);
    return JSON.parse(text);
  }

  async function decryptFinancePackageV2(password, pkg) {
    if (!pkg.salt || !pkg.wrappedDek || !pkg.data) {
      const err = new Error('PENDING');
      err.code = 'PENDING';
      throw err;
    }
    const wrapIv = pkg.wrappedDek.iv;
    const wrapCipher = pkg.wrappedDek.ciphertext;
    const dataIv = pkg.data.iv;
    const dataCipher = pkg.data.ciphertext;
    if (!wrapIv || !wrapCipher || !dataIv || !dataCipher) {
      const err = new Error('PENDING');
      err.code = 'PENDING';
      throw err;
    }
    const iterations = Number(pkg.iterations) || 600000;
    const salt = b64ToBytes(pkg.salt);
    const kek = await deriveAesKey(password, salt, iterations);
    let dekBuf;
    try {
      dekBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(wrapIv) },
        kek,
        b64ToBytes(wrapCipher)
      );
    } catch (e) {
      const err = new Error('BAD_PASSWORD');
      err.code = 'BAD_PASSWORD';
      throw err;
    }
    const dekKey = await crypto.subtle.importKey(
      'raw',
      dekBuf,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    let plainBuf;
    try {
      plainBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(dataIv) },
        dekKey,
        b64ToBytes(dataCipher)
      );
    } catch (e) {
      const err = new Error('BAD_PASSWORD');
      err.code = 'BAD_PASSWORD';
      throw err;
    }
    const text = new TextDecoder('utf-8').decode(plainBuf);
    return JSON.parse(text);
  }

  async function decryptFinancePackage(password, pkg) {
    if (!pkg || pkg.status === 'pending_encryption') {
      const err = new Error('PENDING');
      err.code = 'PENDING';
      throw err;
    }
    const version = Number(pkg.version) || 1;
    if (version >= 2) {
      return decryptFinancePackageV2(password, pkg);
    }
    if (!pkg.ciphertext || !pkg.salt || !pkg.iv) {
      const err = new Error('PENDING');
      err.code = 'PENDING';
      throw err;
    }
    return decryptFinancePackageV1(password, pkg);
  }

  function packageFingerprint(pkg) {
    if (!pkg) return '';
    if (Number(pkg.version) >= 2 && pkg.data) {
      return `v2:${pkg.salt || ''}:${pkg.data.iv || ''}:${String(pkg.data.ciphertext || '').slice(0, 64)}`;
    }
    return `v1:${pkg.salt || ''}:${pkg.iv || ''}:${String(pkg.ciphertext || '').slice(0, 64)}`;
  }

  async function refreshEncryptedData({ quiet = true } = {}) {
    if (!state.unlocked || !state.unlockPassword || state.refreshInFlight) return false;
    state.refreshInFlight = true;
    try {
      const url = `${ENC_DATA_URL}?t=${Date.now()}`;
      const response = await fetch(url, { cache: 'no-store' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const pkg = await response.json();
      if (packageFingerprint(pkg) === packageFingerprint(state.encPackage) && state.data) {
        return false;
      }
      const data = await decryptFinancePackage(state.unlockPassword, pkg);
      state.encPackage = pkg;
      state.data = data;
      const monthKeys = getMonthKeys();
      if (!monthKeys.includes(state.selectedMonthKey)) {
        const openingKey = pickOpeningMonthKey(monthKeys);
        state.selectedMonthKey = openingKey;
        state.selectedDay = state.data.months[openingKey]?.defaultDay || `${openingKey}-01`;
      } else if (state.selectedMonthKey) {
        const month = state.data.months[state.selectedMonthKey];
        if (month && state.selectedDay && !String(state.selectedDay).startsWith(state.selectedMonthKey)) {
          state.selectedDay = month.defaultDay || `${state.selectedMonthKey}-01`;
        }
      }
      render();
      return true;
    } catch (err) {
      if (!quiet) {
        // Keep current unlocked view; wrong/corrupt refresh should not lock out mid-session
        console.warn('finance data refresh skipped');
      }
      return false;
    } finally {
      state.refreshInFlight = false;
    }
  }

  function renderUnlockScreen() {
    document.body.classList.add('is-locked');
    document.body.classList.remove('is-unlocked');
    els.subtitle.textContent = '請輸入開鎖密碼';
    els.monthSwitcher.innerHTML = '';
    const pending = state.encPackage && state.encPackage.status === 'pending_encryption';
    const err = state.unlockError
      ? `<p class="unlock-error" role="alert">${escapeHtml(state.unlockError)}</p>`
      : '';
    const pendingNote = pending
      ? `<p class="unlock-note">資料尚未加密完成（仍係佔位密文）。請先用本機加密工具產生真正密文後再試。</p>`
      : `<p class="unlock-note">資料已加密。開鎖後先顯示總覽、分類、日曆同帳單。密碼唔會儲存在此裝置。</p>`;
    els.main.innerHTML = `
      <section class="card unlock-card">
        <h2 class="unlock-title">開鎖</h2>
        ${pendingNote}
        <form id="unlock-form" class="unlock-form" autocomplete="off">
          <label for="app-unlock-password">開鎖密碼</label>
          <input id="app-unlock-password" name="password" type="password" required autocomplete="current-password" ${pending ? 'disabled' : ''}>
          ${err}
          <button type="submit" class="unlock-submit" ${pending ? 'disabled' : ''}>開鎖</button>
        </form>
      </section>
    `;
  }

  async function handleUnlockSubmit(event) {
    event.preventDefault();
    const input = document.getElementById('app-unlock-password');
    const password = input ? String(input.value || '') : '';
    state.unlockError = '';
    if (!password) {
      state.unlockError = '請輸入開鎖密碼。';
      renderUnlockScreen();
      return;
    }
    try {
      const data = await decryptFinancePackage(password, state.encPackage);
      if (input) input.value = '';
      // Keep password only in memory for silent refresh after deploy updates
      state.unlockPassword = password;
      state.data = data;
      state.unlocked = true;
      state.unlockError = '';
      document.body.classList.remove('is-locked');
      document.body.classList.add('is-unlocked');
      const monthKeys = getMonthKeys();
      const openingKey = pickOpeningMonthKey(monthKeys);
      state.selectedMonthKey = openingKey;
      state.selectedDay = state.data.months[openingKey]?.defaultDay || `${openingKey}-01`;
      state.activeTab = 'overview';
      render();
      // Pick up any newer enc file without asking for the password again
      refreshEncryptedData({ quiet: true });
    } catch (err) {
      if (input) input.value = '';
      state.unlockPassword = null;
      if (err && err.code === 'PENDING') {
        state.unlockError = '尚未有可用密文，請先完成加密。';
      } else if (err && err.code === 'BAD_PASSWORD') {
        state.unlockError = '開鎖密碼不正確，或密文已損壞。';
      } else {
        state.unlockError = '解密失敗，請再試一次。';
      }
      renderUnlockScreen();
      const again = document.getElementById('app-unlock-password');
      if (again) again.focus();
    }
  }

  function isCountableExpense(entry) {
    return (
      Boolean(entry) &&
      entry.countsAsExpense === true &&
      typeof entry.amount === 'number' &&
      Number.isFinite(entry.amount)
    );
  }

  function sortBillsPendingFirst(bills) {
    return [...bills].sort((a, b) => {
      const aPending = a.status === '待交' ? 0 : 1;
      const bPending = b.status === '待交' ? 0 : 1;
      if (aPending !== bPending) return aPending - bPending;
      return String(a.due || '').localeCompare(String(b.due || ''));
    });
  }

  function getBillMonthKey(bill) {
    const raw = String(bill?.due || '').trim();
    const match = raw.match(/^(\d{4})-(0[1-9]|1[0-2])(?:-(\d{2}))?$/);
    if (!match) return null;
    if (match[3]) {
      const year = Number(match[1]);
      const month = Number(match[2]);
      const day = Number(match[3]);
      const check = new Date(Date.UTC(year, month - 1, day));
      if (
        check.getUTCFullYear() !== year ||
        check.getUTCMonth() !== month - 1 ||
        check.getUTCDate() !== day
      ) {
        return null;
      }
    }
    return `${match[1]}-${match[2]}`;
  }

  function formatMonthKeyZh(monthKey) {
    if (!monthKey) return '未有日期';
    const [year, month] = monthKey.split('-');
    return `${Number(year)}年${Number(month)}月`;
  }

  function groupBillsByMonth(bills) {
    const groupsMap = new Map();
    bills.forEach((bill) => {
      const key = getBillMonthKey(bill);
      const mapKey = key || '__undated__';
      if (!groupsMap.has(mapKey)) {
        groupsMap.set(mapKey, { key, label: formatMonthKeyZh(key), bills: [] });
      }
      groupsMap.get(mapKey).bills.push(bill);
    });

    return Array.from(groupsMap.values())
      .sort((a, b) => {
        if (!a.key && !b.key) return 0;
        if (!a.key) return 1;
        if (!b.key) return -1;
        return a.key.localeCompare(b.key);
      })
      .map((group) => ({
        ...group,
        bills: sortBillsPendingFirst(group.bills)
      }));
  }

  function getStatusBadgeClass(status) {
    if (status === '已交') return 'badge-paid';
    if (status === '待交') return 'badge-pending';
    return 'badge-neutral';
  }


  function hongKongMonthKey(date = new Date()) {
    const parts = new Intl.DateTimeFormat('en-CA', {
      timeZone: 'Asia/Hong_Kong',
      year: 'numeric',
      month: '2-digit'
    }).formatToParts(date);
    const year = parts.find((part) => part.type === 'year')?.value;
    const month = parts.find((part) => part.type === 'month')?.value;
    return `${year}-${month}`;
  }

  function pickOpeningMonthKey(monthKeys) {
    if (!monthKeys.length) return null;
    const current = hongKongMonthKey();
    if (monthKeys.includes(current)) return current;
    const pastOrCurrent = monthKeys.filter((key) => key <= current);
    if (pastOrCurrent.length) return pastOrCurrent[pastOrCurrent.length - 1];
    return monthKeys[0];
  }

  function getMonthKeys() {
    if (!state.data || !state.data.months) return [];
    return Object.keys(state.data.months).sort();
  }

  function getCurrentMonth() {
    if (!state.data || !state.data.months) return null;
    return state.data.months[state.selectedMonthKey] || null;
  }

  function selectMonth(monthKey) {
    if (!state.data || !state.data.months[monthKey]) return;
    state.selectedMonthKey = monthKey;
    state.selectedDay = state.data.months[monthKey].defaultDay || `${monthKey}-01`;
    state.expandedCategories.clear();
    render();
  }

  function renderHeader() {
    if (!state.data) return;
    const meta = state.data.meta || {};
    const month = getCurrentMonth();

    els.title.textContent = '毎日頑張るゆき♡';
    els.subtitle.textContent = month
      ? `${month.label} · 港元 (${meta.currency || 'HKD'})`
      : meta.title || '個人記帳';

    const showMonthSwitcher = state.activeTab !== 'bills';
    els.monthSwitcher.classList.toggle('is-hidden', !showMonthSwitcher);

    const monthKeys = getMonthKeys();
    els.monthSwitcher.innerHTML = monthKeys
      .map((key) => {
        const m = state.data.months[key];
        const shortLabel = `${Number(key.split('-')[1])}月`;
        const activeClass = key === state.selectedMonthKey ? 'is-active' : '';
        return `<button type="button" class="month-pill ${activeClass}" data-month="${escapeHtml(key)}" role="tab" aria-selected="${key === state.selectedMonthKey}">${escapeHtml(shortLabel)}</button>`;
      })
      .join('');
  }

  function renderTabs() {
    els.tabButtons.forEach((btn) => {
      const isActive = btn.dataset.tab === state.activeTab;
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-selected', String(isActive));
    });
  }

  function renderBillRow(bill, keyPrefix) {
    const rowId = `${keyPrefix}:${bill.id}`;
    const isExpanded = state.expandedBills.has(rowId);
    const hasNote = Boolean(bill.note);
    const paidDetail =
      typeof bill.paidAmount === 'number'
        ? `實付 ${formatHKD(bill.paidAmount)}${bill.paidDate ? `（${formatDateZh(bill.paidDate)}）` : ''}`
        : '';

    return `
      <div class="item-row ${hasNote ? 'is-clickable' : ''}" data-bill-toggle="${escapeHtml(rowId)}">
        <div class="item-top">
          <div class="item-main">
            <p class="item-title">${escapeHtml(bill.item)}</p>
            <p class="item-sub">到期／狀態：${escapeHtml(bill.dueLabel || bill.due)}</p>
            ${paidDetail ? `<p class="item-sub">${escapeHtml(paidDetail)}</p>` : ''}
            ${hasNote ? `<p class="note-toggle-hint">${isExpanded ? '收起備註 ▲' : '點開睇備註 ▼'}</p>` : ''}
          </div>
          <div class="item-right">
            <span class="item-amount num">${escapeHtml(formatHKD(bill.amount))}</span>
            <span class="badge ${getStatusBadgeClass(bill.status)}">${escapeHtml(bill.status)}</span>
          </div>
        </div>
        ${hasNote && isExpanded ? `<div class="note-box">${escapeHtml(bill.note)}</div>` : ''}
      </div>
    `;
  }

  function renderOverview() {
    const month = getCurrentMonth();
    const overviewNote = state.data.overviewNote || {};
    const bills = Array.isArray(state.data.bills) ? state.data.bills : [];
    const upcomingBills = sortBillsPendingFirst(bills.filter((b) => b.status !== '已交'));
    const metrics = month.metrics || {};
    const details = metrics.details || {};
    const netClass = metrics.net < 0 ? 'is-negative' : '';

    const incomeList = Array.isArray(month.income) ? month.income : [];

    return `
      <section class="card hero-card">
        <div class="hero-label-row">
          <span class="hero-label">${escapeHtml(month.label)} 淨額</span>
          <span class="hero-label">${escapeHtml(state.data.meta?.currency || 'HKD')}</span>
        </div>
        <div class="hero-net num ${netClass}">${escapeHtml(formatHKD(metrics.net))}</div>
        <p class="hero-sub">${escapeHtml(month.statusLine || details.net || '')}</p>
        <div class="hero-grid">
          <div class="hero-stat">
            <span class="hero-stat-label">總入帳</span>
            <span class="hero-stat-value num">${escapeHtml(formatHKD(metrics.totalIncome))}</span>
            ${details.totalIncome ? `<span class="hero-stat-note">${escapeHtml(details.totalIncome)}</span>` : ''}
          </div>
          <div class="hero-stat">
            <span class="hero-stat-label">已知消費</span>
            <span class="hero-stat-value num">${escapeHtml(formatHKD(metrics.knownSpend))}</span>
            ${details.knownSpend ? `<span class="hero-stat-note">${escapeHtml(details.knownSpend)}</span>` : ''}
          </div>
        </div>
      </section>

      ${
        typeof overviewNote.afterLoanNet === 'number'
          ? `
        <section class="card after-loan-card">
          <div class="card-header">
            <h2 class="card-title">減完貸款後淨額</h2>
            ${overviewNote.asOf ? `<span class="card-meta">截至 ${escapeHtml(formatDateZh(overviewNote.asOf))}</span>` : ''}
          </div>
          <div class="after-loan-row">
            <span class="card-meta">${escapeHtml(overviewNote.afterLoanNetLabel || '')}</span>
            <span class="after-loan-amount num">${escapeHtml(formatHKD(overviewNote.afterLoanNet))}</span>
          </div>
          ${overviewNote.afterLoanNetCalc ? `<p class="after-loan-calc">${escapeHtml(overviewNote.afterLoanNetCalc)}</p>` : ''}
        </section>
      `
          : ''
      }

      ${
        overviewNote.urgent
          ? `
        <section class="card urgent-card">
          <h2 class="urgent-title">緊急提示</h2>
          <p class="urgent-text">${escapeHtml(overviewNote.urgent)}</p>
        </section>
      `
          : ''
      }

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">下期要交</h2>
          <button type="button" class="link-btn" data-go-tab="bills">全部帳單 →</button>
        </div>
        <div class="list-stack">
          ${
            upcomingBills.length
              ? upcomingBills.map((bill) => renderBillRow(bill, 'overview')).join('')
              : '<p class="empty-state">暫時未有待交帳單</p>'
          }
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">${escapeHtml(month.label)} 入帳明細</h2>
          <span class="card-meta num">${escapeHtml(formatHKD(metrics.totalIncome))}</span>
        </div>
        <div class="list-stack">
          ${
            incomeList.length
              ? incomeList
                  .map(
                    (inc) => `
                  <div class="item-row">
                    <div class="item-top">
                      <div class="item-main">
                        <p class="item-title">${escapeHtml(inc.item)}</p>
                        <p class="item-sub">${escapeHtml(formatDateZh(inc.date))}</p>
                        ${inc.note ? `<p class="item-sub">${escapeHtml(inc.note)}</p>` : ''}
                      </div>
                      <div class="item-right">
                        <span class="item-amount num">${escapeHtml(formatHKD(inc.amount))}</span>
                      </div>
                    </div>
                  </div>
                `
                  )
                  .join('')
              : '<p class="empty-state">本月未有入帳紀錄</p>'
          }
        </div>
      </section>
    `;
  }

  const TRAVEL_CATEGORY_LABEL = '旅行';
  const TRAVEL_SUBCATEGORY_ORDER = ['機票', '車費', '購物', '食費', '飲品'];
  const TRAVEL_OTHER_SUBCATEGORY = '其他／未分類';
  const TRAVEL_SUBCATEGORY_SET = new Set(TRAVEL_SUBCATEGORY_ORDER);
  const TRAVEL_ALL_SUBCATEGORIES = [...TRAVEL_SUBCATEGORY_ORDER, TRAVEL_OTHER_SUBCATEGORY];

  function normalizeTravelSubcategory(value) {
    if (typeof value !== 'string') return '';
    return value.trim();
  }

  function bucketTravelSubcategory(value) {
    const label = normalizeTravelSubcategory(value);
    return TRAVEL_SUBCATEGORY_SET.has(label) ? label : TRAVEL_OTHER_SUBCATEGORY;
  }

  function computeTravelSubcategories(month, cat) {
    if (!cat || cat.label !== TRAVEL_CATEGORY_LABEL) return [];

    const catAmount = typeof cat.amount === 'number' && Number.isFinite(cat.amount) ? cat.amount : 0;
    const days = Array.isArray(month?.days) ? month.days : [];
    const countableTravelDays = days.filter(
      (entry) => entry && entry.category === TRAVEL_CATEGORY_LABEL && isCountableExpense(entry)
    );
    const hasDaySubcategory = countableTravelDays.some(
      (entry) => normalizeTravelSubcategory(entry.subcategory) !== ''
    );

    const totals = new Map();
    if (hasDaySubcategory) {
      let daySum = 0;
      countableTravelDays.forEach((entry) => {
        const key = bucketTravelSubcategory(entry.subcategory);
        totals.set(key, (totals.get(key) || 0) + entry.amount);
        daySum += entry.amount;
      });
      const diff = Math.round((catAmount - daySum) * 1e6) / 1e6;
      if (diff > 0.004) {
        totals.set(TRAVEL_OTHER_SUBCATEGORY, (totals.get(TRAVEL_OTHER_SUBCATEGORY) || 0) + diff);
      }
    } else if (Array.isArray(cat.subcategories) && cat.subcategories.length > 0) {
      let subSum = 0;
      cat.subcategories.forEach((sub) => {
        const amt = typeof sub?.amount === 'number' && Number.isFinite(sub.amount) ? sub.amount : 0;
        const key = bucketTravelSubcategory(sub?.label);
        totals.set(key, (totals.get(key) || 0) + amt);
        subSum += amt;
      });
      const diff = Math.round((catAmount - subSum) * 1e6) / 1e6;
      if (diff > 0.004) {
        totals.set(TRAVEL_OTHER_SUBCATEGORY, (totals.get(TRAVEL_OTHER_SUBCATEGORY) || 0) + diff);
      }
    } else {
      return [];
    }

    return TRAVEL_ALL_SUBCATEGORIES.map((label) => ({
      label,
      amount: totals.get(label) || 0
    })).filter((item) => Math.abs(item.amount) > 0.004);
  }

  function renderTravelSubcategories(month, cat) {
    const items = computeTravelSubcategories(month, cat);
    if (!items.length) return '';

    const catAmount = typeof cat.amount === 'number' && Number.isFinite(cat.amount) ? cat.amount : 0;
    const subSum = items.reduce((sum, item) => sum + (item.amount > 0 ? item.amount : 0), 0);
    const barBase = catAmount > 0 ? catAmount : subSum;

    return `
      <div class="cat-sub-panel">
        <p class="cat-sub-title">旅行子分類</p>
        <div class="cat-sub-list">
          ${items
            .map((item) => {
              const barPct =
                barBase > 0 && item.amount > 0
                  ? Math.min(100, Math.max(3, Math.round((item.amount / barBase) * 100)))
                  : 0;
              return `
                <div class="cat-sub-row">
                  <div class="cat-sub-top">
                    <span class="cat-sub-label">${escapeHtml(item.label)}</span>
                    <span class="cat-sub-amount num">${escapeHtml(formatHKD(item.amount))}</span>
                  </div>
                  <div class="cat-sub-track" aria-hidden="true">
                    <div class="cat-sub-fill" style="width: ${barPct}%"></div>
                  </div>
                </div>
              `;
            })
            .join('')}
        </div>
      </div>
    `;
  }

  function renderCategories() {
    const month = getCurrentMonth();
    const categories = Array.isArray(month.categories) ? [...month.categories] : [];
    categories.sort((a, b) => (b.amount || 0) - (a.amount || 0));

    const knownSpend = month.metrics?.knownSpend || 0;
    const maxAmount = categories.reduce((max, c) => Math.max(max, c.amount || 0), 0);

    return `
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">${escapeHtml(month.label)} 消費分類</h2>
          <span class="card-meta num">合計 ${escapeHtml(formatHKD(knownSpend))}</span>
        </div>
        <div class="list-stack">
          ${
            categories.length
              ? categories
                  .map((cat) => {
                    const amount = typeof cat.amount === 'number' ? cat.amount : 0;
                    const barPct = maxAmount > 0 ? Math.max(4, Math.round((amount / maxAmount) * 100)) : 0;
                    const sharePct = knownSpend > 0 ? ((amount / knownSpend) * 100).toFixed(1) : '0.0';
                    const catKey = `${state.selectedMonthKey}:${cat.label}`;
                    const isExpanded = state.expandedCategories.has(catKey);
                    const hasNote = Boolean(cat.note);

                    const travelSubHtml =
                      cat.label === TRAVEL_CATEGORY_LABEL ? renderTravelSubcategories(month, cat) : '';

                    return `
                      <div class="cat-row" data-cat-toggle="${escapeHtml(catKey)}">
                        <div class="cat-header">
                          <span class="cat-name">${escapeHtml(cat.label)}</span>
                          <span class="cat-values num">
                            <span class="cat-pct">${escapeHtml(sharePct)}%</span>
                            <span>${escapeHtml(formatHKD(amount))}</span>
                          </span>
                        </div>
                        <div class="bar-track" aria-hidden="true">
                          <div class="bar-fill" style="width: ${barPct}%"></div>
                        </div>
                        ${travelSubHtml}
                        ${
                          hasNote
                            ? `<p class="note-toggle-hint">${isExpanded ? '收起明細 ▲' : '點開睇備註 ▼'}</p>`
                            : ''
                        }
                        ${hasNote && isExpanded ? `<div class="note-box">${escapeHtml(cat.note)}</div>` : ''}
                      </div>
                    `;
                  })
                  .join('')
              : '<p class="empty-state">本月暫無分類紀錄</p>'
          }
        </div>
      </section>

      ${
        month.categoryNote
          ? `
        <section class="card">
          <p class="footnote">${escapeHtml(month.categoryNote)}</p>
        </section>
      `
          : ''
      }
    `;
  }

  function renderCalendar() {
    const month = getCurrentMonth();
    const [yearStr, monthStr] = state.selectedMonthKey.split('-');
    const year = Number(yearStr);
    const monthNum = Number(monthStr); // 1-12
    const firstWeekday = new Date(year, monthNum - 1, 1).getDay(); // 0=Sun
    const daysInMonth = new Date(year, monthNum, 0).getDate();

    const dayEntriesMap = new Map();
    const daySpendMap = new Map();
    const dayArrangementsMap = new Map();

    (month.days || []).forEach((entry) => {
      if (!dayEntriesMap.has(entry.date)) dayEntriesMap.set(entry.date, []);
      dayEntriesMap.get(entry.date).push(entry);

      if (isCountableExpense(entry)) {
        daySpendMap.set(entry.date, (daySpendMap.get(entry.date) || 0) + entry.amount);
      }
    });

    (month.arrangements || []).forEach((arr) => {
      if (!dayArrangementsMap.has(arr.date)) dayArrangementsMap.set(arr.date, []);
      dayArrangementsMap.get(arr.date).push(arr);
    });

    const cells = [];
    for (let i = 0; i < firstWeekday; i++) {
      cells.push('<div class="cal-cell is-empty" aria-hidden="true"></div>');
    }

    for (let d = 1; d <= daysInMonth; d++) {
      const dateStr = `${yearStr}-${monthStr}-${String(d).padStart(2, '0')}`;
      const spend = daySpendMap.get(dateStr) || 0;
      const hasSpend = spend > 0;
      const hasArr = dayArrangementsMap.has(dateStr);
      const isSelected = state.selectedDay === dateStr;
      const classes = ['cal-cell'];
      if (hasSpend) classes.push('has-spend');
      if (isSelected) classes.push('is-selected');

      cells.push(`
        <button type="button" class="${classes.join(' ')}" data-day="${escapeHtml(dateStr)}" aria-pressed="${isSelected}">
          <span class="cal-day-num num">${d}</span>
          <span class="cal-day-amt num">${hasSpend ? escapeHtml(formatCompactHKD(spend)) : ''}</span>
          <span class="cal-dots" aria-hidden="true">
            ${hasSpend ? '<span class="cal-dot cal-dot-spend"></span>' : ''}
            ${hasArr ? '<span class="cal-dot cal-dot-arr"></span>' : ''}
          </span>
        </button>
      `);
    }

    const activeDay = state.selectedDay || month.defaultDay || `${yearStr}-${monthStr}-01`;
    const activeSpend = daySpendMap.get(activeDay) || 0;
    const activeEntries = dayEntriesMap.get(activeDay) || [];
    const activeArrangements = dayArrangementsMap.get(activeDay) || [];

    return `
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">${escapeHtml(month.label)} 日曆</h2>
          <span class="card-meta">點選日子睇明細</span>
        </div>
        <div class="cal-weekdays" aria-hidden="true">
          <span>日</span><span>一</span><span>二</span><span>三</span><span>四</span><span>五</span><span>六</span>
        </div>
        <div class="cal-grid">
          ${cells.join('')}
        </div>
        <div class="cal-legend">
          <span class="legend-item"><span class="cal-dot cal-dot-spend"></span>有計入消費</span>
          <span class="legend-item"><span class="cal-dot cal-dot-arr"></span>安排／到期提示</span>
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">${escapeHtml(formatDateZh(activeDay))}</h2>
          <span class="item-amount num">日消費 ${escapeHtml(formatHKD(activeSpend))}</span>
        </div>

        ${
          activeArrangements.length
            ? `
          <div class="list-stack" style="margin-bottom: 10px;">
            ${activeArrangements
              .map(
                (arr) => `
              <div class="item-row" style="border-color: var(--urgent-border); background: var(--urgent-bg);">
                <div class="item-top">
                  <div class="item-main">
                    <p class="item-title">${escapeHtml(arr.title)}</p>
                    ${arr.detail ? `<p class="item-sub">${escapeHtml(arr.detail)}</p>` : ''}
                  </div>
                  <span class="badge badge-pending">安排</span>
                </div>
              </div>
            `
              )
              .join('')}
          </div>
        `
            : ''
        }

        <div class="list-stack">
          ${
            activeEntries.length
              ? activeEntries
                  .map((entry) => {
                    const countable = isCountableExpense(entry);
                    const amountText = countable
                      ? formatHKD(entry.amount)
                      : entry.amountDisplay || '未計入';

                    const travelSub =
                      entry.category === TRAVEL_CATEGORY_LABEL
                        ? normalizeTravelSubcategory(entry.subcategory)
                        : '';
                    const categoryHtml = travelSub
                      ? `<span class="travel-sub-chip">${escapeHtml(`${TRAVEL_CATEGORY_LABEL}・${travelSub}`)}</span>`
                      : escapeHtml(entry.category || '');

                    return `
                      <div class="item-row">
                        <div class="item-top">
                          <div class="item-main">
                            <p class="item-title">${escapeHtml(entry.item)}</p>
                            <p class="item-sub">${categoryHtml}${entry.method ? ` · ${escapeHtml(entry.method)}` : ''}</p>
                            ${entry.note ? `<p class="item-sub">${escapeHtml(entry.note)}</p>` : ''}
                          </div>
                          <div class="item-right">
                            <span class="item-amount num">${escapeHtml(amountText)}</span>
                            ${!countable ? '<span class="badge badge-neutral">唔計入日消費</span>' : ''}
                          </div>
                        </div>
                      </div>
                    `;
                  })
                  .join('')
              : activeArrangements.length
                ? ''
                : '<p class="empty-state">當日未有已記錄消費或安排</p>'
          }
        </div>
      </section>

      ${
        month.calendarNote
          ? `
        <section class="card">
          <p class="footnote">${escapeHtml(month.calendarNote)}</p>
        </section>
      `
          : ''
      }
    `;
  }

  function renderBills() {
    const bills = Array.isArray(state.data.bills) ? state.data.bills : [];
    const sorted = sortBillsPendingFirst(bills);
    const pendingBills = sorted.filter((b) => b.status === '待交');
    const paidBills = sorted.filter((b) => b.status === '已交');
    const pendingTotal = pendingBills.reduce(
      (sum, b) => sum + (typeof b.amount === 'number' ? b.amount : 0),
      0
    );

    const filtered =
      state.billFilter === 'all' ? sorted : sorted.filter((b) => b.status === state.billFilter);
    const groupedBills = groupBillsByMonth(filtered);

    const profile = state.data.profile || {};
    const rules = state.data.rules || {};

    return `
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">帳單及還款總覽</h2>
          <span class="badge badge-pending">待交 ${pendingBills.length} 筆</span>
        </div>
        <div class="after-loan-row">
          <span class="card-meta">待交總額（唔計入日消費）</span>
          <span class="after-loan-amount num">${escapeHtml(formatHKD(pendingTotal))}</span>
        </div>
        <p class="after-loan-calc">已交 ${paidBills.length} 筆 · 點選任何帳單可展開詳細備註</p>
      </section>

      <section class="card">
        <div class="filter-row" role="group" aria-label="帳單篩選">
          <button type="button" class="filter-chip ${state.billFilter === 'all' ? 'is-active' : ''}" data-bill-filter="all">全部 (${sorted.length})</button>
          <button type="button" class="filter-chip ${state.billFilter === '待交' ? 'is-active' : ''}" data-bill-filter="待交">待交 (${pendingBills.length})</button>
          <button type="button" class="filter-chip ${state.billFilter === '已交' ? 'is-active' : ''}" data-bill-filter="已交">已交 (${paidBills.length})</button>
        </div>
        ${
          groupedBills.length
            ? `
          <div class="bill-month-groups">
            ${groupedBills
              .map((group) => {
                const groupPendingCount = group.bills.filter((b) => b.status === '待交').length;
                return `
                  <section class="bill-month-group">
                    <div class="bill-month-header">
                      <h3 class="bill-month-title">${escapeHtml(group.label)}</h3>
                      <div class="bill-month-meta">
                        <span class="bill-month-count num">${group.bills.length} 筆</span>
                        ${
                          groupPendingCount > 0
                            ? `<span class="badge badge-pending num">待交 ${groupPendingCount} 筆</span>`
                            : ''
                        }
                      </div>
                    </div>
                    <div class="list-stack">
                      ${group.bills.map((bill) => renderBillRow(bill, 'bills')).join('')}
                    </div>
                  </section>
                `;
              })
              .join('')}
          </div>
        `
            : '<p class="empty-state">暫時未有帳單</p>'
        }
      </section>

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">貸款資料與記帳規則</h2>
        </div>
        <div class="list-stack">
          ${
            typeof profile.loanPrincipalRemaining === 'number'
              ? `
            <div class="item-row">
              <div class="item-top">
                <div class="item-main">
                  <p class="item-title">貸款餘下本金</p>
                  <p class="item-sub">每月還款 ${escapeHtml(formatHKD(profile.loanMonthlyPayment))}（每月${escapeHtml(profile.loanDueDay)}日）· 預計清還 ${escapeHtml(formatDateZh(profile.loanPayoffDate))}</p>
                </div>
                <span class="item-amount num">${escapeHtml(formatHKD(profile.loanPrincipalRemaining))}</span>
              </div>
            </div>
          `
              : ''
          }
          ${
            Array.isArray(rules.notExpense) && rules.notExpense.length
              ? `
            <div class="item-row">
              <p class="item-title">唔當消費項目</p>
              <p class="item-sub">${escapeHtml(rules.notExpense.join('、'))}</p>
            </div>
          `
              : ''
          }
        </div>
      </section>
    `;
  }

  function render() {
    if (!state.unlocked || !state.data) {
      renderUnlockScreen();
      return;
    }
    if (!state.data) return;
    renderHeader();
    renderTabs();

    let html = '';
    if (state.activeTab === 'overview') html = renderOverview();
    else if (state.activeTab === 'categories') html = renderCategories();
    else if (state.activeTab === 'calendar') html = renderCalendar();
    else if (state.activeTab === 'bills') html = renderBills();

    els.main.innerHTML = html;
  }

  function handleMainClick(event) {
    const goTabBtn = event.target.closest('[data-go-tab]');
    if (goTabBtn) {
      state.activeTab = goTabBtn.dataset.goTab;
      render();
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }

    const catEl = event.target.closest('[data-cat-toggle]');
    if (catEl) {
      const key = catEl.dataset.catToggle;
      if (state.expandedCategories.has(key)) state.expandedCategories.delete(key);
      else state.expandedCategories.add(key);
      render();
      return;
    }

    const billEl = event.target.closest('[data-bill-toggle]');
    if (billEl) {
      const id = billEl.dataset.billToggle;
      if (state.expandedBills.has(id)) state.expandedBills.delete(id);
      else state.expandedBills.add(id);
      render();
      return;
    }

    const dayBtn = event.target.closest('[data-day]');
    if (dayBtn) {
      state.selectedDay = dayBtn.dataset.day;
      render();
      return;
    }

    const filterBtn = event.target.closest('[data-bill-filter]');
    if (filterBtn) {
      state.billFilter = filterBtn.dataset.billFilter;
      render();
    }
  }

  function updateNetworkStatus() {
    const online = navigator.onLine;
    els.networkBadge.textContent = online ? '已連線（可離線）' : '離線模式';
    els.networkBadge.classList.toggle('is-offline', !online);
  }

  async function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    try {
      await navigator.serviceWorker.register('./sw.js', { scope: './' });
    } catch (err) {
      // Service worker registration failed silently; app still works online
    }
  }

  async function init() {
    updateNetworkStatus();
    window.addEventListener('online', updateNetworkStatus);
    window.addEventListener('offline', updateNetworkStatus);

    els.monthSwitcher.addEventListener('click', (event) => {
      const btn = event.target.closest('[data-month]');
      if (btn) selectMonth(btn.dataset.month);
    });

    els.tabButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!state.unlocked) return;
        state.activeTab = btn.dataset.tab;
        render();
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
    });

    els.main.addEventListener('click', handleMainClick);
    els.main.addEventListener('submit', (event) => {
      if (event.target && event.target.id === 'unlock-form') {
        handleUnlockSubmit(event);
      }
    });

    registerServiceWorker();
    document.body.classList.add('is-locked');

    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') {
        refreshEncryptedData({ quiet: true });
      }
    });
    window.addEventListener('focus', () => {
      refreshEncryptedData({ quiet: true });
    });

    try {
      const response = await fetch(`${ENC_DATA_URL}?t=${Date.now()}`, { cache: 'no-store' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      state.encPackage = await response.json();
      renderUnlockScreen();
    } catch (err) {
      els.subtitle.textContent = '未能讀取加密資料';
      els.main.innerHTML = `
        <section class="card urgent-card">
          <h2 class="urgent-title">讀取失敗</h2>
          <p class="urgent-text">未能讀取 finance-data.enc.json。請確認已部署加密資料檔。</p>
        </section>
      `;
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
