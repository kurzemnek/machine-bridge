'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const bootstrap = new URLSearchParams(location.hash.slice(1)).get('setup_key');
  if (bootstrap) sessionStorage.setItem('bridge_setup_key', bootstrap);
  history.replaceState(null, '', location.pathname);
  const key = sessionStorage.getItem('bridge_setup_key');
  let connectionTimer = null;
  let checks = 0;
  let latest = null;
  const notices = {
    paired: 'Установка связана. Проверьте аккаунт и разрешите доступ в amoCRM.',
    waiting_authorization: 'Ожидаем разрешение доступа в окне amoCRM. Приглашение остаётся действительным.',
    connected: 'Подключение завершено. Данные загружены.', updated: 'Витрина обновлена.',
    authorization_failed: 'Нужно новое приглашение и повторное разрешение доступа.',
    connection_unavailable: 'Служба подключения временно недоступна. Проверку можно повторить.',
    invitation_invalid: 'Приглашение не подходит для этой установки. Проверьте полученный файл.',
    busy: 'Обновление уже выполняется. Дождитесь завершения.',
    operation_failed: 'Действие не завершилось. Последний успешный снимок сохранён.',
    imported: 'Ручная выгрузка проверена и загружена.',
    import_failed: 'Выгрузка не прошла проверку. Предыдущие данные сохранены.',
  };
  const errors = {
    authorization_required: 'Для обновления требуется повторное подключение amoCRM.',
    connection_failed: 'Нет связи с CRM. Предыдущая витрина доступна.',
    source_unavailable: 'CRM временно недоступна. Предыдущая витрина доступна.',
    source_busy: 'CRM занята. Повторим обновление позже.',
    account_mismatch: 'Подключён другой аккаунт. Обновление остановлено.',
    snapshot_rejected: 'Новая загрузка не прошла проверку. Сохранена предыдущая витрина.',
    runtime_interrupted: 'Предыдущее обновление было прервано. Можно запустить его заново.',
  };
  async function api(path, data) {
    const headers = { Authorization: 'Bearer ' + key };
    const options = { headers, cache: 'no-store' };
    if (data !== undefined) { options.method = 'POST'; headers['Content-Type'] = 'application/json'; options.body = JSON.stringify(data); }
    const response = await fetch(path, options);
    if (!response.ok) { let error; try { error = (await response.json()).error; } catch (_) {} throw new Error(error || 'request_failed'); }
    return response.json();
  }
  function date(value) { if (!value) return '—'; const parsed = new Date(value); return Number.isNaN(parsed.getTime()) ? '—' : parsed.toLocaleString('ru-RU', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }); }
  function stopConnection() { if (connectionTimer) clearInterval(connectionTimer); connectionTimer = null; }
  async function refresh() {
    if (!key) { $('locked-banner').hidden = false; return; }
    try {
      latest = await api('/api/status');
      const demo = latest.mode === 'demo';
      const manual = latest.mode === 'manual';
      const ready = latest.snapshot_at !== null;
      const busy = latest.job.busy || latest.worker_running;
      $('demo-banner').hidden = !demo;
      $('mode-pill').textContent = (latest.cloud_mode ? 'Свои ресурсы · ' : '') + (manual ? 'Ручная выгрузка' : demo ? 'Демонстрация' : 'amoCRM');
      $('source-title').textContent = manual ? 'CSV после Монстра' : demo ? 'Тестовая CRM' : 'amoCRM';
      $('source-description').textContent = manual ? 'Вы загружаете каждый новый полный снимок вручную. Состав и дата выгрузки определяют доступные расчёты.' : demo ? 'Встроенный пример: сделки, воронки, этапы и бюджеты.' : (ready ? 'Данные доступны в отдельной витрине. Обновление работает, пока приложение запущено.' : 'Введите код из настроек Машинного моста в amoCRM или загрузите приглашение. Затем разрешите доступ в вашем аккаунте.');
      $('phase-label').textContent = ({ ready: ready ? 'Данные загружены' : 'Готов к первой загрузке', syncing: 'Обновляем данные', error: 'Требуется внимание', waiting_authorization: 'Ожидаем подключение', waiting_import: 'Ожидаем файл', unconfigured: 'Не настроено' })[latest.phase] || 'Проверяем состояние';
      $('status-dot').className = 'status-dot' + (latest.phase === 'error' ? ' error' : latest.phase !== 'ready' ? ' waiting' : '');
      $('deal-count').textContent = latest.deal_count === null ? '—' : String(latest.deal_count);
      $('last-success').textContent = date(manual ? latest.snapshot_at : latest.last_success);
      $('last-success').previousElementSibling.textContent = manual ? 'Дата данных' : 'Последнее обновление';
      $('next-attempt').textContent = date(latest.next_attempt);
      $('freshness').textContent = !ready ? 'Данные ещё не загружены' : latest.stale ? 'Витрина требует обновления' : 'Последняя загрузка прошла проверку';
      $('schedule').textContent = manual ? 'Загрузите следующий полный CSV вручную' : latest.scheduler_running ? 'Каждые ' + String(Math.round(latest.interval_seconds / 60)) + ' мин · приложение запущено' : 'Автообновление сейчас не запущено';
      $('live-actions').hidden = demo || manual;
      $('pairing-card').hidden = !latest.can_pair;
      $('pairing-button').disabled = busy;
      $('manual-card').hidden = !manual;
      $('invitation-file').disabled = !latest.can_import_invitation || busy;
      $('authorize-button').disabled = !latest.invitation_present || busy;
      $('check-button').disabled = !latest.invitation_present || busy;
      $('sync-button').disabled = manual || busy || (!demo && !latest.installed);
      $('sync-button').hidden = manual;
      $('download-button').disabled = !ready || (latest.cloud_mode && !latest.analyst_ready);
      $('analyst-description').textContent = ready ? 'Скачайте настройки и добавьте подключение в ваше приложение с поддержкой MCP. Аналитику будет доступна эта витрина.' : 'Сначала дождитесь загрузки данных. Затем скачайте настройки подключения к вашей витрине.';
      $('component-note').textContent = latest.analyst_available ? 'Подключение конкретного AI-приложения проверяется отдельно.' : 'Компонент подключения аналитика ещё не установлен. Порядок установки указан в инструкции к комплекту.';
      if (latest.cloud_mode) $('component-note').textContent = latest.analyst_ready ? 'Изолированный аналитик получит снимок от ' + date(latest.analyst_share.snapshot_at) + '. SDK включён в серверный комплект.' : 'Готовим отдельную БД для изолированного аналитика.';
      if (latest.cloud_mode && latest.analyst_share.phase === 'error') $('component-note').textContent += ' Новая публикация не завершена; предыдущий снимок сохраняется.';
      const notice = notices[latest.job.notice] || errors[latest.last_error] || '';
      if (notice) $('notice').textContent = notice;
      if (!demo && !manual && !latest.can_import_invitation && !latest.invitation_present) $('notice').textContent = 'Служба подключения для этой сборки ещё не настроена.';
      if (latest.scheduler_failed) $('notice').textContent = 'Автообновление остановлено. Перезапустите приложение; предыдущая витрина сохранена.';
      if (!latest.invitation_present || latest.job.notice === 'authorization_failed') stopConnection();
    } catch (_) { $('notice').textContent = 'Панель недоступна или ссылка устарела. Откройте ссылку текущего запуска.'; }
  }
  async function connect() { if (++checks > 300) { stopConnection(); $('notice').textContent = 'Время ожидания истекло. Получите новое приглашение для подключения.'; return; } try { await api('/api/connect', {}); } catch (_) {} await refresh(); }
  $('pairing-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const input = $('pairing-code');
    const code = input.value.trim();
    const currency = $('pairing-currency').value;
    if (!/^[A-Za-z0-9_-]{32,256}$/.test(code) || !['RUB', 'USD', 'EUR'].includes(currency)) {
      $('pairing-result').textContent = 'Скопируйте полный код и выберите валюту бюджетов.';
      return;
    }
    $('pairing-button').disabled = true;
    $('pairing-result').textContent = 'Проверяем код установки…';
    try {
      const result = await api('/api/pair', { code, currency });
      input.value = '';
      $('pairing-result').textContent = 'Аккаунт: ' + result.account + '. Валюта: ' + result.currency + '. Нажмите «Разрешить доступ в amoCRM» выше.';
      await refresh();
      $('authorize-button').focus();
    } catch (error) {
      input.value = '';
      $('pairing-result').textContent = error.message === 'setup_busy' ? 'Другая операция уже выполняется. Дождитесь её завершения.' : 'Код не принят или ответ не получен. Получите новый код в amoCRM и проверьте выбранную валюту.';
    } finally { $('pairing-button').disabled = false; }
  });
  $('invitation-file').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    try { if (file.size > 60000) throw new Error(); await api('/api/invitation', { invitation: JSON.parse(await file.text()) }); $('notice').textContent = 'Приглашение загружено. Разрешите доступ в amoCRM.'; await refresh(); }
    catch (_) { $('notice').textContent = 'Не удалось принять приглашение. Проверьте файл и адрес службы подключения.'; }
    event.target.value = '';
  });
  $('authorize-button').addEventListener('click', async () => {
    // Open synchronously from a user gesture to avoid a blocked popup.
    const popup = window.open('about:blank', '_blank');
    if (popup) popup.opener = null;
    try {
      const result = await api('/api/authorize', {});
      if (!popup) { $('notice').textContent = 'Разрешите открытие окна amoCRM в браузере и повторите действие.'; return; }
      popup.location.replace(result.authorization_url);
      checks = 0; stopConnection(); connectionTimer = setInterval(connect, 3000); await connect();
    } catch (_) { if (popup) popup.close(); $('notice').textContent = 'Не удалось начать подключение. Проверьте приглашение.'; }
  });
  $('check-button').addEventListener('click', connect);
  $('sync-button').addEventListener('click', async () => { try { await api('/api/sync', {}); } catch (_) { $('notice').textContent = 'Обновление уже запущено или сейчас недоступно.'; } await refresh(); });
  $('download-button').addEventListener('click', async () => {
    try {
      const config = await api('/api/mcp-config');
      const url = URL.createObjectURL(new Blob([JSON.stringify(config, null, 2)], { type: 'application/json' }));
      const link = document.createElement('a'); link.href = url; link.download = 'machine-bridge-mcp.json'; link.click(); URL.revokeObjectURL(url);
      $('notice').textContent = 'Настройки скачаны. В файле нет CRM-токенов и исходных записей.';
    } catch (_) { $('notice').textContent = 'Сначала дождитесь загрузки витрины.'; }
  });
  // Source headers and stage labels are visible only to this local owner UI.
  // Always use textContent/options: CSV cells are never HTML or code.
  let manualText = null;
  let manualRows = null;
  let stageControls = [];
  const fields = { id: 'ID сделки', pipeline: 'Воронка', stage: 'Этап', created_at: 'Дата создания', updated_at: 'Дата изменения', closed_at: 'Дата закрытия (необязательно)', budget: 'Бюджет сделки' };
  const guesses = { id: ['id', 'id сделки'], pipeline: ['воронка'], stage: ['этап', 'статус'], created_at: ['создано', 'дата создания'], updated_at: ['изменено', 'дата изменения'], closed_at: ['закрыто', 'дата закрытия'], budget: ['бюджет', 'сумма', 'бюджет сделки'] };
  function delimiter() { return $('manual-delimiter').value === 'tab' ? '\t' : $('manual-delimiter').value; }
  function parseCSV(text, sep) {
    text = text.replace(/^\uFEFF/, '');
    const rows = []; let row = [], cell = '', quoted = false, after = false;
    const pushCell = () => { if (cell.length > 4096 || row.length >= 200) throw new Error(); row.push(cell); cell = ''; after = false; };
    const pushRow = () => { pushCell(); rows.push(row); row = []; if (rows.length > 100001) throw new Error(); };
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (quoted) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else { quoted = false; after = true; } } else cell += c; }
      else if (c === sep) pushCell();
      else if (c === '\r' || c === '\n') { pushRow(); if (c === '\r' && text[i + 1] === '\n') i++; }
      else if (c === '"' && cell === '' && !after) quoted = true;
      else { if (after || c === '"' || c === '\u0000') throw new Error(); cell += c; }
      if (cell.length > 4096) throw new Error();
    }
    if (quoted) throw new Error();
    if (cell !== '' || row.length || after) pushRow();
    if (!rows.length || new Set(rows[0]).size !== rows[0].length || rows.some((r) => r.length !== rows[0].length)) throw new Error();
    return rows;
  }
  function stages() {
    const box = $('manual-stages'); box.replaceChildren(); stageControls = [];
    $('manual-import-button').disabled = true;
    if (!manualRows) return;
    const p = $('manual-column-pipeline').value, s = $('manual-column-stage').value;
    if (p === '' || s === '') return;
    const pairs = new Map();
    for (const row of manualRows.slice(1)) { const k = JSON.stringify([row[Number(p)], row[Number(s)]]); if (!pairs.has(k)) pairs.set(k, [row[Number(p)], row[Number(s)]]); if (pairs.size > 20000) return; }
    const title = document.createElement('h3'); title.textContent = 'Что означает каждый этап'; box.append(title);
    for (const [pipeline, stage] of pairs.values()) {
      const line = document.createElement('div'); line.className = 'manual-stage';
      const name = document.createElement('span'); name.textContent = pipeline + ' → ' + stage;
      const outcome = document.createElement('select'); outcome.setAttribute('aria-label', 'Исход этапа');
      for (const [value, label] of [['', 'Выберите исход'], ['open', 'В работе'], ['won', 'Успешно'], ['lost', 'Потеряно']]) outcome.add(new Option(label, value));
      const order = document.createElement('input'); order.type = 'number'; order.min = '0'; order.max = '1000000000'; order.value = String(stageControls.length * 10); order.setAttribute('aria-label', 'Порядок этапа');
      line.append(name, outcome, order); box.append(line); stageControls.push({ pipeline, stage, outcome, order });
    }
    $('manual-import-button').disabled = false;
  }
  function configureCSV() {
    $('manual-complete').checked = false;
    $('manual-import-button').disabled = true; manualRows = null; $('manual-columns').replaceChildren(); $('manual-stages').replaceChildren();
    if (manualText === null) return;
    try {
      manualRows = parseCSV(manualText, delimiter());
      for (const [field, label] of Object.entries(fields)) {
        const wrap = document.createElement('label'); wrap.textContent = label;
        const select = document.createElement('select'); select.id = 'manual-column-' + field;
        select.add(new Option(field === 'closed_at' ? 'Нет колонки' : 'Выберите колонку', field === 'closed_at' ? '-1' : ''));
        manualRows[0].forEach((header, index) => select.add(new Option(String(index + 1) + '. ' + header, String(index))));
        const found = manualRows[0].findIndex((h) => guesses[field].includes(h.trim().toLowerCase()));
        if (found >= 0) select.value = String(found);
        if (field === 'pipeline' || field === 'stage') select.addEventListener('change', stages);
        wrap.append(select); $('manual-columns').append(wrap);
      }
      $('manual-file-status').textContent = 'Строк данных: ' + String(manualRows.length - 1) + '. Колонок: ' + String(manualRows[0].length) + '. Проверьте сопоставление.';
      $('manual-notice').textContent = ''; stages();
    } catch (_) { manualRows = null; $('manual-file-status').textContent = 'CSV не прочитан. Проверьте разделитель, UTF-8 и одинаковое число колонок в строках.'; }
  }
  $('manual-snapshot').value = new Date().toISOString().slice(0, 19);
  $('manual-delimiter').addEventListener('change', configureCSV);
  $('manual-file').addEventListener('change', async (event) => {
    $('manual-complete').checked = false;
    manualText = null;
    try { const file = event.target.files[0]; if (!file || file.size > 16 * 1024 * 1024) throw new Error(); manualText = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer()); configureCSV(); }
    catch (_) { manualRows = null; $('manual-columns').replaceChildren(); $('manual-stages').replaceChildren(); $('manual-import-button').disabled = true; $('manual-file-status').textContent = 'Нужен CSV в UTF-8 размером до 16 МиБ.'; }
  });
  $('manual-import-button').addEventListener('click', async () => {
    try {
      if (!manualRows || !latest || latest.mode !== 'manual' || !$('manual-complete').checked) throw new Error();
      const columns = {};
      for (const field of Object.keys(fields)) { const value = $('manual-column-' + field).value; if (value === '') throw new Error(); columns[field] = value === '-1' ? null : Number(value); }
      const outcomes = stageControls.map((s) => { if (!s.outcome.value || s.order.value === '') throw new Error(); return { pipeline: s.pipeline, stage: s.stage, outcome: s.outcome.value, sort_order: Number(s.order.value) }; });
      const snapshot = $('manual-snapshot').value;
      if (!snapshot) throw new Error();
      const mapping = { version: 1, delimiter: delimiter(), scope: $('manual-scope').value, currency: $('manual-currency').value, timezone: $('manual-timezone').value, snapshot_at: new Date(snapshot + 'Z').toISOString().replace('.000Z', 'Z'), complete: true, columns, timestamp_format: $('manual-time-format').value, decimal_separator: $('manual-decimal').value, outcomes };
      $('manual-import-button').disabled = true; $('manual-notice').textContent = 'Проверяем и загружаем…';
      await api('/api/manual-import', { csv: manualText, mapping });
      $('manual-notice').textContent = 'Данные загружены. Для обновления выберите следующий полный CSV.';
      await refresh();
    } catch (error) {
      const reason = {
        csv_invalid_money: 'Проверьте колонку бюджета и десятичный разделитель. Суммы должны быть точными, без пробелов и символов валюты.',
        csv_invalid_dates: 'Проверьте формат дат, часовой пояс и порядок создания, изменения и закрытия.',
        csv_unknown_stage: 'Для каждого этапа нужно выбрать исход. В файле есть этап без сопоставления.',
        csv_too_large: 'Превышен предел файла, строк, колонок, длины ячейки или справочников.',
        csv_invalid: 'Проверьте CSV: заголовки, кавычки, число колонок и уникальность ID сделок.',
        csv_mapping_invalid: 'Проверьте выбранные колонки, исходы этапов, дату данных и настройки выгрузки.',
        manual_binding_mismatch: 'Эта витрина привязана к другому коду набора, валюте или часовому поясу. Сохраните прежние настройки или создайте другую витрину.',
        runtime_busy: 'Другая загрузка уже выполняется. Дождитесь её завершения.',
      }[error.message] || 'Проверьте колонки, настройки и подтверждение полной выгрузки.';
      $('manual-notice').textContent = 'Загрузка не выполнена. ' + reason + ' Предыдущая витрина сохранена.';
    }
    finally { $('manual-import-button').disabled = !manualRows; }
  });
  refresh(); setInterval(refresh, 2000);
})();
