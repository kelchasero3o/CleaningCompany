(() => {
  "use strict";

  const app = document.getElementById("app");
  const toast = document.getElementById("toast");
  const today = new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10);
  const state = {
    user: null, view: "dashboard", status: "", scope: "week", busy: false,
    clientArchiveView: false,
    inventoryAnalytics: { period: "week", anchor: today, itemIds: [] }
  };
  const roleNames = { ceo: "CEO", admin: "Администратор", manager: "Менеджер", cleaner: "Клинер" };
  const viewNames = {
    dashboard: "Обзор", orders: "Заказы", clients: "Клиенты", inventory: "Склад",
    users: "Пользователи", approvals: "Заявки на повышение",
    audit: "Журнал действий", account: "Мой аккаунт"
  };
  const statusNames = {
    new: "Новый", assigned: "Назначен", on_the_way: "В пути",
    in_progress: "В работе", completed: "Выполнен", cancelled: "Отменён"
  };
  const serviceNames = { standard: "Поддерживающая", deep: "Генеральная", after_repair: "После ремонта" };

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);
  }

  function money(value) {
    return new Intl.NumberFormat("ru-RU", { style: "currency", currency: "RUB", maximumFractionDigits: 0 })
      .format(Number(value || 0));
  }

  function dateTime(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.valueOf())) return escapeHtml(value);
    return new Intl.DateTimeFormat("ru-RU", { dateStyle: "medium", timeStyle: "short" }).format(date);
  }

  function csrfToken() {
    const prefix = "CSRF-TOKEN=";
    const item = document.cookie.split("; ").find(cookie => cookie.startsWith(prefix));
    return item ? decodeURIComponent(item.slice(prefix.length)) : "";
  }

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (options.body !== undefined && !(options.body instanceof FormData)) {
      headers.set("Content-Type", "application/json");
      options.body = JSON.stringify(options.body);
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const csrf = csrfToken();
      if (csrf) headers.set("X-CSRF-Token", csrf);
    }
    const response = await fetch(`/api${path}`, {
      ...options, method, headers, credentials: "same-origin", cache: "no-store"
    });
    const text = await response.text();
    let data = {};
    if (text) {
      try { data = JSON.parse(text); } catch { data = { error: "Сервер вернул некорректный ответ" }; }
    }
    if (!response.ok) {
      const error = new Error(data.error || `Ошибка ${response.status}`);
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function notify(message, error = false) {
    toast.textContent = message;
    toast.classList.toggle("error", error);
    toast.classList.add("visible");
    clearTimeout(notify.timer);
    notify.timer = setTimeout(() => toast.classList.remove("visible"), 3800);
  }

  function passwordField(id, name, label, autocomplete, minLength = 1) {
    return `<div class="field">
      <label for="${escapeHtml(id)}">${escapeHtml(label)}</label>
      <div class="password-control">
        <input id="${escapeHtml(id)}" name="${escapeHtml(name)}" type="password"
          autocomplete="${escapeHtml(autocomplete)}" required minlength="${minLength}" maxlength="128">
        <button class="button button-secondary button-small password-toggle" type="button"
          data-action="toggle-password" data-target="${escapeHtml(id)}" aria-label="Показать пароль" aria-pressed="false">Показать</button>
      </div>
    </div>`;
  }

  function showLogin(message = "", mode = "login") {
    state.user = null;
    const registering = mode === "register";
    app.innerHTML = `
      <main class="login-wrap">
        <section class="login-card">
          <div class="brand"><img class="brand-logo" src="/assets/CuperCleaner.png" alt=""><div>CuperCleaner<small>Управление клининговой компанией</small></div></div>
          <h1>${registering ? "Регистрация" : "Войти в систему"}</h1>
          <p>${registering ? "Создайте аккаунт сотрудника" : "Рабочее пространство команды"}</p>
          ${message ? `<div class="notice">${escapeHtml(message)}</div>` : ""}
          ${registering ? `<form data-form="register" class="grid">
            <div class="field"><label for="register-full-name">ФИО</label><input id="register-full-name" name="fullName" autocomplete="name" required maxlength="160"></div>
            <div class="field"><label for="register-name">Логин</label><input id="register-name" name="username" autocomplete="username" required minlength="3" maxlength="80" pattern="[A-Za-z0-9._-]+"></div>
            <div class="field"><label for="register-role">Желаемая роль</label><select id="register-role" name="requestedRole">
              <option value="cleaner">Клинер — сразу</option>
              <option value="manager">Менеджер — после аппрува CEO</option>
              <option value="admin">Администратор — после аппрува CEO</option>
            </select><span class="field-help">До решения CEO аккаунт работает с правами клинера.</span></div>
            ${passwordField("register-password", "password", "Пароль (не менее 12 символов)", "new-password", 12)}
            ${passwordField("register-confirm-password", "confirmPassword", "Повторите пароль", "new-password", 12)}
            <div class="form-error" id="login-error"></div>
            <button class="button button-primary" type="submit">Зарегистрироваться</button>
          </form>` : `<form data-form="login" class="grid">
            <div class="field"><label for="login-name">Логин</label><input id="login-name" name="username" autocomplete="username" required maxlength="80"></div>
            ${passwordField("login-password", "password", "Пароль", "current-password")}
            <div class="form-error" id="login-error"></div>
            <button class="button button-primary" type="submit">Войти</button>
          </form>`}
          <button class="link-button" type="button" data-action="${registering ? "show-login" : "show-register"}">
            ${registering ? "Уже есть аккаунт? Войти" : "Создать аккаунт"}
          </button>
          ${registering ? "" : '<p class="small muted login-note">Сессия сохраняется в этом браузере.</p>'}
        </section>
      </main>`;
  }

  function navItems() {
    const common = ["dashboard", "orders", "inventory", "account"];
    if (state.user.role === "manager") return [...common.slice(0, 2), "clients", "inventory", "account"];
    if (state.user.role === "admin") return [...common.slice(0, 2), "clients", "inventory", "users", "audit", "account"];
    if (state.user.role === "ceo") return [...common.slice(0, 2), "clients", "inventory", "users", "approvals", "audit", "account"];
    return common;
  }

  function shell() {
    if (!state.user) return;
    if (state.user.mustChangePassword && state.view !== "account") state.view = "account";
    const links = navItems().map(view => `
      <button class="nav-button ${state.view === view ? "active" : ""}" type="button" data-view="${view}">
        ${escapeHtml(viewNames[view])}
      </button>`).join("");
    app.innerHTML = `
      <header class="app-header">
        <div class="brand"><img class="brand-logo" src="/assets/CuperCleaner.png" alt=""><div>CuperCleaner<small>Операционная панель</small></div></div>
        <div class="header-right">
          <div class="user-chip"><strong>${escapeHtml(state.user.fullName)}</strong><span>${escapeHtml(roleNames[state.user.role])}</span></div>
          <button class="button button-secondary button-small" type="button" data-action="logout">Выйти</button>
        </div>
      </header>
      <main class="layout">
        <nav class="nav-bar" aria-label="Основная навигация">${links}</nav>
        <section id="page-content"><div class="loading-screen compact-loading"><p>Загружаем данные…</p></div></section>
      </main>`;
    renderView();
  }

  function heading(title, description = "", actions = "") {
    return `<div class="page-heading"><div><h1>${escapeHtml(title)}</h1>${description ? `<p>${escapeHtml(description)}</p>` : ""}</div>${actions ? `<div class="heading-actions">${actions}</div>` : ""}</div>`;
  }

  function statCard(label, value, hint = "") {
    return `<article class="stat-card"><span class="stat-label">${escapeHtml(label)}</span><strong class="stat-value">${escapeHtml(value)}</strong><span class="stat-hint">${escapeHtml(hint)}</span></article>`;
  }

  async function renderView() {
    const target = document.getElementById("page-content");
    if (!target || !state.user) return;
    target.innerHTML = '<div class="loading-screen compact-loading"><p>Загружаем данные…</p></div>';
    try {
      if (state.view === "dashboard") target.innerHTML = await dashboardPage();
      else if (state.view === "orders") target.innerHTML = await ordersPage();
      else if (state.view === "clients") target.innerHTML = await clientsPage();
      else if (state.view === "inventory") target.innerHTML = await inventoryPage();
      else if (state.view === "users") target.innerHTML = await usersPage();
      else if (state.view === "approvals") target.innerHTML = await approvalsPage();
      else if (state.view === "audit") target.innerHTML = await auditPage();
      else target.innerHTML = accountPage();
    } catch (error) {
      if (error.status === 401) {
        showLogin("Сессия завершена. Войдите снова.");
        return;
      }
      target.innerHTML = `<div class="panel"><h2>Не удалось загрузить данные</h2><p class="muted">${escapeHtml(error.message)}</p><button class="button button-secondary" data-action="refresh">Повторить</button></div>`;
    }
  }

  async function dashboardPage() {
    const stats = await api("/stats");
    const statuses = Array.isArray(stats.ordersByStatus) ? stats.ordersByStatus : [];
    const totalOrders = statuses.reduce((sum, item) => sum + Number(item.count || 0), 0);
    const lowStock = Number(stats.lowStockItems || 0);
    const statusRows = statuses.map(item => `<tr><td>${escapeHtml(statusNames[item.status] || item.status)}</td><td>${escapeHtml(item.count)}</td></tr>`).join("");
    const recent = (stats.recentOrders || []).map(order => `
      <tr><td><span class="primary-cell">Заказ #${escapeHtml(order.id)}</span><span class="secondary-cell">${escapeHtml(order.clientName)}</span></td>
      <td>${escapeHtml(dateTime(order.scheduledAt))}</td><td>${escapeHtml(order.cleanerName || "Не назначен")}</td>
      <td><span class="status status-${escapeHtml(order.status)}">${escapeHtml(statusNames[order.status] || order.status)}</span></td></tr>`).join("");
    const manager = state.user.role !== "cleaner";
    const requestNotice = state.user.role === "cleaner" && state.user.roleRequestStatus === "pending"
      ? `<div class="notice">Заявка на роль «${escapeHtml(roleNames[state.user.requestedRole] || state.user.requestedRole)}» ожидает решения CEO. Пока доступны права клинера.</div>`
      : "";
    return `${heading("Обзор", `Здравствуйте, ${state.user.fullName}. Вот актуальная картина по работе.`)}
      ${requestNotice}
      <div class="grid stats-grid">
        ${statCard("Заказов в системе", totalOrders, "По всем статусам")}
        ${manager ? statCard("Активные клиенты", stats.activeClients || 0, "Не в архиве") : statCard("Мои заказы", totalOrders, "Назначенные вам")}
        ${manager ? statCard("Активные клинеры", stats.activeCleaners || 0, "Могут получать заказы") : statCard("Выполнено", statuses.find(x => x.status === "completed")?.count || 0, "Ваши завершённые заказы")}
        ${manager ? statCard("Низкий запас", lowStock, lowStock ? "Требуют пополнения" : "Все позиции в норме") : statCard("Роль", roleNames[state.user.role], "Доступ ограничен назначениями")}
      </div>
      <div class="grid two-column">
        <section class="panel"><h2>${manager ? "Последние заказы" : "Мои заказы по статусам"}</h2>
          ${manager ? (recent ? `<div class="table-wrap"><table><thead><tr><th>Заказ</th><th>Дата</th><th>Клинер</th><th>Статус</th></tr></thead><tbody>${recent}</tbody></table></div>` : emptyState("Заказов пока нет", "Создайте первый заказ в разделе «Заказы»."))
            : (statusRows ? `<div class="table-wrap"><table><thead><tr><th>Статус</th><th>Количество</th></tr></thead><tbody>${statusRows}</tbody></table></div>` : emptyState("Пока нет назначенных заказов", "Новые задания появятся здесь."))}
        </section>
        <section class="panel"><h2>Быстрые действия</h2><p class="muted small">Управляйте ежедневными задачами команды в одном месте.</p>
          <div class="grid">
            <button class="button button-secondary" type="button" data-view="orders">Открыть заказы</button>
            ${manager ? '<button class="button button-secondary" type="button" data-view="inventory">Проверить склад</button>' : ""}
            ${state.user.role === "admin" ? '<button class="button button-secondary" type="button" data-view="users">Управление пользователями</button>' : ""}
          </div>
        </section>
      </div>`;
  }

  function emptyState(title, message) {
    return `<div class="empty-state"><strong>${escapeHtml(title)}</strong>${escapeHtml(message)}</div>`;
  }

  async function ordersPage() {
    const query = new URLSearchParams();
    if (state.status) query.set("status", state.status);
    query.set("scope", state.scope);
    const [orders, inventory, cleaners, clients] = await Promise.all([
      api(`/orders?${query}`),
      api("/inventory"),
      state.user.role !== "cleaner" ? api("/cleaners") : Promise.resolve([]),
      state.user.role !== "cleaner" ? api("/clients") : Promise.resolve([])
    ]);
    const manager = state.user.role !== "cleaner";
    const filter = `<select id="orders-status"><option value="">Все статусы</option>${Object.entries(statusNames).map(([key, name]) => `<option value="${key}" ${state.status === key ? "selected" : ""}>${name}</option>`).join("")}</select>
      <select id="orders-scope"><option value="today" ${state.scope === "today" ? "selected" : ""}>Сегодня</option><option value="week" ${state.scope === "week" ? "selected" : ""}>Эта неделя</option><option value="all" ${state.scope === "all" ? "selected" : ""}>Все даты</option></select>`;
    let createForm = "";
    if (manager) {
      const clientOptions = clients.map(c => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)} · ${escapeHtml(c.phone)}</option>`).join("");
      const cleanerOptions = cleaners.map(c => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.fullName)}</option>`).join("");
      createForm = `<details class="accordion"><summary>＋ Оформить новый заказ</summary><div class="accordion-content">
        ${clients.length ? "" : '<div class="notice">Сначала добавьте клиента в разделе «Клиенты».</div>'}
        <form data-form="order-create" class="form-grid">
          <div class="field"><label>Клиент</label><select name="clientId" required>${clientOptions}</select></div>
          <div class="field"><label>Тип уборки</label><select name="serviceType"><option value="standard">Поддерживающая</option><option value="deep">Генеральная</option><option value="after_repair">После ремонта</option></select></div>
          <div class="field"><label>Дата и время</label><input type="datetime-local" name="scheduledAt" required></div>
          <div class="field"><label>Длительность, минут</label><input type="number" name="durationMinutes" min="30" max="1440" value="120" required></div>
          <div class="field"><label>Площадь, м²</label><input type="number" name="areaSqm" min="1" step="0.1" required></div>
          <div class="field"><label>Назначить клинера</label><select name="cleanerId"><option value="">Пока не назначать</option>${cleanerOptions}</select></div>
          <div class="field"><label>Адрес (если отличается от карточки)</label><input name="address" maxlength="300"></div>
          <div class="field"><label>Оценочная стоимость, ₽ (необязательно)</label><input type="number" name="estimatedPrice" min="0" step="0.01" placeholder="Рассчитать по тарифу"></div>
          <div class="field span-2"><label>Особые пожелания</label><textarea name="specialRequests" maxlength="2000"></textarea></div>
          <div class="form-actions span-2"><button class="button button-primary" type="submit" ${clients.length ? "" : "disabled"}>Создать заказ</button><span class="field-help">По умолчанию цена рассчитывается из площади и тарифа.</span></div>
        </form></div></details>`;
    }
    const rows = orders.map(order => {
      const assignment = manager ? `<form data-form="order-assign" data-id="${escapeHtml(order.id)}" class="table-form">
        <select class="inline-select" name="cleanerId"><option value="">Выбрать клинера</option>
        ${cleaners.map(c => `<option value="${escapeHtml(c.id)}" ${String(c.id) === String(order.cleanerId) ? "selected" : ""}>${escapeHtml(c.fullName)}</option>`).join("")}</select>
        <button class="button button-secondary button-small" type="submit">Назначить</button></form>` : escapeHtml(order.cleanerName || "—");
      const availableStatuses = ["completed", "cancelled"].includes(order.status) ? []
        : state.user.role === "cleaner"
          ? ({ assigned: ["on_the_way"], on_the_way: ["in_progress"], in_progress: ["completed"] }[order.status] || [])
          : Object.keys(statusNames);
      const statusControl = availableStatuses.length
        ? `<form data-form="order-status" data-id="${escapeHtml(order.id)}" class="table-form"><select class="inline-select" name="status">${availableStatuses.map(s => `<option value="${s}">${statusNames[s]}</option>`).join("")}</select><button class="button button-secondary button-small" type="submit">Изменить</button></form>`
        : `<span class="status status-${escapeHtml(order.status)}">${escapeHtml(statusNames[order.status] || order.status)}</span>`;
      const consumption = ["assigned", "on_the_way", "in_progress", "completed"].includes(order.status) && inventory.length
        ? `<details class="details-row"><summary>Расходники</summary><form data-form="consumption" data-id="${escapeHtml(order.id)}" class="table-form">
             <select class="inline-select" name="itemId">${inventory.map(i => `<option value="${escapeHtml(i.id)}">${escapeHtml(i.name)} (${escapeHtml(i.unit)})</option>`).join("")}</select>
             <input name="quantity" type="number" min="0.001" step="0.001" placeholder="Кол-во" required>
             <button class="button button-secondary button-small" type="submit">Списать</button></form></details>` : "";
      return `<tr>
        <td><span class="primary-cell">#${escapeHtml(order.id)} · ${escapeHtml(order.clientName)}</span><span class="secondary-cell">${escapeHtml(order.clientPhone || "")}</span></td>
        <td>${escapeHtml(dateTime(order.scheduledAt))}<span class="secondary-cell">${escapeHtml(order.durationMinutes)} мин · ${escapeHtml(order.areaSqm)} м²</span></td>
        <td>${escapeHtml(serviceNames[order.serviceType] || order.serviceType)}<span class="secondary-cell">${escapeHtml(money(order.estimatedPrice))}</span></td>
        <td>${assignment}</td>
        <td>${statusControl}</td>
        <td>
          <details class="details-row"><summary>Подробнее</summary><div class="details-content"><strong>Адрес:</strong> ${escapeHtml(order.address)}\n<strong>Пожелания:</strong> ${escapeHtml(order.specialRequests || "—")}</div></details>
          <details class="order-notes-details"><summary>Примечания об уборке</summary>
            <button class="button button-secondary button-small" type="button" data-action="load-order-notes"
              data-id="${escapeHtml(order.id)}" data-status="${escapeHtml(order.status)}">Показать историю и добавить примечание</button>
            <div class="order-notes-panel" id="order-notes-${escapeHtml(order.id)}"></div>
          </details>
          ${consumption}
        </td>
      </tr>`;
    }).join("");
    return `${heading("Заказы", "Расписание, исполнители и ход выполнения работ.", `<a class="button button-secondary button-small" href="/api-docs.html">REST API</a>`)}
      ${createForm}
      <div class="toolbar toolbar-spaced"><span class="field-label">Фильтры</span>${filter}</div>
      <section class="table-panel"><div class="table-wrap"><table>
        <thead><tr><th>Заказ / клиент</th><th>Дата и параметры</th><th>Услуга</th><th>Исполнитель</th><th>Статус</th><th>Детали / расходники</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="6">${emptyState("Заказов не найдено", "Измените фильтры или создайте заказ.")}</td></tr>`}</tbody>
      </table></div></section>`;
  }

  async function loadOrderNotes(orderId, orderStatus) {
    const target = document.getElementById(`order-notes-${orderId}`);
    if (!target) return;
    target.innerHTML = '<p class="muted small">Загружаем примечания…</p>';
    const notes = await api(`/orders/${orderId}/notes`);
    const items = notes.map(note => `<article class="order-note">
      <div class="order-note-heading">
        <strong>${note.kind === "cleaner_report" ? "Отчёт клинера" : "Оценка менеджера"}</strong>
        <span>${escapeHtml(note.authorName)} · ${escapeHtml(dateTime(note.createdAt))}</span>
      </div>
      <p>${escapeHtml(note.content)}</p>
    </article>`).join("");
    const canAdd = orderStatus === "completed" &&
      ["cleaner", "manager", "admin", "ceo"].includes(state.user.role);
    const form = canAdd ? `<form data-form="order-note" data-id="${escapeHtml(orderId)}"
        data-status="${escapeHtml(orderStatus)}" class="order-note-form">
        <label for="order-note-${escapeHtml(orderId)}">${state.user.role === "cleaner" ? "Что было сделано?" : "Оценка работы клинера"}</label>
        <textarea id="order-note-${escapeHtml(orderId)}" name="content" required minlength="2" maxlength="3000"></textarea>
        <button class="button button-secondary button-small" type="submit">Добавить примечание</button>
      </form>` : orderStatus === "completed"
        ? '<p class="field-help">Для добавления примечаний недостаточно прав.</p>'
        : '<p class="field-help">Примечания можно добавлять после завершения уборки.</p>';
    target.innerHTML = `${items || '<p class="muted small">Примечаний пока нет.</p>'}${form}`;
  }

  async function clientsPage() {
    const archived = state.clientArchiveView;
    const clients = await api(`/clients?archived=${archived}`);
    const cards = clients.map(c => `<article class="client-card">
      <h3>${escapeHtml(c.name)} <span class="role-pill">${c.kind === "business" ? "Компания" : "Частное лицо"}</span></h3>
      <p>${escapeHtml(c.phone)}${c.email ? ` · ${escapeHtml(c.email)}` : ""}</p><p>${escapeHtml(c.address)}</p>
      ${c.notes ? `<p>${escapeHtml(c.notes)}</p>` : ""}
      ${archived
        ? `<button class="button button-primary button-small" type="button" data-action="restore-client" data-id="${escapeHtml(c.id)}">Восстановить</button>`
        : `<details><summary>Изменить карточку</summary><form data-form="client-edit" data-id="${escapeHtml(c.id)}" class="form-grid client-edit">
          <div class="field"><label>Тип</label><select name="kind"><option value="private" ${c.kind === "private" ? "selected" : ""}>Частное лицо</option><option value="business" ${c.kind === "business" ? "selected" : ""}>Компания</option></select></div>
          <div class="field"><label>Имя / компания</label><input name="name" value="${escapeHtml(c.name)}" required maxlength="160"></div>
          <div class="field"><label>Телефон</label><input name="phone" value="${escapeHtml(c.phone)}" required maxlength="50"></div>
          <div class="field"><label>Email</label><input name="email" type="email" value="${escapeHtml(c.email || "")}" maxlength="254"></div>
          <div class="field span-2"><label>Адрес</label><input name="address" value="${escapeHtml(c.address)}" required maxlength="300"></div>
          <div class="field span-2"><label>Заметки</label><textarea name="notes" maxlength="2000">${escapeHtml(c.notes || "")}</textarea></div>
          <div class="form-actions span-2"><button class="button button-primary button-small" type="submit">Сохранить</button><button class="button button-danger button-small" type="button" data-action="archive-client" data-id="${escapeHtml(c.id)}">Архивировать</button></div>
        </form></details>`}
    </article>`).join("");
    const archiveTabs = `<div class="toolbar archive-tabs" role="group" aria-label="Состояние клиентов">
      <button class="button ${archived ? "button-secondary" : "button-primary"} button-small" type="button" data-action="client-view-active">Активные</button>
      <button class="button ${archived ? "button-primary" : "button-secondary"} button-small" type="button" data-action="client-view-archived">Архив</button>
    </div>`;
    const createForm = !archived ? `<details class="accordion"><summary>＋ Добавить клиента</summary><div class="accordion-content">
        <form data-form="client-create" class="form-grid">
          <div class="field"><label>Тип клиента</label><select name="kind"><option value="private">Частное лицо</option><option value="business">Компания</option></select></div>
          <div class="field"><label>Имя / компания</label><input name="name" required maxlength="160"></div>
          <div class="field"><label>Телефон</label><input name="phone" required maxlength="50"></div>
          <div class="field"><label>Email</label><input name="email" type="email" maxlength="254"></div>
          <div class="field span-2"><label>Адрес</label><input name="address" required maxlength="300"></div>
          <div class="field span-2"><label>Заметки</label><textarea name="notes" maxlength="2000"></textarea></div>
          <div class="form-actions span-2"><button class="button button-primary" type="submit">Создать карточку</button></div>
        </form></div></details>
      ` : "";
    return `${heading(archived ? "Архив клиентов" : "Клиенты", archived ? "Архивированные карточки можно восстановить без потери истории заказов." : "Карточки частных клиентов и организаций.")}
      ${archiveTabs}${createForm}
      ${cards ? `<div class="client-list">${cards}</div>` : emptyState(archived ? "Архив пуст" : "Клиентов пока нет", archived ? "Архивированные карточки появятся здесь." : "Добавьте первую карточку клиента.")}`;
  }

  function analyticsBucketLabel(value, period) {
    const date = new Date(value);
    if (Number.isNaN(date.valueOf())) return "—";
    if (period === "day") {
      return new Intl.DateTimeFormat("ru-RU", { hour: "2-digit" }).format(date);
    }
    if (period === "year") {
      return new Intl.DateTimeFormat("ru-RU", { month: "short" }).format(date);
    }
    return new Intl.DateTimeFormat("ru-RU", { day: "2-digit", month: "2-digit" }).format(date);
  }

  function renderInventoryAnalytics(data) {
    const rows = data.rows || [];
    if (!rows.length) {
      return emptyState("Списаний за выбранный период нет", "Выберите другой период или позиции склада.");
    }
    const grouped = new Map();
    for (const row of rows) {
      const key = String(row.itemId);
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key).push(row);
    }
    return [...grouped.values()].map(itemRows => {
      const item = itemRows[0];
      const max = Math.max(...itemRows.map(row => Number(row.quantity)), 0);
      const bars = itemRows.map(row => {
        const quantity = Number(row.quantity);
        const height = max > 0 ? Math.max(2, Math.round(78 * quantity / max)) : 0;
        const y = 88 - height;
        const label = analyticsBucketLabel(row.bucket, data.period);
        const formatted = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 3 }).format(quantity);
        return `<div class="bar-column" title="${escapeHtml(label)} — ${escapeHtml(formatted)} ${escapeHtml(item.unit)}">
          <span class="bar-value">${escapeHtml(formatted)}</span>
          <svg class="bar-svg" viewBox="0 0 48 116" role="img" aria-label="${escapeHtml(label)}: ${escapeHtml(formatted)} ${escapeHtml(item.unit)}">
            <line x1="3" y1="89" x2="45" y2="89" stroke="#dbe4f3" stroke-width="1"></line>
            <rect x="11" y="${y}" width="26" height="${height}" rx="4" fill="#0c53e0"></rect>
            <text x="24" y="108" text-anchor="middle">${escapeHtml(label)}</text>
          </svg>
        </div>`;
      }).join("");
      return `<article class="chart-panel">
        <h3>${escapeHtml(item.itemName)} <span class="muted">(${escapeHtml(item.unit)})</span></h3>
        <div class="bar-chart">${bars}</div>
      </article>`;
    }).join("");
  }

  async function inventoryPage() {
    const analyticsState = state.inventoryAnalytics;
    const analyticsQuery = new URLSearchParams({
      period: analyticsState.period,
      anchor: analyticsState.anchor
    });
    if (analyticsState.itemIds.length) {
      analyticsQuery.set("itemIds", analyticsState.itemIds.join(","));
    }
    const [items, movements, analytics] = await Promise.all([
      api("/inventory"),
      state.user.role !== "cleaner" ? api("/inventory/movements?limit=20") : Promise.resolve([]),
      api(`/inventory/analytics?${analyticsQuery}`)
    ]);
    const selectedIds = new Set(analyticsState.itemIds.map(String));
    const rows = items.map(item => `<tr>
      <td><span class="primary-cell">${escapeHtml(item.name)}</span><span class="secondary-cell">${escapeHtml(item.category)}</span></td>
      <td>${escapeHtml(item.quantity)} ${escapeHtml(item.unit)}</td>
      <td>${escapeHtml(item.minQuantity)} ${escapeHtml(item.unit)}</td>
      <td>${item.lowStock ? '<span class="low-stock">Нужно пополнить</span>' : '<span class="status status-completed">В норме</span>'}</td>
      ${state.user.role !== "cleaner" ? `<td><details class="details-row"><summary>Изменить карточку</summary>
        <form data-form="inventory-edit" data-id="${escapeHtml(item.id)}" class="table-form inventory-edit-form">
          <input name="name" value="${escapeHtml(item.name)}" aria-label="Наименование" required maxlength="160">
          <select name="category" aria-label="Категория"><option value="chemical" ${item.category === "chemical" ? "selected" : ""}>Химия</option><option value="equipment" ${item.category === "equipment" ? "selected" : ""}>Инвентарь</option><option value="other" ${item.category === "other" ? "selected" : ""}>Другое</option></select>
          <input name="unit" value="${escapeHtml(item.unit)}" aria-label="Единица измерения" required maxlength="30">
          <input name="minQuantity" type="number" min="0" step="0.001" value="${escapeHtml(item.minQuantity)}" aria-label="Минимальный запас" required>
          <button class="button button-secondary button-small" type="submit">Сохранить</button>
        </form></details>
        <form data-form="inventory-adjust" data-id="${escapeHtml(item.id)}" class="table-form">
        <input name="delta" type="number" step="0.001" placeholder="+ / −" required>
        <input name="reason" type="text" maxlength="500" placeholder="Причина" required>
        <button class="button button-secondary button-small" type="submit">Остаток</button></form></td>` : ""}
    </tr>`).join("");
    const createForm = state.user.role !== "cleaner" ? `<details class="accordion"><summary>＋ Добавить позицию</summary><div class="accordion-content">
      <form data-form="inventory-create" class="form-grid">
        <div class="field"><label>Наименование</label><input name="name" required maxlength="160"></div>
        <div class="field"><label>Категория</label><select name="category"><option value="chemical">Химия</option><option value="equipment">Инвентарь</option><option value="other">Другое</option></select></div>
        <div class="field"><label>Единица измерения</label><input name="unit" placeholder="шт., л, кг" required maxlength="30"></div>
        <div class="field"><label>Начальный остаток</label><input name="quantity" type="number" min="0" step="0.001" value="0" required></div>
        <div class="field"><label>Минимальный запас</label><input name="minQuantity" type="number" min="0" step="0.001" value="0" required></div>
        <div class="form-actions"><button class="button button-primary" type="submit">Добавить позицию</button></div>
      </form></div></details>` : "";
    const productOptions = items.map(item => `<label class="product-option">
      <input type="checkbox" name="itemIds" value="${escapeHtml(item.id)}" ${selectedIds.has(String(item.id)) ? "checked" : ""}>
      <span>${escapeHtml(item.name)} <span class="muted">(${escapeHtml(item.unit)})</span></span>
    </label>`).join("");
    const movementRows = movements.map(m => `<tr><td>${escapeHtml(dateTime(m.createdAt))}</td><td>${escapeHtml(m.itemName)}</td>
      <td class="${Number(m.delta) < 0 ? "low-stock" : ""}">${Number(m.delta) > 0 ? "+" : ""}${escapeHtml(m.delta)}</td>
      <td>${escapeHtml(m.reason)}</td><td>${escapeHtml(m.actorName || "Система")}</td></tr>`).join("");
    return `${heading("Склад", "Остатки, аналитика расхода, минимальные запасы и журнал движений.")}
      ${createForm}
      <section class="table-panel"><div class="table-wrap"><table>
        <thead><tr><th>Позиция</th><th>Остаток</th><th>Минимум</th><th>Состояние</th>${state.user.role !== "cleaner" ? "<th>Корректировка</th>" : ""}</tr></thead>
        <tbody>${rows || `<tr><td colspan="5">${emptyState("Склад пуст", "Добавьте первую позицию инвентаря.")}</td></tr>`}</tbody>
      </table></div></section>
      <section class="panel analytics-panel">
        <h2>Аналитика расхода</h2>
        <p class="muted small">Показываются все отрицательные движения: списания по заказам и со склада. Поступления не учитываются; разные единицы измерения отображаются отдельно.</p>
        <form data-form="inventory-analytics" class="analytics-controls">
          <div class="field"><label for="analytics-period">Период</label>
            <select id="analytics-period" name="period">
              <option value="day" ${analyticsState.period === "day" ? "selected" : ""}>День</option>
              <option value="week" ${analyticsState.period === "week" ? "selected" : ""}>Неделя</option>
              <option value="month" ${analyticsState.period === "month" ? "selected" : ""}>Месяц</option>
              <option value="year" ${analyticsState.period === "year" ? "selected" : ""}>Год</option>
            </select>
          </div>
          <div class="field"><label for="analytics-anchor">Дата внутри периода</label>
            <input id="analytics-anchor" type="date" name="anchor" value="${escapeHtml(analyticsState.anchor)}" required>
          </div>
          <details class="analytics-product-picker">
            <summary>Выбрать позиции (${analyticsState.itemIds.length ? analyticsState.itemIds.length : "все"})</summary>
            <div class="product-options">${productOptions || '<span class="muted">Склад пока пуст.</span>'}</div>
            <p class="field-help">Если ничего не выбрано, учитываются все позиции с расходом.</p>
          </details>
          <button class="button button-primary button-small" type="submit">Показать</button>
        </form>
        <div class="analytics-chart-grid">${renderInventoryAnalytics(analytics)}</div>
      </section>
      ${state.user.role !== "cleaner" ? `<h2 class="section-title">Последние движения</h2>
        <section class="table-panel"><div class="table-wrap"><table><thead><tr><th>Дата</th><th>Позиция</th><th>Изменение</th><th>Причина</th><th>Пользователь</th></tr></thead><tbody>
        ${movementRows || `<tr><td colspan="5" class="muted">Движений пока нет</td></tr>`}</tbody></table></div></section>` : ""}`;
  }

  async function usersPage() {
    const users = await api("/users");
    const rows = users.map(user => {
      const protectedCeo = user.role === "ceo";
      const controls = protectedCeo
        ? '<span class="small muted">Главная учётная запись</span>'
        : `<div class="table-actions">
            ${state.user.role === "ceo" ? `<form data-form="user-role" data-id="${escapeHtml(user.id)}" class="table-form">
              <select class="inline-select" name="role">${["cleaner", "manager", "admin"].map(key => `<option value="${key}" ${user.role === key ? "selected" : ""}>${escapeHtml(roleNames[key])}</option>`).join("")}</select>
              <button class="button button-secondary button-small" type="submit">Роль</button></form>` : ""}
            <button class="button button-secondary button-small" data-action="user-active" data-id="${escapeHtml(user.id)}" data-active="${!user.active}">${user.active ? "Заблокировать" : "Разблокировать"}</button>
            <button class="button button-secondary button-small" data-action="user-reset" data-id="${escapeHtml(user.id)}">Сбросить пароль</button>
          </div>`;
      return `<tr class="${user.active ? "" : "user-disabled"}">
        <td><span class="primary-cell">${escapeHtml(user.fullName)}</span><span class="secondary-cell">${escapeHtml(user.username)}</span></td>
        <td><span class="role-pill role-${escapeHtml(user.role)}">${escapeHtml(roleNames[user.role] || user.role)}</span></td>
        <td>${user.active ? '<span class="status status-completed">Активен</span>' : '<span class="status status-cancelled">Заблокирован</span>'}</td>
        <td>${controls}</td></tr>`;
    }).join("");
    const creatableRoles = state.user.role === "ceo"
      ? ["cleaner", "manager", "admin"]
      : ["cleaner"];
    return `${heading("Пользователи", "Создание аккаунтов, роли и доступ сотрудников.")}
      <details class="accordion"><summary>＋ Создать пользователя</summary><div class="accordion-content">
        <form data-form="user-create" class="form-grid">
          <div class="field"><label>Логин</label><input name="username" required minlength="3" maxlength="80" pattern="[A-Za-z0-9._-]+"></div>
          <div class="field"><label>ФИО</label><input name="fullName" required maxlength="160"></div>
          <div class="field"><label>Роль</label><select name="role">${creatableRoles.map(role => `<option value="${role}">${escapeHtml(roleNames[role])}</option>`).join("")}</select></div>
          <div class="field"><label>Пароль (необязательно)</label><input name="password" type="password" minlength="12" maxlength="128" placeholder="Автоматически сгенерировать"></div>
          <div class="form-actions span-2"><button class="button button-primary" type="submit">Создать аккаунт</button><span class="field-help">Новый сотрудник должен сменить временный пароль при первом входе.</span></div>
        </form></div></details>
      <section class="table-panel"><div class="table-wrap"><table><thead><tr><th>Пользователь</th><th>Роль</th><th>Доступ</th><th>Управление</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="4">${emptyState("Пользователей нет", "")}</td></tr>`}</tbody></table></div></section>`;
  }

  async function auditPage() {
    const events = await api("/audit?limit=150");
    const rows = events.map(event => `<tr><td>${escapeHtml(dateTime(event.createdAt))}</td>
      <td><span class="primary-cell">${escapeHtml(event.action)}</span><span class="secondary-cell">${escapeHtml(event.actorName || "Система")}</span></td>
      <td>${escapeHtml(event.entityType || "—")}${event.entityId ? ` #${escapeHtml(event.entityId)}` : ""}</td>
      <td>${escapeHtml(event.details || "—")}</td><td>${escapeHtml(event.ipAddress || "—")}</td></tr>`).join("");
    return `${heading("Журнал действий", "Аудит входов и важных операций. Секреты и пароли не записываются.")}
      <section class="table-panel"><div class="table-wrap"><table><thead><tr><th>Дата</th><th>Действие / пользователь</th><th>Объект</th><th>Детали</th><th>IP</th></tr></thead>
      <tbody>${rows || `<tr><td colspan="5">${emptyState("Событий пока нет", "")}</td></tr>`}</tbody></table></div></section>`;
  }

  async function approvalsPage() {
    const requests = await api("/role-requests?status=pending");
    const rows = requests.map(request => `<tr>
      <td><span class="primary-cell">${escapeHtml(request.fullName)}</span><span class="secondary-cell">${escapeHtml(request.username)}</span></td>
      <td><span class="role-pill">${escapeHtml(roleNames[request.requestedRole] || request.requestedRole)}</span></td>
      <td>${escapeHtml(dateTime(request.requestedAt))}</td>
      <td>${request.active ? '<span class="status status-completed">Активен</span>' : '<span class="status status-cancelled">Заблокирован</span>'}</td>
      <td class="table-actions">
        <button class="button button-primary button-small" type="button" data-action="role-request-approve" data-id="${escapeHtml(request.id)}" ${request.active ? "" : "disabled"}>Одобрить</button>
        <button class="button button-danger button-small" type="button" data-action="role-request-reject" data-id="${escapeHtml(request.id)}">Отклонить</button>
      </td></tr>`).join("");
    return `${heading("Заявки на повышение", "Только CEO может одобрить повышение роли. До этого пользователь остаётся клинером.")}
      <section class="table-panel"><div class="table-wrap"><table>
        <thead><tr><th>Пользователь</th><th>Запрошенная роль</th><th>Дата заявки</th><th>Аккаунт</th><th>Решение</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="5">${emptyState("Ожидающих заявок нет", "Новые заявки на роли менеджера и администратора появятся здесь.")}</td></tr>`}</tbody>
      </table></div></section>`;
  }

  function accountPage() {
    const forced = state.user.mustChangePassword;
    const roleRequest = state.user.roleRequestStatus === "pending"
      ? `<div class="notice">Заявка на роль «${escapeHtml(roleNames[state.user.requestedRole] || state.user.requestedRole)}» ожидает решения CEO. До аппрува ваша роль — клинер.</div>`
      : state.user.roleRequestStatus === "rejected"
        ? `<div class="notice">Заявка на роль «${escapeHtml(roleNames[state.user.requestedRole] || state.user.requestedRole)}» отклонена. Вы можете отправить новую.</div>`
        : state.user.roleRequestStatus === "approved"
          ? `<div class="notice">Заявка на повышение до роли «${escapeHtml(roleNames[state.user.requestedRole] || state.user.requestedRole)}» одобрена.</div>`
          : "";
    const requestForm = state.user.role === "cleaner" && state.user.roleRequestStatus !== "pending"
      ? `<section class="form-panel account-info-panel"><h2>Запросить повышение роли</h2>
          <form data-form="role-request" class="grid">
            <div class="field"><label for="request-role">Желаемая роль</label><select id="request-role" name="requestedRole"><option value="manager">Менеджер</option><option value="admin">Администратор</option></select></div>
            <button class="button button-secondary" type="submit">Отправить CEO на рассмотрение</button>
          </form>
        </section>` : "";
    return `${heading("Мой аккаунт", "Безопасность учётной записи и смена пароля.")}
      ${forced ? '<div class="notice">Для продолжения работы необходимо заменить временный пароль.</div>' : ""}
      ${roleRequest}
      <section class="form-panel account-form-panel"><h2>Личные данные</h2>
        <form data-form="profile-update" class="grid">
          <div class="field"><label for="profile-full-name">ФИО</label><input id="profile-full-name" name="fullName" value="${escapeHtml(state.user.fullName)}" required maxlength="160" autocomplete="name"></div>
          <button class="button button-secondary" type="submit">Сохранить ФИО</button>
        </form>
      </section>
      <section class="form-panel account-form-panel"><h2>Сменить пароль</h2>
        <form data-form="password-change" class="grid">
          ${passwordField("current-password", "currentPassword", "Текущий пароль", "current-password")}
          ${passwordField("new-password", "newPassword", "Новый пароль (не менее 12 символов)", "new-password", 12)}
          ${passwordField("confirm-new-password", "confirmPassword", "Повторите новый пароль", "new-password", 12)}
          <div class="form-actions"><button class="button button-primary" type="submit">Сохранить пароль</button></div>
        </form>
      </section>
      ${requestForm}
      <section class="panel account-info-panel"><h2>Данные аккаунта</h2>
        <p><span class="muted">Имя:</span> ${escapeHtml(state.user.fullName)}</p>
        <p><span class="muted">Логин:</span> ${escapeHtml(state.user.username)}</p>
        <p><span class="muted">Роль:</span> ${escapeHtml(roleNames[state.user.role])}</p>
        <p class="small muted">Сессия защищена серверной cookie и сохраняется в текущем браузере до истечения срока или отзыва администратором.</p>
      </section>`;
  }

  function formObject(form) {
    return Object.fromEntries(new FormData(form).entries());
  }

  async function handleSubmit(event) {
    const form = event.target.closest("form[data-form]");
    if (!form) return;
    event.preventDefault();
    if (state.busy) return;
    state.busy = true;
    const button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
    const values = formObject(form);
    try {
      switch (form.dataset.form) {
        case "login": {
          const user = await api("/auth/login", { method: "POST", body: values });
          state.user = user;
          state.scope = user.role === "cleaner" ? "week" : "all";
          state.view = user.mustChangePassword ? "account" : "dashboard";
          shell();
          break;
        }
        case "register": {
          if (values.password !== values.confirmPassword) throw new Error("Пароли не совпадают");
          const user = await api("/auth/register", { method: "POST", body: values });
          state.user = user;
          state.scope = "week";
          state.view = "dashboard";
          shell();
          if (values.requestedRole !== "cleaner") {
            notify("Аккаунт создан как клинер. Заявка на повышение отправлена CEO.");
          } else {
            notify("Аккаунт клинера создан");
          }
          break;
        }
        case "client-create":
          await api("/clients", { method: "POST", body: values });
          notify("Карточка клиента создана");
          await renderView();
          break;
        case "client-edit":
          await api(`/clients/${form.dataset.id}`, { method: "PUT", body: values });
          notify("Карточка обновлена");
          await renderView();
          break;
        case "order-create": {
          values.scheduledAt = new Date(values.scheduledAt).toISOString();
          values.clientId = Number(values.clientId);
          values.durationMinutes = Number(values.durationMinutes);
          values.areaSqm = Number(values.areaSqm);
          if (values.cleanerId) values.cleanerId = Number(values.cleanerId); else delete values.cleanerId;
          if (values.estimatedPrice) values.estimatedPrice = Number(values.estimatedPrice); else delete values.estimatedPrice;
          await api("/orders", { method: "POST", body: values });
          notify("Заказ создан");
          await renderView();
          break;
        }
        case "order-assign":
          if (!values.cleanerId) throw new Error("Выберите клинера");
          await api(`/orders/${form.dataset.id}/assign`, { method: "POST", body: { cleanerId: Number(values.cleanerId) } });
          notify("Исполнитель назначен");
          await renderView();
          break;
        case "order-status":
          await api(`/orders/${form.dataset.id}/status`, { method: "PATCH", body: { status: values.status } });
          notify("Статус заказа обновлён");
          await renderView();
          break;
        case "consumption":
          await api(`/orders/${form.dataset.id}/consumption`, { method: "POST", body: {
            items: [{ itemId: Number(values.itemId), quantity: Number(values.quantity) }]
          } });
          notify("Расходник списан со склада");
          await renderView();
          break;
        case "order-note":
          await api(`/orders/${form.dataset.id}/notes`, { method: "POST", body: { content: values.content } });
          notify("Примечание добавлено");
          await loadOrderNotes(form.dataset.id, form.dataset.status);
          break;
        case "inventory-analytics": {
          const formData = new FormData(form);
          state.inventoryAnalytics = {
            period: values.period,
            anchor: values.anchor,
            itemIds: formData.getAll("itemIds").map(Number).filter(Number.isFinite)
          };
          await renderView();
          break;
        }
        case "inventory-create":
          values.quantity = Number(values.quantity);
          values.minQuantity = Number(values.minQuantity);
          await api("/inventory", { method: "POST", body: values });
          notify("Позиция добавлена");
          await renderView();
          break;
        case "inventory-adjust":
          await api(`/inventory/${form.dataset.id}/adjust`, { method: "POST", body: {
            delta: Number(values.delta), reason: values.reason
          } });
          notify("Остаток обновлён");
          await renderView();
          break;
        case "inventory-edit":
          values.minQuantity = Number(values.minQuantity);
          await api(`/inventory/${form.dataset.id}`, { method: "PUT", body: values });
          notify("Параметры складской позиции обновлены");
          await renderView();
          break;
        case "user-create": {
          const result = await api("/users", { method: "POST", body: values });
          notify(result.temporaryPassword
            ? `Аккаунт создан. Передайте временный пароль пользователю:\n${result.temporaryPassword}`
            : "Аккаунт создан. Пользователь должен сменить пароль при первом входе.");
          await renderView();
          break;
        }
        case "user-role":
          await api(`/users/${form.dataset.id}/role`, { method: "PATCH", body: { role: values.role } });
          notify("Роль пользователя обновлена");
          await renderView();
          break;
        case "password-change":
          if (values.newPassword !== values.confirmPassword) throw new Error("Новые пароли не совпадают");
          await api("/auth/change-password", { method: "POST", body: values });
          state.user.mustChangePassword = false;
          state.view = "dashboard";
          notify("Пароль успешно изменён");
          shell();
          break;
        case "profile-update":
          await api("/auth/profile", { method: "PATCH", body: values });
          state.user.fullName = values.fullName;
          notify("ФИО обновлено");
          shell();
          break;
        case "role-request": {
          const result = await api("/role-requests", { method: "POST", body: values });
          state.user.requestedRole = result.requestedRole;
          state.user.roleRequestStatus = result.status;
          notify("Заявка отправлена CEO. До решения вы остаётесь клинером.");
          shell();
          break;
        }
      }
    } catch (error) {
      if (form.dataset.form === "login" || form.dataset.form === "register") {
        const errorBox = document.getElementById("login-error");
        if (errorBox) errorBox.textContent = error.message;
        if (button) button.disabled = false;
      } else {
        notify(error.message, true);
        if (button) button.disabled = false;
      }
    } finally {
      state.busy = false;
    }
  }

  async function handleClick(event) {
    const viewButton = event.target.closest("[data-view]");
    if (viewButton && state.user) {
      state.view = viewButton.dataset.view;
      shell();
      return;
    }
    const button = event.target.closest("[data-action]");
    if (!button) return;
    try {
      switch (button.dataset.action) {
        case "show-register":
          showLogin("", "register");
          break;
        case "show-login":
          showLogin();
          break;
        case "toggle-password": {
          const input = document.getElementById(button.dataset.target);
          if (!input) return;
          const show = input.type === "password";
          input.type = show ? "text" : "password";
          button.textContent = show ? "Скрыть" : "Показать";
          button.setAttribute("aria-label", show ? "Скрыть пароль" : "Показать пароль");
          button.setAttribute("aria-pressed", String(show));
          break;
        }
        case "client-view-active":
          state.clientArchiveView = false;
          await renderView();
          break;
        case "client-view-archived":
          state.clientArchiveView = true;
          await renderView();
          break;
        case "restore-client":
          await api(`/clients/${button.dataset.id}/restore`, { method: "POST", body: {} });
          notify("Карточка клиента восстановлена");
          await renderView();
          break;
        case "load-order-notes":
          await loadOrderNotes(button.dataset.id, button.dataset.status);
          break;
        case "logout":
          await api("/auth/logout", { method: "POST", body: {} });
          showLogin("Вы вышли из системы.");
          break;
        case "refresh":
          await renderView();
          break;
        case "archive-client":
          if (confirm("Архивировать карточку клиента? История заказов сохранится.")) {
            await api(`/clients/${button.dataset.id}`, { method: "DELETE", body: {} });
            notify("Клиент архивирован");
            await renderView();
          }
          break;
        case "user-active":
          await api(`/users/${button.dataset.id}/active`, {
            method: "PATCH", body: { active: button.dataset.active === "true" }
          });
          notify("Статус пользователя изменён");
          await renderView();
          break;
        case "user-reset": {
          if (!confirm("Сбросить пароль? Все сессии пользователя будут отозваны.")) return;
          const result = await api(`/users/${button.dataset.id}/reset-password`, { method: "POST", body: {} });
          notify(`Новый временный пароль (показывается один раз):\n${result.temporaryPassword}`);
          await renderView();
          break;
        }
        case "role-request-approve":
        case "role-request-reject": {
          const approve = button.dataset.action === "role-request-approve";
          if (!confirm(approve
            ? "Одобрить заявку и повысить роль пользователя? Его текущие сессии будут завершены."
            : "Отклонить заявку? Пользователь останется клинером.")) return;
          await api(`/role-requests/${button.dataset.id}/${approve ? "approve" : "reject"}`,
            { method: "POST", body: {} });
          notify(approve ? "Роль повышена; пользователю нужно войти заново." : "Заявка отклонена");
          await renderView();
          break;
        }
      }
    } catch (error) {
      notify(error.message, true);
    }
  }

  function handleChange(event) {
    if (event.target.id === "orders-status") {
      state.status = event.target.value;
      renderView();
    } else if (event.target.id === "orders-scope") {
      state.scope = event.target.value;
      renderView();
    }
  }

  document.addEventListener("submit", handleSubmit);
  document.addEventListener("click", handleClick);
  document.addEventListener("change", handleChange);

  async function boot() {
    try {
      state.user = await api("/auth/me");
      state.scope = state.user.role === "cleaner" ? "week" : "all";
      state.view = state.user.mustChangePassword ? "account" : "dashboard";
      shell();
    } catch (error) {
      showLogin();
    }
  }

  boot();
})();
