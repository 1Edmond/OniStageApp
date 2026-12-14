(() => {
  const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
  if (tg) {
    tg.ready();
    if (typeof tg.expand === "function") {
      tg.expand();
    }
  }

  const I18N = {
    fr: {
      subtitle: "Reconnaître les techniques de manipulation en ligne, étape par étape",
      tabSimulator: "Simulateur (6 défis)",
      tabAnalyze: "Vérifier un texte",
      tabSigns: "Les 12 signes",
      tabSettings: "Réglages",
      simulatorIntro:
        "Choisis un défi interactif pour t'entraîner à repérer les signes de pression ou de manipulation.",
      startBtn: "Commencer",
      stepProgress: (curr, total) => `Étape ${curr} / ${total}`,
      backToList: "Retour aux défis",
      replayBtn: "Rejouer ce défi",
      completedTitle: "Défi terminé",
      scoreLabel: (score, max) => `Score : ${score} / ${max}`,
      missedSignsTitle: "Signes à retenir :",
      noMissedSigns: "Tu as repéré tous les indices de ce scénario.",
      stepsCount: (n) => `${n} étapes`,
      analyzeHeading: "Analyser un extrait de message",
      analyzeHint:
        "Colle un message reçu pour vérifier s'il contient des signes typiques de manipulation.",
      analyzePlaceholder: "Colle ici le texte du message à observer...",
      analyzeLabel: "Texte du message à analyser",
      analyzeSubmit: "Observer les signes",
      analyzeClear: "Effacer",
      analyzePrivacy:
        "Analyse en mémoire vive uniquement : aucun texte de message n'est enregistré.",
      analyzeEmpty: "Entre d'abord un texte non vide à analyser.",
      analyzeLoading: "Analyse en cours...",
      analyzeSilent: "Aucun signe de manipulation n'a été détecté dans cet extrait.",
      confidenceLabel: (pct) => `Indice : ${pct}%`,
      practiceBtn: "S'entraîner sur ce cas",
      signsIntro:
        "Voici les 12 signes courants utilisés pour influencer une décision rapide en ligne.",
      settingsIntro:
        "Ces réglages sont partagés avec le bot Telegram. Tes données sont pseudonymisées et aucune conversation n'est conservée.",
      settingsLangTitle: "Langue",
      settingsLangDesc: "Langue des messages du bot et de la Mini App.",
      settingsConsentTitle: "Consentement",
      settingsConsentOn: "La vérification automatique des messages est autorisée.",
      settingsConsentOff: "Autorise la vérification automatique des messages dans le bot.",
      settingsConsentBtn: "Donner mon consentement",
      settingsEnabled: "Activé",
      settingsPauseTitle: "Vérification automatique",
      settingsPauseOn: "Les analyses automatiques sont en pause.",
      settingsPauseOff: "Le bot vérifie discrètement les messages privés consentis.",
      settingsPauseBtn: "Mettre en pause",
      settingsResumeBtn: "Reprendre les analyses",
      settingsRemindersTitle: "Rappels hebdomadaires",
      settingsRemindersOn: "Un rappel hebdomadaire est envoyé dans la conversation privée.",
      settingsRemindersOff: "Active un rappel hebdomadaire optionnel pour t'entraîner.",
      settingsRemindersEnableBtn: "Activer les rappels",
      settingsRemindersDisableBtn: "Désactiver les rappels",
      settingsDataTitle: "Mes données",
      settingsDataDesc:
        "Supprime ton profil pseudonymisé et ton historique de simulation. Action définitive.",
      settingsDeleteBtn: "Supprimer mes données",
      settingsDeleteConfirm:
        "Supprimer définitivement tes données ? Cette action est irréversible.",
      settingsDeleting: "Suppression...",
      settingsDeleted: "Tes données ont été supprimées.",
      settingsCloseBtn: "Continuer",
      settingsTelegramOnly:
        "Ces réglages sont disponibles lorsque la Mini App est ouverte depuis Telegram.",
      settingsUnavailable: "Impossible de charger tes réglages pour le moment.",
      settingsRetryBtn: "Réessayer",
      settingsSaveError: "La modification n'a pas pu être enregistrée.",
      loadingText: "Chargement...",
      errorGeneric: "Une erreur s'est produite lors de la communication avec le serveur.",
      errorAuth: "Session Telegram requise pour vérifier un texte.",
      errorRateLimit: "Trop de demandes en peu de temps. Réessaie dans une minute.",
    },
    ru: {
      subtitle: "Учимся спокойно замечать приёмы манипуляции в переписке",
      tabSimulator: "Симулятор (6 сценариев)",
      tabAnalyze: "Проверить текст",
      tabSigns: "12 признаков",
      tabSettings: "Настройки",
      simulatorIntro:
        "Выбери интерактивный сценарий, чтобы потренироваться замечать давление и уловки в сообщениях.",
      startBtn: "Начать",
      stepProgress: (curr, total) => `Шаг ${curr} из ${total}`,
      backToList: "К списку сценариев",
      replayBtn: "Пройти ещё раз",
      completedTitle: "Сценарий завершён",
      scoreLabel: (score, max) => `Результат: ${score} из ${max}`,
      missedSignsTitle: "На какие признаки стоит обратить внимание:",
      noMissedSigns: "Отлично! Все ключевые признаки в этом сценарии замечены.",
      stepsCount: (n) => `${n} шага`,
      analyzeHeading: "Проверить фрагмент сообщения",
      analyzeHint:
        "Вставь текст сообщения, чтобы спокойно посмотреть, есть ли в нём признаки манипуляции.",
      analyzePlaceholder: "Вставь сюда текст сообщения для проверки...",
      analyzeLabel: "Текст сообщения для проверки",
      analyzeSubmit: "Проверить признаки",
      analyzeClear: "Очистить",
      analyzePrivacy:
        "Проверка выполняется только в оперативной памяти: текст сообщений нигде не сохраняется.",
      analyzeEmpty: "Сначала вставь непустой текст для проверки.",
      analyzeLoading: "Проверяем...",
      analyzeSilent: "Явных признаков манипуляции в этом фрагменте не обнаружено.",
      confidenceLabel: (pct) => `Уверенность: ${pct}%`,
      practiceBtn: "Потренироваться в сценарии",
      signsIntro:
        "12 типичных признаков, которые используют в переписке, чтобы подтолкнуть к поспешному решению.",
      settingsIntro:
        "Эти настройки общие с ботом Telegram. Данные псевдонимизированы, переписка не сохраняется.",
      settingsLangTitle: "Язык",
      settingsLangDesc: "Язык сообщений бота и мини-приложения.",
      settingsConsentTitle: "Согласие",
      settingsConsentOn: "Автоматическая проверка сообщений разрешена.",
      settingsConsentOff: "Разреши автоматическую проверку сообщений в боте.",
      settingsConsentBtn: "Дать согласие",
      settingsEnabled: "Включено",
      settingsPauseTitle: "Автоматическая проверка",
      settingsPauseOn: "Автоматические проверки приостановлены.",
      settingsPauseOff: "Бот незаметно проверяет сообщения в личных чатах при согласии.",
      settingsPauseBtn: "Приостановить",
      settingsResumeBtn: "Возобновить проверки",
      settingsRemindersTitle: "Еженедельные напоминания",
      settingsRemindersOn: "Раз в неделю в личный чат приходит напоминание.",
      settingsRemindersOff: "Включи необязательное еженедельное напоминание для тренировки.",
      settingsRemindersEnableBtn: "Включить напоминания",
      settingsRemindersDisableBtn: "Отключить напоминания",
      settingsDataTitle: "Мои данные",
      settingsDataDesc:
        "Удаляет псевдонимизированный профиль и историю сценариев. Действие необратимо.",
      settingsDeleteBtn: "Удалить мои данные",
      settingsDeleteConfirm: "Удалить данные навсегда? Это действие необратимо.",
      settingsDeleting: "Удаление...",
      settingsDeleted: "Твои данные удалены.",
      settingsCloseBtn: "Продолжить",
      settingsTelegramOnly:
        "Настройки доступны при открытии мини-приложения из Telegram.",
      settingsUnavailable: "Не удалось загрузить настройки.",
      settingsRetryBtn: "Повторить",
      settingsSaveError: "Не удалось сохранить изменение.",
      loadingText: "Загрузка...",
      errorGeneric: "Не удалось выполнить запрос к серверу.",
      errorAuth: "Для проверки текста требуется авторизация через Telegram Mini App.",
      errorRateLimit: "Слишком много запросов за короткое время. Попробуй снова через минуту.",
    },
  };

  function detectInitialLang() {
    const code = tg && tg.initDataUnsafe && tg.initDataUnsafe.user
      ? String(tg.initDataUnsafe.user.language_code || "").toLowerCase()
      : "";
    if (code.startsWith("fr")) {
      return "fr";
    }
    if (code.startsWith("ru")) {
      return "ru";
    }
    return "fr";
  }

  const state = {
    lang: detectInitialLang(),
    activeTab: "simulator",
    scenarios: [],
    signs: [],
    simulation: null,
    settings: null,
    settingsError: false,
    settingsDeleted: false,
    settingsActionError: "",
  };

  const els = {
    subtitle: document.getElementById("app-subtitle"),
    tabLabels: {
      simulator: document.getElementById("tab-label-simulator"),
      analyze: document.getElementById("tab-label-analyze"),
      signs: document.getElementById("tab-label-signs"),
      settings: document.getElementById("tab-label-settings"),
    },
    panels: {
      simulator: document.getElementById("panel-simulator"),
      analyze: document.getElementById("panel-analyze"),
      signs: document.getElementById("panel-signs"),
      settings: document.getElementById("panel-settings"),
    },
    simulatorIntro: document.getElementById("simulator-intro"),
    scenarioList: document.getElementById("scenario-list"),
    simulatorStage: document.getElementById("simulator-stage"),
    analyzeHeading: document.getElementById("analyze-heading"),
    analyzeHint: document.getElementById("analyze-hint"),
    analyzeInput: document.getElementById("analyze-input"),
    analyzeSubmit: document.getElementById("analyze-submit"),
    analyzeClear: document.getElementById("analyze-clear"),
    analyzePrivacy: document.getElementById("analyze-privacy"),
    analyzeResult: document.getElementById("analyze-result"),
    signsIntro: document.getElementById("signs-intro"),
    signsList: document.getElementById("signs-list"),
    settingsContent: document.getElementById("settings-content"),
  };

  function t() {
    return I18N[state.lang];
  }

  function errorMessage(err, copy) {
    if (err && err.status === 401) {
      return copy.errorAuth;
    }
    if (err && err.status === 429) {
      return copy.errorRateLimit;
    }
    return copy.errorGeneric;
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined && text !== null) {
      el.textContent = text;
    }
    return el;
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (tg && tg.initData) {
      headers["X-Telegram-Init-Data"] = tg.initData;
    }
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    if (!resp.ok) {
      const err = new Error(`HTTP ${resp.status}`);
      err.status = resp.status;
      throw err;
    }
    if (resp.status === 204) {
      return null;
    }
    return resp.json();
  }

  function renderStaticCopy() {
    const copy = t();
    document.documentElement.lang = state.lang;
    els.subtitle.textContent = copy.subtitle;
    els.tabLabels.simulator.textContent = copy.tabSimulator;
    els.tabLabels.analyze.textContent = copy.tabAnalyze;
    els.tabLabels.signs.textContent = copy.tabSigns;
    els.tabLabels.settings.textContent = copy.tabSettings;
    els.simulatorIntro.textContent = copy.simulatorIntro;
    els.analyzeHeading.textContent = copy.analyzeHeading;
    els.analyzeHint.textContent = copy.analyzeHint;
    els.analyzeInput.placeholder = copy.analyzePlaceholder;
    els.analyzeInput.setAttribute("aria-label", copy.analyzeLabel);
    els.analyzeSubmit.textContent = copy.analyzeSubmit;
    els.analyzeClear.textContent = copy.analyzeClear;
    els.analyzePrivacy.textContent = copy.analyzePrivacy;
    els.signsIntro.textContent = copy.signsIntro;

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === state.lang);
    });
  }

  function hasTelegramAuth() {
    return Boolean(tg && tg.initData);
  }

  async function loadSettingsFromServer() {
    if (!hasTelegramAuth()) {
      state.settings = null;
      return;
    }
    try {
      const data = await apiFetch(
        `/api/v1/me?lang=${encodeURIComponent(state.lang)}`
      );
      state.settings = data;
      state.settingsError = false;
      state.lang = data.lang;
    } catch (_err) {
      state.settings = null;
      state.settingsError = true;
    }
  }

  function applySettings(data) {
    const langChanged = data.lang !== state.lang;
    state.settings = data;
    state.settingsError = false;
    state.settingsActionError = "";
    state.lang = data.lang;
    if (langChanged) {
      state.simulation = null;
      renderSimulationStage();
      loadCatalogs();
    }
    renderStaticCopy();
    renderSettings();
  }

  async function patchSettings(payload) {
    const data = await apiFetch("/api/v1/me", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
    applySettings(data);
    return data;
  }

  function askConfirm(message) {
    if (tg && typeof tg.showConfirm === "function") {
      return new Promise((resolve) => {
        tg.showConfirm(message, (confirmed) => resolve(Boolean(confirmed)));
      });
    }
    return Promise.resolve(window.confirm(message));
  }

  function settingsRow(title, description, control) {
    const row = createEl("div", "card settings-row");
    const text = createEl("div", "settings-text");
    text.appendChild(createEl("h3", "", title));
    text.appendChild(createEl("p", "muted", description));
    row.appendChild(text);
    row.appendChild(control);
    return row;
  }

  function languageControl() {
    const group = createEl("div", "lang-switch");
    ["fr", "ru"].forEach((lang) => {
      const btn = createEl("button", "lang-btn", lang.toUpperCase());
      btn.type = "button";
      btn.classList.toggle("active", state.lang === lang);
      btn.addEventListener("click", () => changeLanguage(lang));
      group.appendChild(btn);
    });
    return group;
  }

  function bindSettingAction(button, action) {
    button.addEventListener("click", async () => {
      button.disabled = true;
      state.settingsActionError = "";
      try {
        await action();
      } catch (err) {
        state.settingsActionError = errorMessage(err, t());
        renderSettings();
      }
    });
    return button;
  }

  function renderSettings() {
    const copy = t();
    const container = els.settingsContent;
    container.innerHTML = "";

    if (!hasTelegramAuth()) {
      container.appendChild(createEl("div", "card", copy.settingsTelegramOnly));
      return;
    }

    if (state.settingsDeleted) {
      const card = createEl("div", "card");
      card.appendChild(createEl("p", "", copy.settingsDeleted));
      const closeBtn = createEl("button", "primary-btn", copy.settingsCloseBtn);
      closeBtn.type = "button";
      closeBtn.addEventListener("click", async () => {
        closeBtn.disabled = true;
        state.settingsDeleted = false;
        await loadSettingsFromServer();
        renderStaticCopy();
        renderSettings();
        loadCatalogs();
      });
      card.appendChild(closeBtn);
      container.appendChild(card);
      return;
    }

    if (state.settingsError) {
      const card = createEl("div", "card");
      card.appendChild(createEl("p", "muted", copy.settingsUnavailable));
      const retryBtn = createEl("button", "secondary-btn", copy.settingsRetryBtn);
      retryBtn.type = "button";
      retryBtn.addEventListener("click", async () => {
        retryBtn.disabled = true;
        await loadSettingsFromServer();
        renderStaticCopy();
        renderSettings();
        if (state.settings) {
          loadCatalogs();
        }
      });
      card.appendChild(retryBtn);
      container.appendChild(card);
      return;
    }

    if (!state.settings) {
      container.appendChild(createEl("div", "card", copy.loadingText));
      return;
    }

    const settings = state.settings;
    container.appendChild(createEl("div", "info-banner", copy.settingsIntro));
    if (state.settingsActionError) {
      const errorCard = createEl("div", "card");
      errorCard.appendChild(createEl("p", "muted", state.settingsActionError));
      container.appendChild(errorCard);
    }

    container.appendChild(
      settingsRow(copy.settingsLangTitle, copy.settingsLangDesc, languageControl())
    );

    const consentControl = settings.consent_given
      ? createEl("span", "badge", copy.settingsEnabled)
      : bindSettingAction(
          createEl("button", "primary-btn", copy.settingsConsentBtn),
          () => patchSettings({ consent_given: true })
        );
    container.appendChild(
      settingsRow(
        copy.settingsConsentTitle,
        settings.consent_given
          ? copy.settingsConsentOn
          : copy.settingsConsentOff,
        consentControl
      )
    );

    const pauseControl = bindSettingAction(
      createEl(
        "button",
        "secondary-btn",
        settings.paused ? copy.settingsResumeBtn : copy.settingsPauseBtn
      ),
      () => patchSettings({ paused: !settings.paused })
    );
    container.appendChild(
      settingsRow(
        copy.settingsPauseTitle,
        settings.paused ? copy.settingsPauseOn : copy.settingsPauseOff,
        pauseControl
      )
    );

    const remindersControl = bindSettingAction(
      createEl(
        "button",
        "secondary-btn",
        settings.reminders_enabled
          ? copy.settingsRemindersDisableBtn
          : copy.settingsRemindersEnableBtn
      ),
      () => patchSettings({ reminders_enabled: !settings.reminders_enabled })
    );
    container.appendChild(
      settingsRow(
        copy.settingsRemindersTitle,
        settings.reminders_enabled
          ? copy.settingsRemindersOn
          : copy.settingsRemindersOff,
        remindersControl
      )
    );

    const deleteBtn = createEl("button", "danger-btn", copy.settingsDeleteBtn);
    deleteBtn.type = "button";
    deleteBtn.addEventListener("click", async () => {
      const confirmed = await askConfirm(copy.settingsDeleteConfirm);
      if (!confirmed) {
        return;
      }
      deleteBtn.disabled = true;
      deleteBtn.textContent = copy.settingsDeleting;
      state.settingsActionError = "";
      try {
        await apiFetch("/api/v1/me", { method: "DELETE" });
        state.settings = null;
        state.settingsDeleted = true;
        renderSettings();
      } catch (err) {
        state.settingsActionError = errorMessage(err, t());
        renderSettings();
      }
    });
    container.appendChild(
      settingsRow(copy.settingsDataTitle, copy.settingsDataDesc, deleteBtn)
    );
  }

  async function changeLanguage(nextLang) {
    if ((nextLang !== "fr" && nextLang !== "ru") || nextLang === state.lang) {
      return;
    }
    state.lang = nextLang;
    state.simulation = null;
    renderSimulationStage();
    renderStaticCopy();
    renderSettings();
    loadCatalogs();
    if (state.settings) {
      try {
        await patchSettings({ lang: nextLang });
      } catch (err) {
        state.settingsActionError = errorMessage(err, t());
        renderSettings();
      }
    }
  }

  async function bootstrap() {
    if (hasTelegramAuth()) {
      await loadSettingsFromServer();
    }
    renderStaticCopy();
    renderSettings();
    loadCatalogs();
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isActive = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-selected", String(isActive));
    });
    Object.entries(els.panels).forEach(([key, panel]) => {
      const active = key === tabName;
      panel.hidden = !active;
      panel.classList.toggle("active", active);
    });
  }

  function renderScenarioList() {
    const copy = t();
    els.scenarioList.innerHTML = "";
    if (!state.scenarios.length) {
      els.scenarioList.appendChild(createEl("div", "card", copy.loadingText));
      return;
    }

    state.scenarios.forEach((sc) => {
      const card = createEl("article", "card");
      card.appendChild(createEl("h3", "", sc.title));
      card.appendChild(createEl("p", "muted", sc.description));

      const meta = createEl("div", "meta-row");
      meta.appendChild(createEl("span", "badge", copy.stepsCount(sc.total_steps)));

      const startBtn = createEl("button", "primary-btn", copy.startBtn);
      startBtn.type = "button";
      startBtn.addEventListener("click", () => startScenario(sc.id, startBtn));
      meta.appendChild(startBtn);

      card.appendChild(meta);
      els.scenarioList.appendChild(card);
    });
  }

  function createBackToListButton(copy) {
    const backBtn = createEl("button", "secondary-btn", copy.backToList);
    backBtn.type = "button";
    backBtn.addEventListener("click", () => {
      state.simulation = null;
      renderSimulationStage();
    });
    return backBtn;
  }

  function renderSimulationError(message) {
    const copy = t();
    els.scenarioList.classList.add("hidden");
    els.simulatorStage.classList.remove("hidden");
    els.simulatorStage.innerHTML = "";
    els.simulatorStage.appendChild(createEl("div", "feedback-box", message || copy.errorGeneric));
    const actions = createEl("div", "actions-row");
    actions.style.marginTop = "14px";
    actions.appendChild(createBackToListButton(copy));
    els.simulatorStage.appendChild(actions);
  }

  function renderSimulationStage() {
    const copy = t();
    const sim = state.simulation;
    if (!sim) {
      els.simulatorStage.classList.add("hidden");
      els.scenarioList.classList.remove("hidden");
      els.simulatorStage.innerHTML = "";
      return;
    }

    els.scenarioList.classList.add("hidden");
    els.simulatorStage.classList.remove("hidden");
    els.simulatorStage.innerHTML = "";

    if (sim.last_feedback) {
      els.simulatorStage.appendChild(createEl("div", "feedback-box", sim.last_feedback));
    }

    if (sim.completed) {
      els.simulatorStage.appendChild(createEl("h2", "", copy.completedTitle));
      els.simulatorStage.appendChild(
        createEl("p", "badge", copy.scoreLabel(sim.score ?? 0, sim.max_score ?? 0))
      );

      if (sim.missed_signs && sim.missed_signs.length > 0) {
        els.simulatorStage.appendChild(createEl("h3", "", copy.missedSignsTitle));
        const list = createEl("div", "card-grid");
        sim.missed_signs.forEach((sign) => {
          const item = createEl("div", "result-card");
          item.appendChild(createEl("strong", "", sign.name[state.lang] || sign.id));
          item.appendChild(
            createEl("p", "muted", sign.short_explanation[state.lang] || "")
          );
          list.appendChild(item);
        });
        els.simulatorStage.appendChild(list);
      } else {
        els.simulatorStage.appendChild(createEl("p", "muted", copy.noMissedSigns));
      }

      const actions = createEl("div", "actions-row");
      actions.style.marginTop = "14px";
      const replayBtn = createEl("button", "primary-btn", copy.replayBtn);
      replayBtn.type = "button";
      replayBtn.addEventListener("click", () => startScenario(sim.scenarioId));

      actions.appendChild(replayBtn);
      actions.appendChild(createBackToListButton(copy));
      els.simulatorStage.appendChild(actions);
      return;
    }

    const step = sim.current_step;
    els.simulatorStage.appendChild(
      createEl("span", "badge", copy.stepProgress(step.step_index + 1, step.total_steps))
    );
    els.simulatorStage.appendChild(createEl("div", "speaker-bubble", step.speaker_message));

    const choiceList = createEl("div", "choice-list");
    step.choices.forEach((choice) => {
      const btn = createEl("button", "choice-btn", choice.label);
      btn.type = "button";
      btn.addEventListener("click", () => submitChoice(sim.session_id, choice.id));
      choiceList.appendChild(btn);
    });
    els.simulatorStage.appendChild(choiceList);

    const navRow = createEl("div", "actions-row");
    navRow.style.marginTop = "14px";
    navRow.appendChild(createBackToListButton(copy));
    els.simulatorStage.appendChild(navRow);
  }

  async function startScenario(scenarioId, triggerButton) {
    const copy = t();
    if (triggerButton) {
      if (triggerButton.disabled) {
        return;
      }
      triggerButton.disabled = true;
      triggerButton.setAttribute("aria-busy", "true");
    }
    try {
      switchTab("simulator");
      const data = await apiFetch("/api/v1/simulator/start", {
        method: "POST",
        body: JSON.stringify({ scenario_id: scenarioId, lang: state.lang }),
      });
      state.simulation = Object.assign({ scenarioId }, data);
      renderSimulationStage();
    } catch (err) {
      renderSimulationError(errorMessage(err, copy));
    } finally {
      if (triggerButton) {
        triggerButton.disabled = false;
        triggerButton.setAttribute("aria-busy", "false");
      }
    }
  }

  async function submitChoice(sessionId, choiceId) {
    const copy = t();
    const choiceButtons = els.simulatorStage.querySelectorAll(".choice-btn");
    choiceButtons.forEach((btn) => {
      btn.disabled = true;
    });
    try {
      const scenarioId = state.simulation ? state.simulation.scenarioId : "";
      const data = await apiFetch("/api/v1/simulator/answer", {
        method: "POST",
        body: JSON.stringify({ session_id: sessionId, choice_id: choiceId }),
      });
      state.simulation = Object.assign({ scenarioId }, data);
      renderSimulationStage();
    } catch (err) {
      choiceButtons.forEach((btn) => {
        btn.disabled = false;
      });
      renderSimulationError(errorMessage(err, copy));
    }
  }

  function renderSigns() {
    const copy = t();
    els.signsList.innerHTML = "";
    if (!state.signs.length) {
      els.signsList.appendChild(createEl("div", "card", copy.loadingText));
      return;
    }

    state.signs.forEach((sign) => {
      const card = createEl("article", "card");
      card.appendChild(createEl("h3", "", sign.name || sign.id));
      card.appendChild(createEl("p", "", sign.short_explanation || ""));
      card.appendChild(createEl("p", "muted", sign.full_explanation || ""));

      const btn = createEl("button", "secondary-btn", copy.practiceBtn);
      btn.type = "button";
      btn.addEventListener("click", () => startScenario(sign.recommended_scenario_id));
      card.appendChild(btn);

      els.signsList.appendChild(card);
    });
  }

  function renderAnalyzeResult(result) {
    const copy = t();
    els.analyzeResult.classList.remove("hidden");
    els.analyzeResult.innerHTML = "";

    if (result.silence) {
      els.analyzeResult.appendChild(createEl("div", "result-card silent", copy.analyzeSilent));
      return;
    }

    if (result.neutral_summary) {
      els.analyzeResult.appendChild(createEl("div", "result-card alert", result.neutral_summary));
    }

    (result.detected_signs || []).forEach((sign) => {
      const card = createEl("article", "result-card");
      const header = createEl("div", "meta-row");
      header.style.marginTop = "0";
      header.appendChild(createEl("strong", "", sign.name));
      header.appendChild(
        createEl("span", "badge", copy.confidenceLabel(Math.round((sign.confidence || 0) * 100)))
      );
      card.appendChild(header);
      card.appendChild(createEl("p", "", sign.short_explanation));
      card.appendChild(createEl("p", "muted", sign.full_explanation));

      const btn = createEl("button", "secondary-btn", copy.practiceBtn);
      btn.type = "button";
      btn.addEventListener("click", () => startScenario(sign.recommended_scenario_id));
      card.appendChild(btn);
      els.analyzeResult.appendChild(card);
    });
  }

  async function handleAnalyze() {
    const copy = t();
    const text = els.analyzeInput.value;
    if (!text.trim()) {
      els.analyzeResult.classList.remove("hidden");
      els.analyzeResult.innerHTML = "";
      els.analyzeResult.appendChild(createEl("div", "result-card", copy.analyzeEmpty));
      return;
    }

    els.analyzeSubmit.disabled = true;
    els.analyzeSubmit.setAttribute("aria-busy", "true");
    els.analyzeResult.classList.remove("hidden");
    els.analyzeResult.innerHTML = "";
    els.analyzeResult.appendChild(createEl("div", "result-card", copy.analyzeLoading));

    try {
      const result = await apiFetch("/api/v1/analyze", {
        method: "POST",
        body: JSON.stringify({ text, lang: state.lang }),
      });
      renderAnalyzeResult(result);
    } catch (err) {
      els.analyzeResult.innerHTML = "";
      els.analyzeResult.appendChild(
        createEl("div", "result-card", errorMessage(err, copy))
      );
    } finally {
      els.analyzeSubmit.disabled = false;
      els.analyzeSubmit.setAttribute("aria-busy", "false");
    }
  }

  async function loadCatalogs() {
    try {
      const [scenarios, signs] = await Promise.all([
        apiFetch(`/api/v1/scenarios?lang=${state.lang}`),
        apiFetch(`/api/v1/signs?lang=${state.lang}`),
      ]);
      state.scenarios = scenarios;
      state.signs = signs;
      renderScenarioList();
      renderSigns();
    } catch (_err) {
      const errorMsg = t().errorGeneric;
      els.scenarioList.innerHTML = "";
      els.scenarioList.appendChild(createEl("div", "card", errorMsg));
      els.signsList.innerHTML = "";
      els.signsList.appendChild(createEl("div", "card", errorMsg));
    }
  }

  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => changeLanguage(btn.dataset.lang));
  });

  const tabButtons = Array.from(document.querySelectorAll(".tab-btn"));
  tabButtons.forEach((btn, index) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    btn.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) {
        return;
      }
      event.preventDefault();
      let nextIndex = index;
      if (event.key === "ArrowRight") {
        nextIndex = (index + 1) % tabButtons.length;
      } else if (event.key === "ArrowLeft") {
        nextIndex = (index - 1 + tabButtons.length) % tabButtons.length;
      } else if (event.key === "Home") {
        nextIndex = 0;
      } else if (event.key === "End") {
        nextIndex = tabButtons.length - 1;
      }
      const nextTab = tabButtons[nextIndex];
      switchTab(nextTab.dataset.tab);
      if (typeof nextTab.focus === "function") {
        nextTab.focus();
      }
    });
  });

  els.analyzeSubmit.addEventListener("click", handleAnalyze);
  els.analyzeClear.addEventListener("click", () => {
    els.analyzeInput.value = "";
    els.analyzeResult.classList.add("hidden");
    els.analyzeResult.innerHTML = "";
  });

  bootstrap();
})();
