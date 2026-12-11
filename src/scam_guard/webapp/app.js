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
      loadingText: "Chargement...",
      errorGeneric: "Une erreur s'est produite lors de la communication avec le serveur.",
      errorAuth: "Session Telegram requise pour vérifier un texte.",
    },
    ru: {
      subtitle: "Учимся спокойно замечать приёмы манипуляции в переписке",
      tabSimulator: "Симулятор (6 сценариев)",
      tabAnalyze: "Проверить текст",
      tabSigns: "12 признаков",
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
      loadingText: "Загрузка...",
      errorGeneric: "Не удалось выполнить запрос к серверу.",
      errorAuth: "Для проверки текста требуется авторизация через Telegram Mini App.",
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
  };

  const els = {
    subtitle: document.getElementById("app-subtitle"),
    tabLabels: {
      simulator: document.getElementById("tab-label-simulator"),
      analyze: document.getElementById("tab-label-analyze"),
      signs: document.getElementById("tab-label-signs"),
    },
    panels: {
      simulator: document.getElementById("panel-simulator"),
      analyze: document.getElementById("panel-analyze"),
      signs: document.getElementById("panel-signs"),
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
  };

  function t() {
    return I18N[state.lang];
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
    return resp.json();
  }

  function renderStaticCopy() {
    const copy = t();
    document.documentElement.lang = state.lang;
    els.subtitle.textContent = copy.subtitle;
    els.tabLabels.simulator.textContent = copy.tabSimulator;
    els.tabLabels.analyze.textContent = copy.tabAnalyze;
    els.tabLabels.signs.textContent = copy.tabSigns;
    els.simulatorIntro.textContent = copy.simulatorIntro;
    els.analyzeHeading.textContent = copy.analyzeHeading;
    els.analyzeHint.textContent = copy.analyzeHint;
    els.analyzeInput.placeholder = copy.analyzePlaceholder;
    els.analyzeSubmit.textContent = copy.analyzeSubmit;
    els.analyzeClear.textContent = copy.analyzeClear;
    els.analyzePrivacy.textContent = copy.analyzePrivacy;
    els.signsIntro.textContent = copy.signsIntro;

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === state.lang);
    });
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
      startBtn.addEventListener("click", () => startScenario(sc.id));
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

  function renderSimulationError() {
    const copy = t();
    els.scenarioList.classList.add("hidden");
    els.simulatorStage.classList.remove("hidden");
    els.simulatorStage.innerHTML = "";
    els.simulatorStage.appendChild(createEl("div", "feedback-box", copy.errorGeneric));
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

  async function startScenario(scenarioId) {
    try {
      switchTab("simulator");
      const data = await apiFetch("/api/v1/simulator/start", {
        method: "POST",
        body: JSON.stringify({ scenario_id: scenarioId, lang: state.lang }),
      });
      state.simulation = Object.assign({ scenarioId }, data);
      renderSimulationStage();
    } catch (_err) {
      renderSimulationError();
    }
  }

  async function submitChoice(sessionId, choiceId) {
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
    } catch (_err) {
      choiceButtons.forEach((btn) => {
        btn.disabled = false;
      });
      renderSimulationError();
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
      card.appendChild(createEl("h3", "", sign.name[state.lang] || sign.id));
      card.appendChild(createEl("p", "", sign.short_explanation[state.lang] || ""));
      card.appendChild(createEl("p", "muted", sign.full_explanation[state.lang] || ""));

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
      const msg = err && err.status === 401 ? copy.errorAuth : copy.errorGeneric;
      els.analyzeResult.appendChild(createEl("div", "result-card", msg));
    } finally {
      els.analyzeSubmit.disabled = false;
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
    btn.addEventListener("click", () => {
      const nextLang = btn.dataset.lang;
      if ((nextLang !== "fr" && nextLang !== "ru") || nextLang === state.lang) {
        return;
      }
      state.lang = nextLang;
      state.simulation = null;
      renderSimulationStage();
      renderStaticCopy();
      loadCatalogs();
    });
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  els.analyzeSubmit.addEventListener("click", handleAnalyze);
  els.analyzeClear.addEventListener("click", () => {
    els.analyzeInput.value = "";
    els.analyzeResult.classList.add("hidden");
    els.analyzeResult.innerHTML = "";
  });

  renderStaticCopy();
  loadCatalogs();
})();
