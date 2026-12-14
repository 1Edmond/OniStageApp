# Spécification d'architecture — Scam Guard Bot (Écoliers)

**Date :** 2026-12-11  
**Statut :** Implémentée, revue de sécurité et de précision appliquée (2026-12-11)  
**Langues cibles :** Français (`fr`) et Russe (`ru`)  
**Plateformes cibles :** Telegram (prioritaire, `aiogram` v3 + Mini App WebApp), MAX (adaptateur prêt sur contrat commun), API REST FastAPI (`/api/v1/`) pour intégration future dans une application mobile.

---

## 1. Contexte, Objectif et Périmètre

### 1.1 Objectif et public cible
**Scam Guard Bot** est un assistant pédagogique de messagerie destiné aux **écoliers**. Il aide les élèves à repérer les techniques de manipulation courantes dans leurs messages quotidiens (jeux vidéo, réseaux sociaux, échanges scolaires, faux messages d'amis ou d'administrations) grâce à deux fonctions complémentaires appuyées sur un socle commun de **12 signes d'arnaque**.

### 1.2 Périmètre fonctionnel
1. **Fonction 1 — Vérification des messages (veille volontaire / opt-in) :**
   - L'élève connecte ou active le bot de son plein gré (consentement explicite).
   - Le bot lit les messages reçus (transfert, copier-coller en privé, ou veille passive dans un groupe) et **reste totalement silencieux** lorsqu'aucun signe d'arnaque ne dépasse le seuil de confiance.
   - Lorsqu'un ou plusieurs signes sont détectés, le bot les **nomme** et les **explique** de manière neutre et pédagogique.
   - **Règles strictes de posture :**
     - Le bot **n'affirme jamais** « c'est une arnaque » / « это мошенничество » (il signale uniquement des *indices* ou *signes* qui méritent l'attention).
     - Le bot **ne demande jamais** de code, de mot de passe, ni de paiement.
2. **Fonction 2 — Simulateur d'entraînement :**
   - **6 scénarios d'arnaque** interactifs sous forme de dialogue à choix multiples (3 à 4 tours chacun).
   - À l'issue du scénario, l'élève reçoit un **score final** et l'explication détaillée des **signes qu'il a manqués**, issus du même référentiel des 12 signes.
3. **Socle commun :**
   - Une base de connaissances unique contenant exactement **12 signes d'arnaque** avec noms, explications courtes et explications complètes en français et en russe, partagée entre le moteur de détection et le simulateur.
4. **Accessibilité & Interfaces :**
   - Bot conversationnel avec navigation par boutons (zéro commande à mémoriser), alertes compactes avec actions directes, mode pause et rappels hebdomadaires optionnels (opt-in).
   - **Mini App Telegram** intégrée, servie par une **API REST FastAPI (`/api/v1/`)** réutilisable ultérieurement par une application mobile.
5. **Conformité & Livrables techniques :**
   - Zéro stockage du texte des messages, protection cryptographique des identifiants et respect de la loi fédérale russe sur les données personnelles (**152-ФЗ**).
   - Suite de tests automatiques (`pytest`) et déploiement conteneurisé (`Docker` + `docker-compose`).

### 1.3 Hors périmètre (exclu par décision du directeur)
Les fonctionnalités suivantes sont **strictement exclues** du produit, de ses réponses, de son API et de sa Mini App :
- **Aucune aide aux victimes** (pas de procédure de récupération de compte, de blocage bancaire ou d'accompagnement psychologique/juridique post-incident).
- **Aucun signalement d'incidents** (pas d'envoi d'alerte à l'école, aux parents, à la direction, à la police ou à une plateforme externe).
- **Aucune redirection** vers des numéros d'urgence, services bancaires ou autorités.

Le garde-fou de sortie (`GuardrailFilter`) vérifie systématiquement que le bot ne génère ni affirmation absolue d'arnaque, ni demande de code/paiement, ni contenu relevant de l'aide aux victimes ou du signalement.

---

## 2. Architecture Hexagonale « API-ready »

L'application suit une architecture modulaire **Ports & Adapters** en Python (monolithe modulaire asynchrone). Le cœur métier (`core/`) ignore tout de Telegram, MAX, HTTP ou SQLite : il échange uniquement des DTO **Pydantic** stricts (`core/schemas.py`).

### 2.1 Flux et dépendances

```text
+--------------------+   +-------------------+   +-------------------------+
|  TelegramAdapter   |   |    MaxAdapter     |   |  FastAPI + Mini App     |
|  (aiogram v3)      |   |  (MessengerPort)  |   |  (/api/v1/* + webapp/)  |
+---------+----------+   +---------+---------+   +------------+------------+
          |                        |                          |
          v                        v                          v
+---------+------------------------+--------------------------+------------+
|                        ScamGuardService (core/service.py)                |
|  Orchestration : consentement, analyse, simulateur, glossaire, privacy   |
+---+--------------------+----------------------+---------------------+----+
    |                    |                      |                     |
    v                    v                      v                     v
+---+----------+  +------+----------+   +-------+---------+   +-------+--------+
| Knowledge    |  | Detection       |   | Simulator       |   | Privacy        |
| (12 signes,  |  | Pipeline        |   | Engine          |   | (HMAC, Fernet, |
|  6 scénarios)|  | Rules+ML+LLM?   |   | (états & score) |   |  LogFilter)    |
+--------------+  | + Guardrails    |   +-----------------+   +----------------+
                  +-----------------+
                                                |
                                                v
                                     +----------+-----------+
                                     |  SQLiteRepository    |
                                     |  (aiosqlite, 152-ФЗ) |
                                     +----------------------+
```

L'ordonnanceur interne (`adapters/scheduler.py`) s'appuie sur `ScamGuardService` et `MessengerAdapter.send_reminder()` pour délivrer les rappels hebdomadaires aux seuls utilisateurs ayant explicitement activé cette option.

### 2.2 Contrats Pydantic centraux (`core/schemas.py`)
Les DTO suivants constituent le contrat stable entre le cœur métier, les adaptateurs messagerie et l'API REST (et la future application mobile) :
- `Language` : `Literal["fr", "ru"]`
- `ScamSign` : `id`, `name` (`dict[Language, str]`), `short_explanation` (`dict[Language, str]`), `full_explanation` (`dict[Language, str]`), `recommended_scenario_id` (`str`)
- `DetectedSign` : `sign_id`, `confidence` (`float` entre 0.0 et 1.0), `sources` (`list[Literal["rules", "ml", "llm"]]`), `name` (`str`), `short_explanation` (`str`), `full_explanation` (`str`), `recommended_scenario_id` (`str`)
- `AnalyzeRequest` : `text` (`str`), `lang` (`Optional[Language]`), `user_hash` (`Optional[str]`)
- `AnalyzeResult` : `has_signs` (`bool`), `detected_signs` (`list[DetectedSign]`), `neutral_summary` (`Optional[str]`), `silence` (`bool`)
- `ScenarioOverview` : `id`, `title`, `description`, `target_sign_ids` (`list[str]`), `total_steps` (`int`)
- `ScenarioChoice` : `id`, `label`, `is_safe` (`bool`), `feedback`, `missed_sign_ids` (`list[str]`)
- `ScenarioStepView` : `scenario_id`, `step_index`, `total_steps`, `speaker_message`, `choices` (`list[{id, label}]`)
- `SimulationProgress` : `session_id`, `completed` (`bool`), `current_step` (`Optional[ScenarioStepView]`), `last_feedback` (`Optional[str]`), `score` (`Optional[int]`), `max_score` (`Optional[int]`), `missed_signs` (`list[ScamSign]`)
- `UserPreferences` : `user_hash`, `lang` (`Language`), `consent_given` (`bool`), `paused` (`bool`), `reminders_enabled` (`bool`)

### 2.3 Interface d'adaptateur de messagerie (`adapters/base.py`)
Tout canal de messagerie (Telegram, MAX, futur client) implémente le protocole `MessengerAdapter` :
- `InlineButton(text: str, callback_data: Optional[str] = None, web_app_url: Optional[str] = None)`
- `IncomingEvent(platform: Literal["telegram", "max"], raw_user_id: str, raw_chat_id: str, is_group: bool, text: Optional[str], callback_data: Optional[str], command: Optional[str], deep_link_arg: Optional[str], is_forwarded: bool)`
- `OutgoingReply(text: str, buttons: list[list[InlineButton]] = ..., parse_mode: Optional[str] = None)`
- Méthodes :
  - `async def start(self) -> None`
  - `async def stop(self) -> None`
  - `async def send_reply(self, raw_chat_id: str, reply: OutgoingReply) -> None`
  - `async def send_reminder(self, raw_chat_id: str, lang: Language) -> bool`

### 2.4 Arborescence du dépôt

```text
Stage/
├── docs/superpowers/specs/
│   └── 2026-12-11-scam-guard-bot-design.md
├── src/scam_guard/
│   ├── __init__.py
│   ├── config.py                    # Configuration typée via pydantic-settings (.env)
│   ├── main.py                      # Point d'entrée unifié (FastAPI + Bots + Scheduler)
│   ├── core/
│   │   ├── schemas.py               # Contrats Pydantic stricts (« API-ready »)
│   │   ├── service.py               # Façade applicative partagée (Bots + API REST)
│   │   ├── knowledge/
│   │   │   ├── loader.py            # Chargement + validation YAML (12 signes, 6 scénarios)
│   │   │   ├── signs.yaml           # Base unique des 12 signes (FR + RU)
│   │   │   ├── scenarios.yaml       # 6 scénarios interactifs (FR + RU)
│   │   │   └── i18n.yaml            # Textes d'interface et messages système (FR + RU)
│   │   ├── detection/
│   │   │   ├── rules.py             # Étage 1 : règles heuristiques FR + RU
│   │   │   ├── ml_model.py          # Étage 2 : TF-IDF + LogisticRegression multi-label
│   │   │   ├── train_ml.py          # Script d'entraînement / sérialisation .joblib
│   │   │   ├── dataset.json         # Jeu d'entraînement bilingue (12 signes + bénins)
│   │   │   ├── pii.py               # Masquage PII avant tout appel LLM externe
│   │   │   ├── llm.py               # Étage 3 : connecteur LLM optionnel (off par défaut)
│   │   │   ├── guardrails.py        # Filtre strict de formulation & périmètre
│   │   │   └── pipeline.py          # Agrégation des étages et règle de silence
│   │   ├── simulator/
│   │   │   └── engine.py            # Machine à états, score et signes manqués
│   │   └── privacy/
│   │       ├── crypto.py            # HMAC-SHA256 (user_hash) + Fernet (chat_id opt-in)
│   │       └── logging.py           # PrivacyLogFilter anti-fuite de texte et d'ID brut
│   ├── adapters/
│   │   ├── base.py                  # Contrat MessengerAdapter & événements normalisés
│   │   ├── telegram/
│   │   │   ├── adapter.py           # Bot aiogram v3 (polling, boutons, Mini App)
│   │   │   └── handlers.py          # Handlers onboarding, veille, glossaire, simulateur
│   │   ├── max/
│   │   │   ├── adapter.py           # Adaptateur MAX sur MessengerAdapter (prêt à brancher)
│   │   │   └── client.py            # Client HTTP asynchrone API Bot MAX (token via env)
│   │   ├── http/
│   │   │   ├── app.py               # Application FastAPI + montage statique webapp/
│   │   │   ├── routes.py            # Endpoints /api/v1/*
│   │   │   └── auth.py              # Vérification HMAC Telegram WebApp initData
│   │   ├── storage/
│   │   │   └── sqlite_repo.py       # Dépôt SQLite asynchrone (aiosqlite)
│   │   └── scheduler.py             # Ordonnanceur léger de rappels hebdomadaires opt-in
│   └── webapp/
│       ├── index.html               # Mini App Telegram (structure légère)
│       ├── styles.css               # Adaptation thème Telegram (themeParams)
│       └── app.js                   # Client JS vanilla connecté à /api/v1/*
├── tests/                           # Suite de tests automatiques pytest
├── Dockerfile                       # Build multi-stage python:3.12-slim non-root
├── docker-compose.yml               # Service scam-guard + profil optionnel ollama
├── pyproject.toml
├── .env.example
├── .gitignore
└── README.md
```

---

## 3. Base de connaissances unique (`core/knowledge/`)

### 3.1 Règles de validation au démarrage (`loader.py`)
Au démarrage de l'application, le chargeur YAML valide avec Pydantic les invariants suivants (échec immédiat si non respectés) :
- `signs.yaml` contient **exactement 12 signes** aux identifiants uniques.
- `scenarios.yaml` contient **exactement 6 scénarios** aux identifiants uniques, chacun comportant 3 ou 4 tours de dialogue et au moins 2 choix par tour.
- Chaque signe, scénario et entrée `i18n.yaml` dispose de traductions non vides pour `fr` et `ru`.
- **Intégrité référentielle :**
  - Chaque `recommended_scenario_id` d'un signe pointe vers un scénario existant dans `scenarios.yaml`.
  - Chaque `sign_id` référencé par un scénario (`target_sign_ids` et `missed_sign_ids` des choix) existe dans `signs.yaml`.
  - L'union des `target_sign_ids` des 6 scénarios couvre **l'intégralité des 12 signes**.

### 3.2 Référentiel des 12 signes d'arnaque (`signs.yaml`)

| # | `id` | Nom FR | Nom RU | Explication courte (principe) | Scénario associé |
|---|---|---|---|---|---|
| 1 | `false_urgency` | Fausse urgence | Ложная срочность | Pression temporelle artificielle (« agis dans les 5 min ») pour empêcher de réfléchir ou de demander conseil. | `fake_support_block` |
| 2 | `code_or_password_request` | Demande de code ou mot de passe | Запрос кода или пароля | Demande d'un code SMS/OTP, d'un code de connexion ou d'un mot de passe, même sous un prétexte d'aide ou de cadeau. | `free_game_gift` |
| 3 | `suspicious_link` | Lien ou fichier suspect | Подозрительная ссылка или файл | Adresse web qui imite un site connu (typosquatting), raccourcisseur anonyme, IP directe ou fichier inconnu à télécharger. | `free_game_gift` |
| 4 | `unrealistic_reward` | Promesse de gain irréaliste | Обещание нереальной выгоды | Cadeau gratuit, tirage au sort jamais demandé, skins ou monnaie de jeu offerts sans contrepartie logique. | `free_game_gift` |
| 5 | `authority_impersonation` | Usurpation d'autorité | Выдача себя за представителя | L'interlocuteur prétend représenter l'école, un professeur, une banque, le support technique ou une administration. | `fake_support_block` |
| 6 | `friend_in_trouble` | Faux proche en détresse | Ложная просьба от знакомого | Message venant d'un ami (souvent compte piraté) ou d'un proche affirmant avoir un problème urgent nécessitant une action immédiate. | `friend_urgent_transfer` |
| 7 | `payment_or_card_request` | Demande de paiement ou de carte | Запрос оплаты или данных карты | Demande d'argent, de virement, de photo de carte bancaire ou de code de carte cadeau. | `friend_urgent_transfer` |
| 8 | `secrecy_pressure` | Incitation au secret | Призыв скрывать переписку | Demande explicite de ne rien dire aux parents, aux enseignants ou aux amis (« garde ça entre nous »). | `secret_blackmail` |
| 9 | `emotional_manipulation` | Manipulation par la peur | Давление страхом и угрозами | Menace de blocage de compte, de mauvaise note, de sanction ou de diffusion d'informations pour forcer l'obéissance. | `secret_blackmail` |
| 10 | `personal_data_harvesting` | Collecte de données personnelles | Сбор личных данных | Demande d'adresse, de numéro de téléphone, de photo de document ou de carte scolaire sans cadre vérifié. | `fake_school_admin` |
| 11 | `channel_switch` | Changement de plateforme forcé | Увод в сторонний мессенджер | Insistance pour quitter le chat habituel vers un autre canal privé ou pour installer une application externe. | `easy_money_job` |
| 12 | `too_good_job_or_task` | Fausse offre de gain facile | Сомнительная «лёгкая» подработка | Promesse d'argent rapide pour des tâches très simples (likes, commentaires, petits transferts) destinées aux jeunes. | `easy_money_job` |

### 3.3 Les 6 scénarios du simulateur (`scenarios.yaml`)

| # | `id` | Thème du dialogue (FR / RU) | Tours | Signes ciblés |
|---|---|---|---|---|
| 1 | `free_game_gift` | Cadeau de monnaie/skins de jeu gratuits / Бесплатная игровая валюта | 3 | `unrealistic_reward`, `suspicious_link`, `code_or_password_request` |
| 2 | `fake_support_block` | Faux support annonçant un blocage imminent / Ложная поддержка и «блокировка аккаунта» | 3 | `authority_impersonation`, `false_urgency`, `code_or_password_request` |
| 3 | `friend_urgent_transfer` | Message d'un ami demandant de l'argent vite / Срочный перевод «от друга» | 3 | `friend_in_trouble`, `false_urgency`, `payment_or_card_request` |
| 4 | `fake_school_admin` | Faux message de l'administration scolaire / Сообщение «от администрации школы» | 3 | `authority_impersonation`, `personal_data_harvesting`, `channel_switch` |
| 5 | `easy_money_job` | Offre de petit boulot trop bien payé / Лёгкий заработок за пару кликов | 3 | `too_good_job_or_task`, `channel_switch`, `payment_or_card_request` |
| 6 | `secret_blackmail` | Pression émotionnelle et demande de secret / Угрозы и требование никому не говорить | 3 | `emotional_manipulation`, `secrecy_pressure`, `personal_data_harvesting` |

**Calcul du score et restitution :**
- Chaque tour comporte un choix sûr (`is_safe: true`, +1 point) et un ou plusieurs choix risqués (`is_safe: false`, +0 point, associés à 1 ou 2 `missed_sign_ids`).
- Score final = `nombre de choix sûrs / nombre total de tours` (ex. `2/3`), accompagné d'un résumé clair.
- Tous les `missed_sign_ids` accumulés sur le scénario (dédupliqués) sont résolus dans `signs.yaml` afin d'afficher le nom et l'explication pédagogique de chaque signe manqué dans la langue de l'élève.

---

## 4. Moteur de détection hybride & Garde-fous (`core/detection/`)

### 4.1 Pipeline en trois étages + agrégation

1. **Étage 1 — `RuleDetector` (`rules.py`) :**
   - Analyse déterministe et 100 % explicable sur texte normalisé (minuscules, normalisation unicode/homoglyphes basiques, extraction d'URL).
   - Jeu de règles dédiées pour chacun des 12 signes en **FR** et en **RU** (mots-clés pondérés, expressions régulières contextuelles, détection d'URLs raccourcies `bit.ly`/`t.co`/`tinyurl`, adresses IP brutes, domaines punycode `xn--`, imitation de domaines connus, motifs OTP/SMS 4-6 chiffres, motifs carte/CVV/СБП).
   - Produit un score `rule_score` ∈ `[0.0, 1.0]` par `sign_id`.

2. **Étage 2 — `MLDetector` (`ml_model.py`, `train_ml.py`, `dataset.json`) :**
   - Modèle classique `scikit-learn` 100 % local : `FeatureUnion` combinant `TfidfVectorizer(analyzer="word", ngram_range=(1, 2))` et `TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))` (tolérance aux fautes de frappe et déclinaisons russes), suivi d'un `OneVsRestClassifier(LogisticRegression(max_iter=1000, class_weight="balanced"))`.
   - Entraîné sur `dataset.json` bilingue FR + RU : exemples réalistes adaptés aux écoliers pour les 12 signes + corpus de messages scolaires/amicaux bénins (devoirs, sorties, notes, jeux normaux) pour maîtriser les faux positifs.
   - Le script `train_ml.py` sérialise le modèle en `.joblib` lors du build Docker (et à la demande en local si absent).

3. **Étage 3 — `OptionalLLMDetector` (`llm.py`, `pii.py`) :**
   - **Désactivé par défaut** (`LLM_ENABLED=false`).
   - Lorsqu'il est activé (`LLM_ENABLED=true`), il accepte un endpoint compatible OpenAI (`LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`) couvrant **Ollama local** ou une API compatible (ex. GigaChat/OpenAI).
   - **Masquage PII obligatoire avant appel (`PIIScrubber`) :** remplace numéros de téléphone, emails, numéros de carte bancaire, mentions `@username` et paramètres/tokens d'URL par des jetons neutres (`[PHONE]`, `[EMAIL]`, `[CARD]`, `[USER]`, `[TOKEN]`).
   - Appel asynchrone avec timeout strict de **5 secondes** et format JSON contraint ; en cas d'erreur réseau, timeout ou réponse invalide, le pipeline bascule silencieusement sur les étages 1 + 2.

4. **Agrégation & Règle de silence (`pipeline.py`) :**
   - Pour chaque `sign_id` parmi les 12 :
     - Si `LLM_ENABLED=false` : `combined = max(rule_score, 0.85 * ml_score)` si l'un des deux est actif ; si les deux dépassent `0.35`, bonus de confirmation `+0.10` (plafonné à `1.0`).
     - Si `LLM_ENABLED=true` : `combined = max(rule_score, 0.85 * ml_score, 0.90 * llm_score)` avec bonus `+0.10` si au moins deux étages convergent (`>= 0.35`).
   - Seuil de déclenchement par signe : `DETECTION_THRESHOLD = 0.55` (configurable).
   - Les signes retenus sont triés par confiance décroissante (maximum 4 affichés dans l'alerte initiale pour rester lisible pour un élève).
   - **Si aucun signe n'atteint le seuil :** `AnalyzeResult(has_signs=False, detected_signs=[], silence=True)` — le bot n'envoie aucune réponse.

### 4.2 Garde-fous de formulation et de périmètre (`guardrails.py`)
Avant toute diffusion d'une réponse générée ou assemblée, `GuardrailFilter.validate_and_sanitize(text, lang)` vérifie la conformité par expressions régulières et listes d'expressions interdites FR/RU :
- **Interdiction d'affirmation absolue :** bloque « c'est une arnaque », « il s'agit d'une fraude », « arnaque confirmée », « это мошенничество », « это обман », « точно мошенники », etc.
- **Interdiction de collecte sensible :** bloque toute formulation demandant un code, mot de passe, numéro de carte ou paiement.
- **Interdiction hors-périmètre :** bloque toute mention de signalement (police, 17, 112, МВД, Роскомнадзор, « porte plainte », « signale à l'école/aux parents ») ou d'aide aux victimes (« bloque ta carte », « contacte ta banque », « заблокируй карту »).

Si un message construit (ou enrichi par LLM) enfreint l'une de ces règles, `GuardrailFilter` rejette la formulation fautive et la remplace automatiquement par le gabarit déterministe sûr issu de `i18n.yaml` et `signs.yaml`.

---

## 5. Expérience Utilisateur, Notifications, Mini App Telegram & API REST

### 5.1 Parcours dans le bot (zéro friction)
1. **Onboarding `/start` en 2 clics :**
   - Support des **liens profonds** pour QR codes en classe : `/start fr` ou `/start ru` pré-sélectionne la langue. Sinon, affichage immédiat de deux boutons : `🇷🇺 Русский` / `🇫🇷 Français`.
   - Écran de consentement en 3 lignes : explication claire que le bot ne conserve aucun texte de message, reste silencieux par défaut et ne réagit qu'aux signes suspects. Bouton : `✅ Activer la vérification`.
   - Une fois activé, affichage du clavier persistant minimal :
     - `🎮 S'entraîner (6 défis)`
     - `📚 Les 12 signes`
     - `📱 Mini App` (sur Telegram)
     - `⚙️ Réglages & Vie privée`
2. **Trois modes de vérification :**
   - **Transfert (`forward`)** d'un message suspect au bot.
   - **Copier-coller** dans le chat privé avec le bot.
   - **Veille dans un groupe** (avec consentement de l'utilisateur ayant configuré le bot dans le chat) : silence total sur les discussions normales, et **cooldown anti-spam de 60 secondes** par `chat_hash` pour éviter les réponses en rafale.
3. **Alerte pédagogique douce & boutons d'action :**
   - En-tête neutre : *« ⚠️ J'ai repéré X signe(s) qui méritent ton attention : »* (ou équivalent RU).
   - Liste compacte : nom du signe + explication courte (1-2 phrases).
   - **2 boutons inline sous l'alerte :**
     - `📖 Voir l'explication complète` (édite ou envoie la fiche complète du/des signe(s) depuis `signs.yaml`).
     - `🎮 S'entraîner sur ce cas` (démarre directement le scénario du simulateur lié au signe principal détecté).
4. **Mode pause & rappels hebdomadaires opt-in :**
   - Dans `⚙️ Réglages & Vie privée` :
     - `🔕 Mettre en pause` / `🔔 Reprendre la vérification` (suspend la détection active sans supprimer le profil).
     - `⏰ Rappel hebdo : Désactivé / Activé` (opt-in explicite uniquement ; l'ordonnanceur `scheduler.py` envoie au plus 1 message par semaine proposant un défi du simulateur).
     - `🌐 Langue (FR / RU)`
     - `ℹ️ Mes données (152-ФЗ)` et `🗑️ Effacer mes données` (suppression immédiate).
5. **Simulateur dans le bot :**
   - Choix parmi les 6 scénarios (liste simple et claire), déroulement tour par tour via boutons inline, affichage immédiat d'un bref retour après chaque réponse, puis score final (`X/3`) + explication des signes manqués issus de `signs.yaml`.

### 5.2 API REST FastAPI (`/api/v1/`) et Mini App Telegram (`webapp/`)
L'API REST est montée dans le même processus que le bot (`uvicorn` + boucle asyncio) afin d'alimenter la Mini App Telegram dès aujourd'hui et une future application mobile demain :

| Méthode & Route | Usage | Auth |
|---|---|---|
| `GET /api/v1/health` | État du service, modèle ML chargé, adaptateurs actifs (`HEALTHCHECK` Docker) | Publique |
| `GET /api/v1/signs?lang=fr\|ru` | Retourne les 12 signes localisés (`ScamSign[]`) | Publique |
| `GET /api/v1/scenarios?lang=fr\|ru` | Retourne la liste des 6 scénarios (`ScenarioOverview[]`) | Publique |
| `POST /api/v1/simulator/start` | Démarre une session de simulation et retourne le tour 1 | Optionnelle (Telegram `initData` ou session anonyme) |
| `POST /api/v1/simulator/answer` | Soumet un choix, retourne le tour suivant ou le score + signes manqués | Optionnelle |
| `POST /api/v1/analyze` | Analyse un texte à la demande (`AnalyzeRequest` → `AnalyzeResult`), sans stockage | Telegram `initData` (ou clé client future app) |

- **Authentification Mini App (`adapters/http/auth.py`) :** validation cryptographique HMAC-SHA256 du header `X-Telegram-Init-Data` à l'aide du `TELEGRAM_BOT_TOKEN` (conformément à la spécification Telegram WebApp), avec mode configurable pour tests locaux/futur client mobile.
- **Mini App (`webapp/`) :** HTML/CSS/JS vanilla sans étape de compilation Node.js, adaptatif aux couleurs natives Telegram (`window.Telegram.WebApp.themeParams`), bascule `FR / RU` synchronisée avec la préférence du bot via `/api/v1/me`, et 4 onglets : **Simulateur (6 défis)**, **Vérifier un texte**, **Les 12 signes**, et **Réglages** (consentement, pause, rappels, suppression des données ; accessible uniquement depuis Telegram car ces routes exigent `initData`).

---

## 6. Confidentialité, Stockage SQLite & Conformité 152-ФЗ

Le projet applique le principe de **minimisation stricte des données** exigé par la loi russe **152-ФЗ** :

1. **Zéro stockage de texte de message :**
   - Le texte soumis à vérification n'existe qu'en mémoire vive le temps de l'appel à `DetectionPipeline.analyze()` et n'est **jamais** inséré en base, ni mis en cache disque, ni écrit dans les logs.
2. **Pseudonymisation irréversible des identifiants (`core/privacy/crypto.py`) :**
   - Clé d'identification unique : `user_hash = HMAC-SHA256(PRIVACY_SECRET_SALT, f"{platform}:{raw_user_id}")`.
   - Aucun `username`, prénom, nom, numéro de téléphone ou `raw_user_id` en clair n'est stocké en SQLite.
3. **Gestion spécifique du `chat_id` pour les rappels opt-in :**
   - Par défaut (`reminders_enabled = 0`), `encrypted_chat_id` vaut `NULL`.
   - Si l'élève active explicitement les rappels hebdomadaires, son `raw_chat_id` est chiffré avec **Fernet (AES-128-CBC + HMAC-SHA256)** via une clé dérivée de `PRIVACY_ENCRYPTION_KEY` (ou dérivée de `PRIVACY_SECRET_SALT` via HKDF si non fournie séparément).
   - Dès que l'élève désactive les rappels ou clique sur `🗑️ Effacer mes données`, `encrypted_chat_id` est immédiatement remis à `NULL` (ou toute la ligne supprimée).
4. **Schéma SQLite exact (`adapters/storage/sqlite_repo.py`) :**

```sql
CREATE TABLE IF NOT EXISTS users (
    user_hash TEXT PRIMARY KEY,
    platform TEXT NOT NULL CHECK (platform IN ('telegram', 'max', 'api')),
    lang TEXT NOT NULL CHECK (lang IN ('fr', 'ru')) DEFAULT 'ru',
    consent_given INTEGER NOT NULL CHECK (consent_given IN (0, 1)) DEFAULT 0,
    paused INTEGER NOT NULL CHECK (paused IN (0, 1)) DEFAULT 0,
    reminders_enabled INTEGER NOT NULL CHECK (reminders_enabled IN (0, 1)) DEFAULT 0,
    encrypted_chat_id TEXT NULL,
    last_reminder_at TEXT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_sessions (
    session_id TEXT PRIMARY KEY,
    user_hash TEXT NULL,
    scenario_id TEXT NOT NULL,
    lang TEXT NOT NULL CHECK (lang IN ('fr', 'ru')),
    current_step INTEGER NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    missed_sign_ids_json TEXT NOT NULL DEFAULT '[]',
    completed INTEGER NOT NULL CHECK (completed IN (0, 1)) DEFAULT 0,
    updated_at TEXT NOT NULL
);
```

5. **Journalisation protégée (`core/privacy/logging.py`) :**
   - `PrivacyLogFilter` filtre et masque automatiquement tout motif ressemblant à du texte utilisateur, un numéro de téléphone, un email ou un `chat_id`/`user_id` brut dans les enregistrements `logging`.
6. **Droits utilisateur (152-ФЗ) :**
   - Consultation transparente des données conservées (`ℹ️ Mes données`) et effacement total en un clic (`🗑️ Effacer mes données`) exécutant un `DELETE` sur `users` et `simulation_sessions` pour le `user_hash` concerné.

---

## 7. Gestion des erreurs & Dégradation gracieuse

- **Échec rapide au démarrage (Fail-Fast) :** si un fichier YAML de connaissances est invalide, si la couverture des 12 signes / 6 scénarios échoue, ou si `PRIVACY_SECRET_SALT` est absent/vide en production, l'application lève une erreur explicite au démarrage.
- **Adaptateurs conditionnels :**
  - `TelegramAdapter` démarre uniquement si `TELEGRAM_BOT_TOKEN` est défini.
  - `MaxAdapter` démarre uniquement si `MAX_BOT_TOKEN` est défini.
  - Si aucun token bot n'est défini (ex. environnement de test ou démo Mini App/API seule), FastAPI démarre néanmoins normalement.
- **Résilience de la détection :** si `LLM_ENABLED=true` mais que le service Ollama/LLM est injoignable, lent (> 5s) ou renvoie un JSON malformé, `OptionalLLMDetector` journalise un avertissement sans données personnelles et retourne aucun signe supplémentaire — les étages locaux (Règles + ML) assurent le service sans interruption.
- **Anti-spam groupe :** un limiteur en mémoire (TTL 60s par `chat_hash`) évite que le bot ne réponde de façon répétée dans un fil animé.

---

## 8. Tests automatiques (`pytest`) & Déploiement Docker

### 8.1 Stratégie de tests (`tests/`)
Tous les tests s'exécutent hors-ligne via `pytest` (sans appel réel à Telegram, MAX ou un LLM externe) :
1. **Base de connaissances (`test_knowledge.py`) :** vérifie l'existence exacte des 12 signes et 6 scénarios, la présence de toutes les traductions `fr` et `ru`, la validité des références et la couverture complète des 12 signes.
2. **Détection & silence (`test_detection.py`) :** teste les règles + ML + pipeline combiné en FR et RU sur des messages représentatifs des 12 signes, et vérifie le **silence total** (`silence=True`) sur un jeu de messages scolaires bénins ; teste le `PIIScrubber` et le fallback LLM mocké (timeout/erreur).
3. **Garde-fous & périmètre (`test_guardrails.py`) :** vérifie le blocage de toute phrase affirmant « c'est une arnaque » / « это мошенничество », de toute demande de code/paiement, et de toute mention d'aide aux victimes ou de signalement.
4. **Simulateur (`test_simulator.py`) :** déroule des scénarios complets avec choix sûrs et choix piégés, vérifie le calcul exact du score et la liste des signes manqués.
5. **Confidentialité 152-ФЗ (`test_privacy.py`) :** vérifie le hachage HMAC déterministe, le chiffrement/déchiffrement Fernet, la mise à `NULL` de `encrypted_chat_id` à la désactivation des rappels, l'effacement complet via `delete_user_data`, et prouve qu'après analyse d'un message contenant un texte marqueur et des PII, aucune trace n'existe dans SQLite ni dans les logs capturés.
6. **API FastAPI, Mini App & Adaptateurs (`test_api.py`, `test_adapters.py`) :** teste tous les endpoints `/api/v1/*`, la vérification HMAC `initData`, le service des fichiers `webapp/`, ainsi que les flux principaux de `TelegramAdapter` (mocké) et `MaxAdapter` (mocké) : onboarding, consentement, pause, alerte avec boutons, cooldown groupe et simulateur.

### 8.2 Déploiement Docker
- **`Dockerfile` multi-stage (`python:3.12-slim`) :**
  - Stage *builder* : installe les dépendances Python et exécute `python -m scam_guard.core.detection.train_ml` pour pré-entraîner et embarquer le modèle `scikit-learn` (`.joblib`) directement dans l'image.
  - Stage *runtime* : copie l'environnement et le code sans outils de build, crée et utilise un utilisateur **non-root** (`scamguard`), expose le port `8000`, et définit un `HEALTHCHECK` HTTP sur `http://127.0.0.1:8000/api/v1/health`.
- **`docker-compose.yml` :**
  - Service principal `scam-guard` (port `8000:8000`, volume persistant `./data:/app/data` pour SQLite, variables via `.env`).
  - Service optionnel `ollama` activé uniquement via `--profile llm` pour exécuter un LLM local sans aucune fuite de données hors du serveur (conforme 152-ФЗ).
- **Exposition HTTPS de la Mini App :** Telegram exige une URL `https://` valide pour ouvrir une WebApp. Le `README.md` documentera la mise en ligne via reverse proxy HTTPS (ex. Caddy / Nginx) ou tunnel HTTPS temporaire en démonstration, ainsi que le test local direct dans un navigateur.
