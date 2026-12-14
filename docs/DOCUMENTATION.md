# Scam Guard — Documentation complète

Scam Guard est un assistant pédagogique bilingue **français / russe** pour collégiens et lycéens. Il aide à reconnaître les techniques de manipulation dans les messages (ingénierie sociale) sans jamais porter de verdict (« c'est une arnaque ») et sans jamais demander de code, de mot de passe ou de paiement.

Le projet fonctionne sur **Telegram**, **MAX** et une **Mini App web** servie par la même API FastAPI.

## Sommaire

1. [Fonctionnalités](#1-fonctionnalités)
2. [Architecture](#2-architecture)
3. [Prérequis et installation](#3-prérequis-et-installation)
4. [Configuration](#4-configuration)
5. [Lancement](#5-lancement)
6. [Utilisation du bot](#6-utilisation-du-bot)
7. [Mini App](#7-mini-app)
8. [API REST](#8-api-rest)
9. [Confidentialité et conformité 152-ФЗ](#9-confidentialité-et-conformité-152-фз)
10. [Tests et qualité](#10-tests-et-qualité)
11. [Déploiement Docker](#11-déploiement-docker)
12. [Dépannage](#12-dépannage)

## 1. Fonctionnalités

### 1.1 Vérification des messages

- L'élève active la vérification **de son plein gré** (`/start` → bouton d'activation). Sans consentement, le bot reste totalement silencieux.
- Le bot lit les messages qu'il reçoit (messages privés, transferts, messages de groupe quand il est présent) et ne répond que si au moins un signe dépasse le seuil `DETECTION_THRESHOLD`.
- S'il réagit, il nomme **au maximum 4 signes** avec une explication courte et neutre, et propose un bouton « Détails » pour l'explication complète ainsi qu'un scénario d'entraînement.
- Détection hybride :
  - **Règles déterministes** FR/RU couvrant les 12 signes (`core/detection/rules.py`) ;
  - **Modèle ML classique** TF-IDF + régression logistique multi-label (`core/detection/train_ml.py`) ;
  - **LLM optionnel** compatible OpenAI, désactivé par défaut, avec nettoyage des données personnelles avant appel (`core/detection/llm.py`).
- Des **garde-fous** (`core/detection/guardrails.py`) empêchent toute affirmation absolue d'arnaque, toute demande de code/paiement et toute sortie relevant de l'aide aux victimes ou du signalement.

### 1.2 Simulateur d'entraînement

- **6 scénarios** d'arnaque en français et en russe, chacun en **3 étapes** avec 3 réponses possibles.
- Chaque choix renvoie un retour pédagogique immédiat.
- À la fin : **score** (nombre de choix sûrs sur le nombre d'étapes) et **liste des signes manqués** avec leurs explications.
- Disponible dans Telegram (`/train`, `/sim` ou menu), dans MAX et dans la Mini App.
- Les sessions sont persistées sans texte de message ; les sessions authentifiées sont liées à l'utilisateur pseudonymisé et les sessions anonymes sont purgées après `SIMULATION_SESSION_TTL_DAYS`.

### 1.3 Base de connaissances partagée

- `core/knowledge/signs.yaml` : exactement **12 signes** (nom, explication courte, explication complète, scénario recommandé) en FR et RU.
- `core/knowledge/scenarios.yaml` : exactement **6 scénarios** référençant ces signes.
- `core/knowledge/i18n.yaml` : textes d'interface FR/RU.
- Le chargeur (`core/knowledge/loader.py`) valide strictement les comptes, les références et la présence de choix sûrs. La même instance est injectée dans le moteur de détection et dans le simulateur.

### 1.4 Réglages utilisateur

- Langue FR/RU, consentement, pause des analyses, rappels hebdomadaires opt-in, résumé et suppression des données.
- Accessibles via `/settings` dans Telegram/MAX, et via l'onglet **Réglages** de la Mini App (sync avec `/api/v1/me`).

### 1.5 Hors périmètre

L'aide aux victimes et le signalement d'incidents (police, МВД, blocage de carte, prévenir les parents/l'école, etc.) sont **volontairement exclus**. Le filtre de garde bloque ces formulations dans les sorties du bot.

## 2. Architecture

```
src/scam_guard/
├── main.py                 # Composition de l'application, adaptateurs conditionnels, cycle de vie
├── config.py               # Settings Pydantic (environnement + .env)
├── core/
│   ├── schemas.py          # Modèles Pydantic partagés
│   ├── service.py          # Cas d'usage : consentement, analyse, simulateur, préférences
│   ├── knowledge/          # Base de connaissances YAML + loader validé
│   ├── detection/          # Règles, ML, LLM optionnel, PII, garde-fous, pipeline, évaluation
│   ├── simulator/          # Moteur stateful des 6 scénarios
│   └── privacy/            # HMAC-SHA256, HKDF + Fernet, filtre de logs
├── adapters/
│   ├── base.py             # Événements et réponses normalisés
│   ├── router.py           # Dialogues et vérification passive, indépendant de la plateforme
│   ├── telegram/           # Adaptateur aiogram (long polling)
│   ├── max/                # Adaptateur API MAX (long polling)
│   ├── http/               # FastAPI /api/v1, auth initData Telegram, limiteur de débit
│   ├── storage/            # SQLite via aiosqlite
│   └── scheduler.py        # Rappels opt-in et purge des sessions
└── webapp/                 # Mini App statique : index.html, app.js, styles.css
tests/                      # Suite pytest hors-ligne
docs/                       # Documentation et spécification
```

Flux principal :

```
Telegram / MAX / Mini App
        │
        ▼
  Adaptateurs / API HTTP
        │
        ▼
  EventRouter / ScamGuardService
        │
        ├── DetectionPipeline (règles → ML → LLM optionnel → garde-fous)
        ├── SimulatorEngine (6 scénarios, base YAML partagée)
        └── SQLiteRepository (préférences, sessions, cooldowns — aucun texte de message)
```

## 3. Prérequis et installation

- **Python >= 3.12** (testé avec 3.12 et 3.14).
- Facultatif : Docker + Docker Compose.
- Facultatif : token de bot Telegram ([@BotFather](https://t.me/BotFather)) et/ou token MAX.
- Aucun build Node.js : la Mini App est servie en HTML/CSS/JS statique.

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

Reporter la valeur générée dans `PRIVACY_SECRET_SALT` (obligatoire). Générer une seconde valeur distincte pour `PRIVACY_ENCRYPTION_KEY` (facultatif mais recommandé).

Au premier démarrage, si `ML_MODEL_PATH` est absent, le modèle ML est entraîné automatiquement. Le dossier `data/` est créé à la volée.

## 4. Configuration

Les variables sont lues depuis l'environnement ou `.env` (encodage UTF-8).

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `APP_ENV` | `development` | `production` interdit le sel de démonstration `change-me`. |
| `HOST` / `PORT` | `0.0.0.0` / `8000` | Écoute Uvicorn. |
| `PRIVACY_SECRET_SALT` | *(vide, obligatoire)* | Sel HMAC-SHA256 pour pseudonymiser les identifiants (152-ФЗ). |
| `PRIVACY_ENCRYPTION_KEY` | *(vide)* | Secret séparé pour chiffrer les `chat_id` de rappel (sinon dérivé du sel). |
| `DATABASE_PATH` | `./data/scam_guard.db` | Base SQLite. |
| `TELEGRAM_BOT_TOKEN` | *(vide)* | Active l'adaptateur Telegram. |
| `WEBAPP_PUBLIC_URL` | *(vide)* | URL HTTPS publique de la Mini App (bouton Telegram). |
| `MAX_BOT_TOKEN` | *(vide)* | Active l'adaptateur MAX. |
| `MAX_API_BASE_URL` | `https://platform-api.max.ru` | Endpoint de l'API MAX. |
| `DETECTION_THRESHOLD` | `0.55` | Seuil d'affichage d'un signe (0.1–0.95). |
| `ML_MODEL_PATH` | `src/scam_guard/core/detection/model.joblib` | Artefact ML, entraîné s'il manque. |
| `GROUP_COOLDOWN_SECONDS` | `60` | Anti-spam des alertes en groupe par utilisateur. |
| `SIMULATION_SESSION_TTL_DAYS` | `7` | Purge des sessions anonymes (1–90). |
| `API_RATE_LIMIT_PER_MINUTE` | `600` | Limite par IP sur `/api/v1`. |
| `LLM_ENABLED` | `false` | Active la couche LLM optionnelle. |
| `LLM_BASE_URL` / `LLM_MODEL` / `LLM_API_KEY` / `LLM_TIMEOUT_SECONDS` | `http://localhost:11434/v1` / `qwen2.5:3b` / *(vide)* / `5.0` | Serveur LLM compatible OpenAI. |
| `ALLOW_ANONYMOUS_WEBAPP` | `false` | Autorise `/api/v1` sans `initData` — développement local uniquement. |

## 5. Lancement

### API + Mini App sans bot (test local)

```env
ALLOW_ANONYMOUS_WEBAPP=true
```

Laisser les tokens vides, puis :

```powershell
.venv\Scripts\python.exe -m scam_guard.main
```

- Mini App : `http://127.0.0.1:8000/`
- Santé : `http://127.0.0.1:8000/api/v1/health`
- API interactive : `http://127.0.0.1:8000/docs`

### Avec Telegram

```env
TELEGRAM_BOT_TOKEN=123456:ABC...
WEBAPP_PUBLIC_URL=https://votre-domaine-https.example
ALLOW_ANONYMOUS_WEBAPP=false
```

Le bot utilise le **long polling** : aucun webhook à configurer. `WEBAPP_PUBLIC_URL` doit être une URL HTTPS publique ; le bouton Mini App n'apparaît qu'en conversation privée.

### Avec MAX

Renseigner `MAX_BOT_TOKEN`. Telegram et MAX peuvent tourner simultanément.

### Commande Uvicorn directe

```powershell
.venv\Scripts\python.exe -m uvicorn scam_guard.main:create_configured_app --factory --host 0.0.0.0 --port 8000
```

## 6. Utilisation du bot

| Commande / action | Effet |
| --- | --- |
| `/start` | Choix de la langue, consentement, menu principal (bouton Mini App en privé sur Telegram). |
| `/help` | Fonctionnement, commandes et périmètre pédagogique. |
| `/train` ou `/sim` | Liste des 6 scénarios du simulateur. |
| `/signs` | Les 12 signes, paginés. |
| `/settings` | Pause, rappels opt-in, langue, mes données, suppression. |
| `/menu` | Réaffiche le menu principal. |
| Message libre | Vérification passive : réponse uniquement si des signes sont détectés. |

En **groupe**, `/start` et `/help` affichent uniquement une notice : consentement et rappels restent individuels et s'activent en conversation privée. Les alertes de groupe sont limitées par `GROUP_COOLDOWN_SECONDS`.

## 7. Mini App

Quatre onglets accessibles depuis le bouton Telegram :

1. **Simulateur** : les 6 défis, dialogue pas à pas, score et signes manqués.
2. **Vérifier un texte** : analyse à la demande d'un texte collé (max 10 000 caractères), sans conservation.
3. **Les 12 signes** : fiche pédagogique complète.
4. **Réglages** : langue, consentement, pause, rappels, suppression des données. Nécessite une session Telegram (`initData`) ; hors Telegram, une notice explique de passer par le bot.

La langue choisie dans la Mini App est synchronisée avec la préférence du bot via `/api/v1/me`. La Mini App suit le thème Telegram, respecte les zones tactiles (44 px), le focus clavier et `prefers-reduced-motion`.

## 8. API REST

Base : `/api/v1`. Documentation interactive : `/docs`.

| Méthode | Route | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | Non | État (`status`, `ml_loaded`, `active_adapters`). |
| `GET` | `/signs?lang=fr\|ru` | Non | Les 12 signes localisés. |
| `GET` | `/scenarios?lang=fr\|ru` | Non | Les 6 scénarios localisés. |
| `POST` | `/analyze` | `initData`* | Analyse à la demande, sans persistance du texte. |
| `POST` | `/simulator/start` | `initData`* | Démarre une session (`scenario_id`, `lang`). |
| `POST` | `/simulator/answer` | `initData`* | Soumet un choix (`session_id`, `choice_id`). |
| `GET` | `/me?lang=fr\|ru` | `initData` | Préférences de l'utilisateur (crée le profil si besoin). |
| `PATCH` | `/me` | `initData` | Met à jour `lang`, `consent_given`, `paused`, `reminders_enabled`. |
| `DELETE` | `/me` | `initData` | Supprime toutes les données de l'utilisateur (`204`). |

\* Sauf si `ALLOW_ANONYMOUS_WEBAPP=true`.

- Authentification : en-tête `X-Telegram-Init-Data` validé par HMAC-SHA256 avec le token du bot.
- Le consentement ne peut pas être révoqué via `PATCH` (`400`) : il faut supprimer ses données.
- Limiteur de débit en mémoire par IP (`429 Rate limit exceeded`).

Exemple d'analyse :

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -H "X-Telegram-Init-Data: <initData>" \
  -d '{"text": "Ton compte sera bloqué, envoie ton code SMS immédiatement", "lang": "fr"}'
```

## 9. Confidentialité et conformité 152-ФЗ

- **Aucun texte de message n'est stocké** : ni en SQLite (schéma `users`, `simulation_sessions`, `group_cooldowns`), ni dans les logs.
- **Identifiants pseudonymisés** : `user_hash = HMAC-SHA256(sel, plateforme:user_id)`.
- **`chat_id` chiffré** : uniquement pour les rappels opt-in, via HKDF + Fernet ; mis à `NULL` à la désactivation.
- **Filtre de logs** (`PrivacyLogFilter`) : masque emails, cartes, téléphones, pseudos et champs texte/identifiants, y compris dans les traces d'exception.
- **Droits utilisateur** : `/settings` → « Mes données » et « Effacer mes données » (suppression immédiate et complète), ou `DELETE /api/v1/me`.
- **Minimisation avant LLM** : si `LLM_ENABLED=true`, emails, téléphones, cartes, pseudos et paramètres d'URL sont remplacés par des jetons avant tout appel externe ; en cas d'erreur, retour silencieux aux étages locaux.
- **Consentement explicite** requis pour toute analyse passive ; pause disponible à tout moment.

## 10. Tests et qualité

```powershell
.venv\Scripts\python.exe -m pytest -v
.venv\Scripts\python.exe -m ruff check src tests
```

La suite est **100 % hors-ligne** (mocks pour Telegram, MAX et LLM). Elle couvre notamment : les 12 signes FR/RU, les faux positifs sur messages scolaires bénins, les garde-fous, la neutralité de la base de connaissances, le simulateur, la persistance zéro-texte, l'auth `initData`, les réglages utilisateur, le limiteur de débit, la Mini App (structure ARIA et logique JS) et l'évaluation ML.

Évaluation hors-pli du modèle ML :

```powershell
.venv\Scripts\python.exe -m scam_guard.core.detection.evaluate_ml --folds 5
```

## 11. Déploiement Docker

L'image multi-étapes entraîne le modèle ML pendant le build, s'exécute sous l'utilisateur non-root `scamguard` et expose un `HEALTHCHECK` sur `/api/v1/health`.

```bash
cp .env.example .env   # renseigner PRIVACY_SECRET_SALT au minimum
docker compose up --build
```

- Ollama local optionnel : `docker compose --profile llm up --build` (puis `LLM_ENABLED=true`, `LLM_BASE_URL=http://ollama:11434/v1` dans `.env`).
- Les données SQLite sont conservées dans le volume `./data`.
- Vérification : `curl http://127.0.0.1:8000/api/v1/health`.

## 12. Dépannage

| Symptôme | Cause probable / solution |
| --- | --- |
| `PRIVACY_SECRET_SALT must be set and non-empty` | `.env` absent ou variable vide. |
| `401 Telegram authentication is not configured` | Aucun token bot : pour tester en local, `ALLOW_ANONYMOUS_WEBAPP=true` (jamais en production). |
| Le bouton Mini App n'apparaît pas | `WEBAPP_PUBLIC_URL` vide ou non HTTPS ; uniquement en conversation privée. |
| Réglages indisponibles dans la Mini App | Normal hors Telegram : `/api/v1/me` exige `initData`. |
| Premier appel lent | Le modèle ML est entraîné une fois si `ML_MODEL_PATH` est absent. |
| `429 Rate limit exceeded` | Plus de `API_RATE_LIMIT_PER_MINUTE` appels par IP et par minute. |
| `404` sur `/simulator/*` | Scénario ou session inconnu(e) (session expirée/purgée ou supprimée) ; relancer un scénario. |
| `400` sur `/simulator/*` | Choix invalide ou session déjà terminée ; relancer un scénario. |
