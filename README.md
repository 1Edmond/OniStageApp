# Scam Guard Bot

Assistant pédagogique bilingue (**français / russe**) dédié à la détection de **12 signes courants d'ingénierie sociale** et à l'entraînement des collégiens/lycéens via **6 scénarios interactifs**.

> Guide complet (architecture, fonctionnalités, API, confidentialité, déploiement) : [docs/DOCUMENTATION.md](docs/DOCUMENTATION.md).

## Aperçu et principes de sécurité

- **2 fonctionnalités cœur** basées sur un référentiel YAML partagé (`12` signes, `6` scénarios) :
  1. **Vérification silencieuse par défaut** : analyse locale (Règles déterministes + ML TF-IDF/LogReg + LLM optionnel désactivé par défaut) qui reste silencieuse lorsqu'aucun signe n'est détecté et affiche au maximum 4 signes neutres et pédagogiques dans le cas contraire.
  2. **Simulateur interactif (6 scénarios)** : entraînement pas-à-pas accessible dans Telegram, MAX et la Mini App web.
- **Conformité 152-ФЗ & minimisation des données** :
  - Aucun texte de message n'est enregistré en base SQLite ni dans les logs (`PrivacyLogFilter`).
  - Les identifiants utilisateurs sont pseudonymisés par **HMAC-SHA256** (`PRIVACY_SECRET_SALT` obligatoire au démarrage).
  - Les rappels hebdomadaires sont opt-in uniquement et chiffrent `chat_id` via **HKDF + Fernet**.
- **Périmètre strictement pédagogique** :
  - Le bot n'affirme jamais de verdict absolu (« c'est une arnaque », « это мошенничество », « это обман »).
  - Il ne demande jamais de code, mot de passe ou paiement.
  - Le support aux victimes et le signalement d'incident (police, МВД, blocage de carte, signalement aux parents/école) sont explicitement exclus.
- **Souveraineté des données** :
  - La couche LLM est **désactivée par défaut**. Si `LLM_ENABLED=true`, le texte nettoyé des données personnelles est transmis au serveur `LLM_BASE_URL` configuré : ce contenu quitte alors l'infrastructure locale et l'exploitant doit en informer les utilisateurs et choisir un hébergeur conforme.

## Commandes du bot

| Commande | Usage |
| --- | --- |
| `/start` | Choix de la langue, consentement, puis menu principal (bouton Mini App en privé sur Telegram). |
| `/help` | Rappel du fonctionnement et du périmètre pédagogique. |
| `/train` ou `/sim` | Liste des 6 scénarios du simulateur. |
| `/signs` | Consultation paginée des 12 signes. |
| `/settings` | Pause des analyses, rappels opt-in, langue, suppression des données. |
| `/menu` | Réaffiche le menu principal. |

Dans un **groupe**, `/start` et `/help` affichent uniquement une notice explicative : le consentement et les rappels restent strictement individuels et doivent être activés en conversation privée. Le bot n'enregistre pas le consentement au niveau du groupe.

## Prérequis

- **Python >= 3.12** (testé avec 3.12 et 3.14).
- Facultatif : **Docker + Docker Compose** pour le déploiement.
- Facultatif : un **token de bot Telegram** (via [@BotFather](https://t.me/BotFather)) et/ou **MAX** pour activer les messageries. Sans token, l'application démarre en mode API + Mini App uniquement.
- Aucune étape de build Node.js : la Mini App est servie en HTML/CSS/JS statique.

## Installation locale

1. Créer l'environnement virtuel et installer le projet avec les dépendances de développement :
   ```powershell
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -e ".[dev]"
   ```
2. Créer la configuration locale et générer un secret fort :
   ```powershell
   Copy-Item .env.example .env
   .venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
   Reporter la valeur affichée dans `PRIVACY_SECRET_SALT` (obligatoire : le démarrage échoue si elle est vide). Générer une seconde valeur aléatoire et la reporter dans `PRIVACY_ENCRYPTION_KEY` pour séparer le chiffrement des `chat_id` de rappel du sel de pseudonymisation (si vide, la clé est dérivée de `PRIVACY_SECRET_SALT`). La clé est ensuite dérivée localement via HKDF + Fernet.
3. Vérifier le projet (tests hors-ligne et linter) :
   ```powershell
   .venv\Scripts\python.exe -m pytest -v
   .venv\Scripts\python.exe -m ruff check src tests
   ```
4. Démarrer l'application :
   ```powershell
   .venv\Scripts\python.exe -m scam_guard.main
   ```
   Ou directement avec Uvicorn :
   ```powershell
   .venv\Scripts\python.exe -m uvicorn scam_guard.main:create_configured_app --factory --host 0.0.0.0 --port 8000
   ```
   Au premier démarrage, si `ML_MODEL_PATH` est absent, le modèle ML est entraîné automatiquement. Le dossier `data/` (SQLite) est créé à la volée.

### Mode 1 — API + Mini App sans bot (test local)

Laisser `TELEGRAM_BOT_TOKEN` et `MAX_BOT_TOKEN` vides, et autoriser les appels non authentifiés **uniquement en local** :

```env
ALLOW_ANONYMOUS_WEBAPP=true
```

Puis ouvrir :
- `http://127.0.0.1:8000/` : Mini App (4 onglets ; l'onglet Réglages affiche une notice car il exige Telegram).
- `http://127.0.0.1:8000/api/v1/health` : état (`ml_loaded`, adaptateurs actifs).
- `http://127.0.0.1:8000/docs` : documentation interactive de l'API.

> Sans `ALLOW_ANONYMOUS_WEBAPP=true` et sans token, les routes `/api/v1` protégées répondent `401`.

### Mode 2 — Avec un bot Telegram

Renseigner dans `.env` :

```env
TELEGRAM_BOT_TOKEN=123456:ABC...
WEBAPP_PUBLIC_URL=https://votre-domaine-https.example
ALLOW_ANONYMOUS_WEBAPP=false
```

Le bot fonctionne en **long polling** (aucun webhook à configurer). `WEBAPP_PUBLIC_URL` doit être une URL **HTTPS publique** accessible depuis les téléphones, car Telegram refuse d'ouvrir une Mini App non HTTPS. Le bouton Mini App n'apparaît qu'en conversation privée avec le bot.

### Mode 3 — Avec MAX

Renseigner `MAX_BOT_TOKEN` (et éventuellement `MAX_API_BASE_URL`). Les adaptateurs Telegram et MAX peuvent fonctionner simultanément.

## Configuration (`.env`)

Toutes les variables sont lues depuis l'environnement ou `.env` ; les valeurs par défaut conviennent à un développement local.

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `APP_ENV` | `development` | `production` interdit le sel de démonstration `change-me`. |
| `HOST` / `PORT` | `0.0.0.0` / `8000` | Écoute Uvicorn. |
| `PRIVACY_SECRET_SALT` | *(vide, obligatoire)* | Sel HMAC-SHA256 pour pseudonymiser les identifiants (152-ФЗ). |
| `PRIVACY_ENCRYPTION_KEY` | *(vide)* | Clé Fernet explicite des `chat_id` de rappel (sinon dérivée du sel). |
| `DATABASE_PATH` | `./data/scam_guard.db` | Base SQLite (dossier créé automatiquement). |
| `TELEGRAM_BOT_TOKEN` | *(vide)* | Active l'adaptateur Telegram (sinon API seule). |
| `WEBAPP_PUBLIC_URL` | *(vide)* | URL HTTPS publique de la Mini App (obligatoire pour le bouton Telegram). |
| `MAX_BOT_TOKEN` | *(vide)* | Active l'adaptateur MAX. |
| `MAX_API_BASE_URL` | `https://platform-api.max.ru` | Endpoint de l'API MAX. |
| `DETECTION_THRESHOLD` | `0.55` | Seuil de confiance (0.1–0.95) au-delà duquel un signe est affiché. |
| `ML_MODEL_PATH` | `src/scam_guard/core/detection/model.joblib` | Artefact ML ; entraîné au démarrage s'il manque. |
| `GROUP_COOLDOWN_SECONDS` | `60` | Anti-spam des analyses en groupe par utilisateur. |
| `SIMULATION_SESSION_TTL_DAYS` | `7` | Purge des sessions de simulateur anonymes (1–90). |
| `API_RATE_LIMIT_PER_MINUTE` | `600` | Limite par IP cliente sur `/api/v1` (classe derrière un NAT). |
| `LLM_ENABLED` | `false` | Active la couche LLM optionnelle (désactivée par défaut, PII nettoyées avant appel). |
| `LLM_BASE_URL` / `LLM_MODEL` / `LLM_API_KEY` / `LLM_TIMEOUT_SECONDS` | `http://localhost:11434/v1` / `qwen2.5:3b` / *(vide)* / `5.0` | Connexion au serveur LLM compatible OpenAI. |
| `ALLOW_ANONYMOUS_WEBAPP` | `false` | Autorise les appels `/api/v1` sans `initData` — **développement local uniquement**. |

## Déploiement Docker

L'image multi-étape entraîne et embarque automatiquement le modèle ML local (`model.joblib`) et s'exécute sous l'utilisateur non-root `scamguard`.

1. Préparer `.env` à partir de `.env.example` (avec un `PRIVACY_SECRET_SALT` robuste).
2. Démarrer l'application :
   ```bash
   docker compose up --build
   ```
3. Optionnel — activer la couche LLM locale via Ollama (`LLM_ENABLED=true`, `LLM_BASE_URL=http://ollama:11434/v1`) :
   ```bash
   docker compose --profile llm up --build
   ```
4. Vérifier que le conteneur répond :
   ```bash
   curl http://127.0.0.1:8000/api/v1/health
   ```
   Le service monte `./data` en volume pour conserver la base SQLite entre les redémarrages. Sans fichier `.env` valide, le conteneur s'arrête avec l'erreur `PRIVACY_SECRET_SALT must be set and non-empty`.

## Dépannage rapide

| Symptôme | Cause probable / solution |
| --- | --- |
| `PRIVACY_SECRET_SALT must be set and non-empty` | `.env` absent, mal placé ou variable vide : le remplir avant de démarrer. |
| `401 Telegram authentication is not configured` sur `/api/v1` | Aucun `TELEGRAM_BOT_TOKEN` : pour tester en local, mettre `ALLOW_ANONYMOUS_WEBAPP=true` (jamais en production). |
| Le bouton Mini App n'apparaît pas dans Telegram | `WEBAPP_PUBLIC_URL` vide ou non HTTPS ; la Mini App n'est proposée qu'en conversation privée. |
| Réglages indisponibles dans la Mini App | Normal hors Telegram : les routes `/api/v1/me` exigent une `initData` valide. |
| Premier appel lent | Le modèle ML est entraîné une fois si `ML_MODEL_PATH` est absent. |
| `429 Rate limit exceeded` | Plus de `API_RATE_LIMIT_PER_MINUTE` appels par IP et par minute ; ajuster ou placer un limiteur partagé derrière un proxy. |

## Telegram Mini App & HTTPS

- Telegram exige une URL **HTTPS** valide pour `WEBAPP_PUBLIC_URL` afin d'ouvrir la Mini App depuis le bot.
- En démonstration ou production, placer l'application derrière un reverse proxy TLS (Caddy, Nginx) ou un tunnel HTTPS pointant vers le port `8000`.
- Pour tester la Mini App localement dans un navigateur sans en-tête `X-Telegram-Init-Data`, définir `ALLOW_ANONYMOUS_WEBAPP=true` dans `.env` (uniquement en développement local), puis ouvrir `http://127.0.0.1:8000/`.
- La Mini App propose 4 onglets : **Simulateur**, **Vérifier un texte**, **Les 12 signes** et **Réglages**. L'onglet Réglages (consentement, pause, rappels, suppression des données) et la synchronisation de la langue avec la préférence du bot passent par `GET/PATCH/DELETE /api/v1/me`, qui exige une `initData` Telegram valide : ouvrir la Mini App depuis le bot pour y accéder.
- Les routes `/api/v1/simulator/*` exigent une `initData` Telegram valide (sauf `ALLOW_ANONYMOUS_WEBAPP=true`) : une session de simulation est liée à l'utilisateur pseudonymisé qui l'a démarrée, et les sessions anonymes sont purgées après `SIMULATION_SESSION_TTL_DAYS` jours.
- `/api/v1` est protégé par un limiteur de débit en mémoire par client (`API_RATE_LIMIT_PER_MINUTE`, défaut `600` pour absorber une classe derrière une même adresse IP). En déploiement multi-instances ou derrière un reverse proxy, configurer les en-têtes de proxy (`FORWARDED_ALLOW_IPS`) et préférer un limiteur partagé (reverse proxy ou Redis).

## Évaluation du modèle ML

Le rapport hors-pli (validation croisée) mesure précision/rappel/F1 par signe ainsi que `macro_f1`, `micro_f1` et `subset_accuracy` :

```bash
.venv/Scripts/python.exe -m scam_guard.core.detection.evaluate_ml --folds 5
```
