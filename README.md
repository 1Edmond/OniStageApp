# Scam Guard Bot

Assistant pédagogique bilingue (**français / russe**) dédié à la détection de **12 signes courants d'ingénierie sociale** et à l'entraînement des collégiens/lycéens via **6 scénarios interactifs**.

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

## Installation locale

1. Créer et activer un environnement virtuel Python `>= 3.12`, puis installer le projet et les dépendances de développement :
   ```powershell
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -e ".[dev]"
   ```
2. Copier `.env.example` vers `.env` et définir un secret fort pour `PRIVACY_SECRET_SALT` :
   ```powershell
   Copy-Item .env.example .env
   ```
3. Lancer les tests (100 % hors-ligne) et le linter :
   ```powershell
   .venv\Scripts\python.exe -m pytest -v
   .venv\Scripts\python.exe -m ruff check src tests
   ```
4. Démarrer l'application (API + Mini App + adaptateurs configurés) :
   ```powershell
   .venv\Scripts\python.exe -m scam_guard.main
   ```
   Ou directement avec Uvicorn :
   ```powershell
   .venv\Scripts\python.exe -m uvicorn scam_guard.main:create_configured_app --factory --host 0.0.0.0 --port 8000
   ```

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

## Telegram Mini App & HTTPS

- Telegram exige une URL **HTTPS** valide pour `WEBAPP_PUBLIC_URL` afin d'ouvrir la Mini App depuis le bot.
- En démonstration ou production, placer l'application derrière un reverse proxy TLS (Caddy, Nginx) ou un tunnel HTTPS pointant vers le port `8000`.
- Pour tester la Mini App localement dans un navigateur sans en-tête `X-Telegram-Init-Data`, définir `ALLOW_ANONYMOUS_WEBAPP=true` dans `.env` (uniquement en développement local), puis ouvrir `http://127.0.0.1:8000/`.
