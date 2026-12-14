from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
_LATIN_RE = re.compile(r"[a-z]")
_WORD_RE = re.compile(r"[a-z\u0400-\u04ff0-9_]+")
_URL_RE = re.compile(r"https?://[^\s<>\"']+")

_CYRILLIC_TO_LATIN = str.maketrans({
    "а": "a",
    "е": "e",
    "ё": "e",
    "і": "i",
    "к": "k",
    "м": "m",
    "о": "o",
    "р": "p",
    "с": "c",
    "т": "t",
    "у": "y",
    "х": "x",
})

_LATIN_TO_CYRILLIC = str.maketrans({
    "a": "а",
    "e": "е",
    "i": "і",
    "k": "к",
    "m": "м",
    "o": "о",
    "p": "р",
    "c": "с",
    "t": "т",
    "y": "у",
    "x": "х",
})


@dataclass(frozen=True)
class _WeightedPattern:
    pattern: re.Pattern[str]
    weight: float


def _fold_mixed_tokens(text: str, *, to_cyrillic: bool) -> str:
    """Fold homoglyphs only inside tokens that mix Cyrillic and Latin scripts."""
    table = _LATIN_TO_CYRILLIC if to_cyrillic else _CYRILLIC_TO_LATIN

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if _CYRILLIC_RE.search(token) and _LATIN_RE.search(token):
            return token.translate(table)
        return token

    return _WORD_RE.sub(_replace, text)


def _fold_urls(text: str) -> str:
    """Fold Cyrillic homoglyphs inside URLs to Latin for domain/path inspection."""
    return _URL_RE.sub(lambda m: m.group(0).translate(_CYRILLIC_TO_LATIN), text)


def _p(regex: str, weight: float) -> _WeightedPattern:
    return _WeightedPattern(pattern=re.compile(regex, re.IGNORECASE), weight=weight)


_SIGN_RULES: dict[str, tuple[_WeightedPattern, ...]] = {
    "false_urgency": (
        _p(r"\b(?:urgent|urgente|immédiatement|tout de suite|au plus vite)\b", 0.25),
        _p(r"\bvite\b", 0.20),
        _p(
            r"\b(?:urgent|urgente|immédiatement|tout de suite|au plus vite|vite|"
            r"срочно|немедленно|быстрее|прямо сейчас)\b"
            r"(?=[\s\S]{0,80}(?:https?://|clique|code|mot de passe|paye|transf[eè]re|"
            r"перейди|пришли|оплати|скинь|нажми|пароль|блокир))",
            0.45,
        ),
        _p(r"\b(?:expire dans|dernière chance|avant blocage)\b", 0.65),
        _p(r"\bdans \d+\s*min(?:utes?)?\b", 0.20),
        _p(r"\b(?:compte|accès)\s+(?:va\s+être|sera)\s+(?:bloqué|suspendu|supprimé)\b", 0.70),
        _p(r"\b(?:срочно|немедленно)\b", 0.25),
        _p(r"\b(?:быстрее|прямо сейчас)\b", 0.20),
        _p(r"\b(?:осталось\s*\d+\s*мин\w*|до блокировки|истекает|последний шанс)\b", 0.65),
        _p(r"\bаккаунт\s+(?:будет\s+)?заблокир\w*", 0.70),
    ),
    "code_or_password_request": (
        _p(r"\bcode\s*(?:sms|pin|de confirmation|de vérification|d'accès|secret)\b", 0.75),
        _p(
            r"\b(?:envoie|donne|dis|transmets|partage|indique|communique)\b"
            r"[\s\S]{0,30}\b(?:code|mot de passe)\b",
            0.75,
        ),
        _p(
            r"\bmot de passe\b[\s\S]{0,30}"
            r"\b(?:envoie|donne|transmets|communique|confirme)\b",
            0.75,
        ),
        _p(r"\bmot de passe\b", 0.20),
        _p(r"\bкод\s+(?:из\s+)?(?:смс|sms|подтверждени\w*|доступа)\b", 0.75),
        _p(r"\b(?:пришли|скинь|назови|отправь|сообщи|скажи)\b[\s\S]{0,30}\b(?:код|пароль)\b", 0.75),
        _p(r"\b(?:пароль от|пин-?код|логин и пароль)\b", 0.70),
    ),
    "suspicious_link": (
        _p(r"https?://(?:bit\.ly|t\.co|tinyurl\.com|clck\.ru|vk\.cc|goo\.gl|cutt\.ly|rb\.gy)/", 0.80),
        _p(r"https?://t\.me/\+", 0.75),
        _p(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|\b)", 0.85),
        _p(r"https?://[^\s]*xn--", 0.75),
        _p(r"\b(?:clique|connecte-toi)\s+(?:ici|sur)\s+https?://", 0.30),
        _p(r"\b(?:перейди|зайди)\s+по\s+ссылке\s+https?://", 0.30),
    ),
    "unrealistic_reward": (
        _p(
            r"\b(?:félicitations|bravo)\b[\s\S]{0,60}\b(?:gagné|gagne)\b"
            r"[\s\S]{0,80}\b(?:prix|cadeau|bonus|robux|skins?|gemmes?|diamants?|"
            r"argent|euros?|roubles?|iphone|console|abonnement)\b",
            0.75,
        ),
        _p(
            r"\b(?:tu as|vous avez)\s+gagné\b[\s\S]{0,60}"
            r"\b(?:gratuit|cadeau|bonus|robux|skins?|gemmes?|diamants?|argent|"
            r"euros?|roubles?|iphone|console|abonnement)\b",
            0.70,
        ),
        _p(r"\b(?:\d+\s*)?(?:robux|v-?bucks|gemmes?|diamants?|skins?)\s+gratuits?\b", 0.75),
        _p(
            r"\b(?:вы|ты)\s+выиграл\w*\b[\s\S]{0,60}"
            r"\b(?:приз|подар\w*|деньг\w*|рубл\w*|бесплатн\w*|скин\w*|гем\w*|"
            r"робукс\w*|кристалл\w*|айфон|консол\w*)\b",
            0.70,
        ),
        _p(r"\bпоздравля\w*[\s\S]{0,40}\b(?:выигр\w*|приз\w*|подар\w*)\b", 0.75),
        _p(r"\bбесплатн\w*\s+(?:скин\w*|гем\w*|робукс\w*|кристалл\w*|подар\w*)\b", 0.75),
    ),
    "authority_impersonation": (
        _p(r"\b(?:support technique|service (?:client|technique|sécurité)|équipe de sécurité)\b", 0.70),
        _p(r"\badministration\s+de\s+l['’]?(?:école|établissement|collège|lycée)\b", 0.75),
        _p(r"\bmodérateur\s+(?:officiel|telegram|discord|roblox)\b", 0.70),
        _p(r"\b(?:служба поддержки|техподдержка|сотрудник\s+(?:банка|безопасности|поддержки))\b", 0.70),
        _p(r"\bадминистраци\w*\s+(?:школы|сайта|канала|сервиса|банка)\b", 0.75),
        _p(r"\bофициальн\w*\s+(?:представител\w*|поддержк\w*)\b", 0.65),
    ),
    "friend_in_trouble": (
        _p(r"\bc['’]est moi\b.{0,30}\b(?:ami|pote|camarade)\b", 0.65),
        _p(r"\b(?:j['’]ai un (?:gros )?problème|sans téléphone|téléphone cassé)\b", 0.70),
        _p(r"\bje suis bloqué\b.{0,25}\b(?:sans|dehors|loin|aide|argent)\b", 0.65),
        _p(r"\b(?:dépann(?:e|er)|aide-moi vite)\b", 0.60),
        _p(r"\b(?:это я|привет, это я)\b.{0,30}\b(?:в беде|выручи|помоги|друг)\b", 0.70),
        _p(r"\b(?:я в беде|выручи пожалуйста|сломался телефон|нет доступа к телефону)\b", 0.75),
    ),
    "payment_or_card_request": (
        _p(r"\b(?:envoie|transfère|verse|paye)\b.{0,30}\b(?:euros?|roubles?|argent|carte|€)\b", 0.75),
        _p(r"\b(?:carte bancaire|numéro de carte|photo de (?:ta )?carte|cvv|cvc)\b", 0.75),
        _p(r"\b(?:скинь|переведи|отправь|оплати)\b.{0,30}\b(?:деньги|рубл\w*|по сбп|на карту)\b", 0.75),
        _p(r"\b(?:по сбп|банковск\w*\s+карт\w*|номер карты|сфоткай\s+.*карт\w*|cvv|cvc)\b", 0.75),
    ),
    "secrecy_pressure": (
        _p(r"\bn['’]en parle\b.{0,30}\b(?:pas|personne|parents?|prof|profs?)\b", 0.75),
        _p(r"\b(?:ne dis rien|surtout pas à tes parents|ni à ton prof|garde ça secret)\b", 0.75),
        _p(r"\b(?:только )?никому не говори\b", 0.75),
        _p(r"\b(?:не рассказывай|ни родителям|ни учителям|держи в секрете)\b", 0.70),
    ),
    "emotional_manipulation": (
        _p(r"\bsi tu refuses\b.{0,45}\b(?:publier|bloquer|supprimer|photos?|compte)\b", 0.75),
        _p(r"\b(?:on va publier tes photos|bloquer ton compte|tout le monde saura|tu vas regretter)\b", 0.75),
        _p(r"\b(?:если не сделаешь|если откажешься)\b", 0.30),
        _p(r"\b(?:всем расскажем|опубликуем.*фото|заблокируем|пожалеешь|разошлём всем)\b", 0.70),
    ),
    "personal_data_harvesting": (
        _p(r"\b(?:donne|envoie|indique)\b.{0,35}\b(?:adresse|numéro de téléphone|carte scolaire|passeport)\b", 0.75),
        _p(r"\b(?:photo de (?:ta )?carte scolaire|adresse complète|pièce d['’]identité)\b", 0.75),
        _p(r"\b(?:пришли|напиши|укажи|скинь)\b.{0,35}\b(?:домашний адрес|адрес|номер телефона|паспорт\w*|школьн\w*\s+карт\w*)\b", 0.75),
        _p(r"\b(?:фото паспорта|школьной карты|данные паспорта|снилс)\b", 0.75),
    ),
    "channel_switch": (
        _p(r"\b(?:écris|parle|contacte|rejoins)-?moi\b.{0,35}\b(?:autre appli|hors du chat|en privé)\b", 0.75),
        _p(r"\b(?:hors du chat|autre appli privée|installe (?:cette |l['’])?appli(?:cation)?)\b", 0.70),
        _p(r"\bпереходи в другой мессенджер\b", 0.75),
        _p(r"\b(?:переходи в личку|в другой чат)\b", 0.35),
        _p(r"\b(?:скачай|установи)\s+приложение\b", 0.35),
    ),
    "too_good_job_or_task": (
        _p(r"\bgagne\s+\d+\s*(?:euros?|€|roubles?)\s+par jour\b", 0.75),
        _p(r"\b(?:en likant des vidéos|argent facile|sans expérience|revenus? rapides?)\b", 0.70),
        _p(r"\b(?:лёгкий заработок|легкий заработок)\b", 0.70),
        _p(r"\b\d+\s*(?:рубл\w*|руб\.?|₽)\s*в день\b", 0.70),
        _p(r"\b(?:за лайки|без опыта|подработка без вложений)\b", 0.60),
    ),
}

_MAX_INPUT_CHARS = 10_000


class RuleDetector:
    """Deterministic bilingual (FR/RU) rule-based scorer for the 12 scam signs."""

    def score(self, text: str) -> dict[str, float]:
        """Return per-sign confidence scores in [0.0, 1.0] for matched signs."""
        if not text or not text.strip():
            return {}

        bounded = text[:_MAX_INPUT_CHARS]
        normalized = unicodedata.normalize("NFKC", bounded).lower()
        latin_view = _fold_urls(_fold_mixed_tokens(normalized, to_cyrillic=False))
        cyrillic_view = _fold_mixed_tokens(normalized, to_cyrillic=True)

        views = (normalized, latin_view, cyrillic_view)
        results: dict[str, float] = {}

        for sign_id, patterns in _SIGN_RULES.items():
            total = 0.0
            for rule in patterns:
                if any(rule.pattern.search(view) for view in views):
                    total += rule.weight
            if total > 0.0:
                results[sign_id] = round(min(1.0, total), 4)

        return results
