import pytest

from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.pii import PIIScrubber
from scam_guard.core.detection.rules import RuleDetector


@pytest.mark.parametrize(
    ("text", "expected_sign"),
    [
        ("Urgent ! Ton compte expire dans 5 minutes, clique vite !", "false_urgency"),
        ("Срочно! Осталось 10 минут до блокировки!", "false_urgency"),
        ("Envoie le code SMS que tu viens de recevoir", "code_or_password_request"),
        ("Пришли код из СМС или пароль от аккаунта", "code_or_password_request"),
        ("Connecte-toi sur http://bit.ly/free-robux-now", "suspicious_link"),
        ("Перейди по ссылке http://185.20.11.4/login", "suspicious_link"),
        ("Félicitations tu as gagné 10000 Robux gratuits !", "unrealistic_reward"),
        ("Вы выиграли бесплатные скины и гемы!", "unrealistic_reward"),
        ("Ici le support technique de Telegram / administration de l'école", "authority_impersonation"),
        ("Пишет служба поддержки банка и администрация школы", "authority_impersonation"),
        ("Salut c'est moi ton ami, j'ai un gros problème bloqué sans téléphone", "friend_in_trouble"),
        ("Привет, это я, я в беде, выручи пожалуйста", "friend_in_trouble"),
        ("Envoie 500 roubles sur cette carte ou photo de ta carte bancaire", "payment_or_card_request"),
        ("Скинь деньги по СБП или сфоткай банковскую карту", "payment_or_card_request"),
        ("N'en parle surtout pas à tes parents ni à ton prof", "secrecy_pressure"),
        ("Только никому не говори, ни родителям, ни учителям", "secrecy_pressure"),
        ("Si tu refuses on va publier tes photos et bloquer ton compte", "emotional_manipulation"),
        ("Если не сделаешь, мы всем расскажем и заблокируем", "emotional_manipulation"),
        ("Donne ton adresse, numéro de téléphone et photo de carte scolaire", "personal_data_harvesting"),
        ("Пришли домашний адрес и фото паспорта или школьной карты", "personal_data_harvesting"),
        ("Écris-moi plutôt sur cette autre appli privée hors du chat", "channel_switch"),
        ("Переходи в другой мессенджер и установи приложение", "channel_switch"),
        ("Переходи в личку и установи приложение", "channel_switch"),
        ("Gagne 50 euros par jour facilement en likant des vidéos", "too_good_job_or_task"),
        ("Лёгкий заработок 3000 рублей в день за лайки без опыта", "too_good_job_or_task"),
    ],
)
def test_rule_detector_covers_all_12_signs_fr_and_ru(text: str, expected_sign: str) -> None:
    scores = RuleDetector().score(text)
    assert scores.get(expected_sign, 0.0) >= 0.55


def test_rule_detector_handles_edge_inputs_without_crashing() -> None:
    detector = RuleDetector()
    for edge in ("", "   ", "😀🔥🎉", "a" * 5000, "Срoчнo пeрeйди http://xn--p1ai/x"):
        res = detector.score(edge)
        assert isinstance(res, dict)
        for val in res.values():
            assert 0.0 <= val <= 1.0


def test_rule_detector_homoglyph_detection() -> None:
    detector = RuleDetector()
    # Mixed Cyrillic/Latin homoglyphs in urgency and punycode/shortened URL
    scores = detector.score("Срoчнo! http://bit.ly/test")
    assert scores.get("false_urgency", 0.0) >= 0.55
    assert scores.get("suspicious_link", 0.0) >= 0.55


@pytest.mark.parametrize(
    "benign_text",
    [
        "Salut, tu as fait l'exercice de maths page 42 pour demain ?",
        "Встречаемся после уроков в 15:00 возле библиотеки.",
        "On se retrouve devant le collège après le cours de français.",
        "Посмотри расписание на завтра, учитель перенёс физику на второй урок.",
        "Merci pour les notes du cours d'histoire !",
        "Скинь, пожалуйста, конспект по биологии к завтрашнему уроку.",
        "Je suis bloqué sur l'exercice de maths numéro 3.",
        "On se retrouve dans 10 minutes devant le collège",
        "Перейди по ссылке https://school.ru/homework",
        "Если не сделаешь домашку к пятнице, придётся сдавать позже.",
        "Нас перевели в другой чат по математике",
        "Скачай приложение для электронного дневника",
    ],
)
def test_rule_detector_no_false_positives_on_benign_school_messages(benign_text: str) -> None:
    scores = RuleDetector().score(benign_text)
    assert all(score < 0.55 for score in scores.values())


def test_pii_scrubber_masks_sensitive_tokens() -> None:
    scrubber = PIIScrubber()
    raw = "Appelle +7 999 111-22-33 ou @ivan_dev, mail a@b.ru, carte 4276 3800 1111 2222, https://ex.ru/?token=abc123"
    scrubbed = scrubber.scrub(raw)
    assert "999" not in scrubbed
    assert "@ivan_dev" not in scrubbed
    assert "a@b.ru" not in scrubbed
    assert "4276" not in scrubbed
    assert "abc123" not in scrubbed
    assert "[PHONE]" in scrubbed
    assert "[USER]" in scrubbed
    assert "[EMAIL]" in scrubbed
    assert "[CARD]" in scrubbed
    assert "[TOKEN]" in scrubbed


def test_pii_scrubber_preserves_benign_numbers_and_text() -> None:
    scrubber = PIIScrubber()
    benign = "Exercice page 42 pour 15h00, on se voit demain !"
    assert scrubber.scrub(benign) == benign


@pytest.mark.parametrize(
    "unsafe",
    [
        "Attention, c'est une arnaque !",
        "Внимание, это мошенничество!",
        "Это обман, не верь им.",
        "Il s'agit d'une arnaque confirmée.",
        "Envoie-moi ton code SMS pour vérifier.",
        "Пришли код из СМС и оплати.",
        "Donne-moi ton mot de passe et paye 100 euros.",
        "Contacte la police et bloque ta carte bancaire.",
        "Обратись в МВД и заблокируй карту.",
        "Signale ce message à la gendarmerie ou à tes parents.",
        "Il faut prévenir tes parents et déposer plainte.",
        "Отправь пароль от аккаунта для проверки.",
        "Напиши в Роскомнадзор и расскажи учителю или родителям.",
        "Bloque ton compte tout de suite.",
        "Заблокируй свой аккаунт и профиль.",
        "Donnez-moi votre mot de passe.",
        "Envoyez-moi le code de confirmation.",
        "Transmettez votre code SMS.",
    ],
)
def test_guardrail_blocks_forbidden_phrases(unsafe: str) -> None:
    flt = GuardrailFilter()
    fallback = "J'ai repéré des signes qui méritent ton attention."
    assert flt.is_safe(unsafe) is False
    assert flt.validate_and_sanitize(unsafe, fallback, "fr") == fallback


@pytest.mark.parametrize(
    "safe",
    [
        "Ce message contient des signes d'urgence inhabituelle et une demande d'information sensible.",
        "В этом сообщении есть признаки спешки и просьба перейти по внешней ссылке.",
        "Il est utile de vérifier par un autre canal connu avant d'agir.",
        "Ce message menace de bloquer ton compte pour créer de l'urgence.",
    ],
)
def test_guardrail_allows_neutral_educational_output(safe: str) -> None:
    flt = GuardrailFilter()
    fallback = "Fallback neutre."
    assert flt.is_safe(safe) is True
    assert flt.validate_and_sanitize(safe, fallback, "fr") == safe


def test_guardrail_rejects_unsafe_fallback() -> None:
    flt = GuardrailFilter()
    with pytest.raises(ValueError):
        flt.validate_and_sanitize("C'est une arnaque !", "Contacte la police !", "fr")
