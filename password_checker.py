"""Local password-strength estimation and optional HIBP range lookups."""

import hashlib
import math
import os
import re
import secrets
import string
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener

from website_analyzer import _SafeRedirectHandler


HIBP_HOST = "api.pwnedpasswords.com"
HIBP_RANGE_URL = f"https://{HIBP_HOST}/range/"
LOOKUP_TIMEOUT_SECONDS = 4
MAX_RESPONSE_BYTES = 1_000_000
MAX_PASSWORD_LENGTH = 4096
LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = string.punctuation
LEET_TRANSLATION = str.maketrans({
    "@": "a",
    "0": "o",
    "1": "l",
    "$": "s",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
})
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _data_file(name):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", name)


def _load_common_passwords():
    with open(_data_file("common_passwords.txt"), encoding="utf-8") as password_file:
        return {
            line.strip().casefold()
            for line in password_file
            if line.strip() and not line.startswith("#")
        }


COMMON_PASSWORDS = _load_common_passwords()


def load_passphrase_words():
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "static",
        "data",
        "passphrase_words.txt",
    )
    with open(path, encoding="utf-8") as word_file:
        return [line.strip() for line in word_file if line.strip()]


def _external_disabled():
    return os.environ.get("EXTENSIONGUARD_DISABLE_EXTERNAL", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _request_pwned_range(prefix):
    if not re.fullmatch(r"[A-F0-9]{5}", prefix):
        raise ValueError("A five-character SHA-1 prefix is required.")
    request = Request(
        HIBP_RANGE_URL + prefix,
        headers={
            "Add-Padding": "true",
            "Accept": "text/plain",
            "User-Agent": "ExtensionGuard/1.0",
        },
    )
    opener = build_opener(_SafeRedirectHandler({HIBP_HOST}))
    with opener.open(request, timeout=LOOKUP_TIMEOUT_SECONDS) as response:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ValueError("The breach lookup response exceeded its size limit.")
    return payload.decode("utf-8")


def _check_breach(password):
    password_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = password_hash[:5], password_hash[5:]
    response_text = _request_pwned_range(prefix)
    for line in response_text.splitlines():
        parts = line.strip().split(":", 1)
        if len(parts) != 2 or not re.fullmatch(r"[A-Fa-f0-9]{35}", parts[0]):
            continue
        try:
            count = int(parts[1])
        except ValueError:
            continue
        if count < 0:
            continue
        if secrets.compare_digest(parts[0].upper(), suffix):
            return {"status": "breached", "count": count}
    return {"status": "not_found", "count": 0}


def _character_sets(password):
    sizes = {}
    if any(character in LOWERCASE for character in password):
        sizes["lowercase"] = len(LOWERCASE)
    if any(character in UPPERCASE for character in password):
        sizes["uppercase"] = len(UPPERCASE)
    if any(character in DIGITS for character in password):
        sizes["digits"] = len(DIGITS)
    if any(character in SYMBOLS for character in password):
        sizes["symbols"] = len(SYMBOLS)
    if any(not character.isascii() for character in password):
        sizes["non_ascii"] = 100
    elif any(character not in LOWERCASE + UPPERCASE + DIGITS + SYMBOLS for character in password):
        sizes["other"] = 32
    return sizes


def _has_sequence(password):
    lowered = password.casefold()
    walks = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm")
    for walk in walks:
        for index in range(len(walk) - 3):
            sequence = walk[index:index + 4]
            if sequence in lowered or sequence[::-1] in lowered:
                return True
    return False


def _has_repeated_block(password):
    return re.search(r"(.{1,4})\1{2,}", password, flags=re.DOTALL) is not None


def analyze_password(password, check_breach=False, external_disabled=None):
    """Estimate strength without returning or retaining the submitted password."""
    if not isinstance(password, str):
        raise ValueError("Enter a password as text.")
    if not password:
        raise ValueError("Enter a password to check.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError("Password is too long to analyze.")

    findings = []
    entropy_penalty = 0.0
    score_cap = 100

    def add_finding(title, severity, advice, penalty=0):
        nonlocal entropy_penalty
        findings.append({
            "title": title,
            "severity": severity,
            "advice": advice,
        })
        entropy_penalty += penalty

    length = len(password)
    sets_used = _character_sets(password)
    pool_size = sum(sets_used.values())
    raw_entropy = length * math.log2(pool_size) if pool_size else 0.0

    if length < 8:
        add_finding(
            "Very short password",
            "Critical",
            "Use at least 12 characters; short passwords are much easier to guess.",
            32,
        )
        score_cap = min(score_cap, 19)
    elif length < 12:
        add_finding(
            "Short password",
            "High",
            "Increase the length to at least 12 characters.",
            18,
        )
        score_cap = min(score_cap, 49)
    elif length >= 14:
        add_finding(
            "Good password length",
            "Low",
            "Longer unique passwords are generally harder to guess.",
        )

    if len(sets_used) == 1:
        add_finding(
            "Only one character class",
            "Medium",
            "Use a longer passphrase or a mix of character types to reduce predictability.",
            16,
        )
    elif len(sets_used) == 2:
        add_finding(
            "Limited character variety",
            "Low",
            "Consider adding another character type, or use more random words.",
            7,
        )

    canonical = password.casefold()
    normalized_leet = canonical.translate(LEET_TRANSLATION)
    common = canonical in COMMON_PASSWORDS or normalized_leet in COMMON_PASSWORDS
    if common:
        add_finding(
            "Common or predictable password",
            "Critical",
            "Choose a unique password that is not based on a common password or a simple spelling substitution.",
            raw_entropy + 1,
        )
        score_cap = min(score_cap, 10)

    if any(re.fullmatch(
        r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?|"
        r"spring|summer|autumn|fall|winter|mon(?:day)?|tues(?:day)?|wed(?:nesday)?|thu(?:rsday)?|fri(?:day)?|sat(?:urday)?|sun(?:day)?)"
        r"[\W_]*(?:19|20)?\d{2}[\W_]*",
        candidate,
    ) for candidate in (canonical, normalized_leet)):
        add_finding(
            "Month or season plus a year",
            "High",
            "Patterns like January2026! are among the first guesses attackers try, even with a symbol on the end.",
            25,
        )
        score_cap = min(score_cap, 35)

    if "password" in normalized_leet:
        add_finding(
            "Contains the word “password”",
            "High",
            "Avoid predictable words, even when letters are replaced with symbols or numbers.",
            20,
        )

    if re.search(r"(.)\1{2,}", password, flags=re.DOTALL):
        add_finding(
            "Repeated characters",
            "Medium",
            "Avoid runs such as repeated letters, digits, or symbols.",
            14,
        )
    if _has_repeated_block(password):
        add_finding(
            "Repeated character pattern",
            "Medium",
            "Avoid repeating a short block of characters.",
            14,
        )
    if _has_sequence(password):
        add_finding(
            "Sequential or keyboard-walk pattern",
            "High",
            "Avoid alphabet, number, or keyboard sequences such as abc, 1234, or qwerty.",
            20,
        )
    if re.search(r"(?:19|20)\d{2}", password) or re.search(
        r"\d{1,2}[-./]\d{1,2}[-./](?:19|20)\d{2}", password
    ):
        add_finding(
            "Contains a year or date pattern",
            "Low",
            "Avoid dates and years that may be associated with you.",
            10,
        )

    estimated_entropy = max(0.0, raw_entropy - entropy_penalty)
    strength = min(score_cap, max(0, min(100, round(estimated_entropy * 1.15))))
    if strength < 20:
        label = "Very weak"
    elif strength < 40:
        label = "Weak"
    elif strength < 60:
        label = "Fair"
    elif strength < 80:
        label = "Strong"
    else:
        label = "Very strong"

    breach = {"status": "not_checked", "count": None}
    is_disabled = _external_disabled() if external_disabled is None else external_disabled
    if check_breach:
        if is_disabled:
            breach = {"status": "disabled", "count": None}
        else:
            try:
                breach = _check_breach(password)
            except (HTTPError, URLError, TimeoutError, OSError, UnicodeError, ValueError):
                breach = {"status": "unavailable", "count": None}
            if breach["status"] == "breached":
                strength = min(strength, 10)
                label = "Very weak"
                findings.append({
                    "title": "Found in known data breaches",
                    "severity": "Critical",
                    "advice": "Do not use this password. Replace it anywhere it is used, and never reuse it on another account.",
                })

    findings.sort(key=lambda finding: SEVERITY_ORDER.get(finding["severity"], 4))
    return {
        "strength": strength,
        "label": label,
        "estimated_entropy_bits": round(estimated_entropy, 1),
        "length": length,
        "character_set_sizes": sets_used,
        "pool_size": pool_size,
        "findings": findings,
        "breach": breach,
    }


def generate_password(length=16, symbols=True):
    """Generate a password with at least one character from each selected class."""
    if not isinstance(length, int) or length < (4 if symbols else 3) or length > 128:
        raise ValueError("Password length must be between 4 and 128 characters.")
    classes = [LOWERCASE, UPPERCASE, DIGITS]
    if symbols:
        classes.append(SYMBOLS)
    characters = [secrets.choice(character_set) for character_set in classes]
    alphabet = "".join(classes)
    characters.extend(secrets.choice(alphabet) for _ in range(length - len(characters)))
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


def generate_passphrase(word_count=None):
    if word_count is None:
        word_count = secrets.choice((4, 5, 6))
    if not isinstance(word_count, int) or not 4 <= word_count <= 6:
        raise ValueError("Passphrases must contain 4 to 6 words.")
    words = load_passphrase_words()
    if len(words) < word_count:
        raise ValueError("The bundled passphrase wordlist is incomplete.")
    return "-".join(secrets.choice(words) for _ in range(word_count))

