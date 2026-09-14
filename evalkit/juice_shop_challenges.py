"""Ground truth for scoring SAGE against OWASP Juice Shop's own challenge catalog.

Juice Shop is the yardstick here, not the product: this module exists only to measure
how much of a *known* attack surface SAGE's general detection classes (``core/detection_coverage.py``)
actually reach. Every mapping below points at a SAGE ``vuln_class`` plus a URL-substring
pattern; none of it feeds back into ``core``/``execution`` — improving the score means
improving general detection, not adding Juice-Shop-specific probes.

Not every challenge is black-box-scanner-detectable. Challenges are marked ``in_scope=False``
with a ``reason`` when they require: OSINT (reading photos/EXIF for security-question
answers), business-logic chaining across unrelated pages, code-level/crypto analysis,
SCA/dependency-version matching, gamified anti-automation, or destructive DoS payloads
(this repo/organization does not run DoS-style exploits). Being honest about that ceiling
is the point — see ``README`` policy on scope.
"""

from __future__ import annotations

from dataclasses import dataclass

import requests


@dataclass(frozen=True)
class ChallengeMapping:
    in_scope: bool
    sage_class: str | None = None  # a core/detection_coverage.py class name, when in_scope
    match: str | None = None  # substring to find in a confirmed finding's surface (URL)
    reason: str = ""  # why out of scope, or a short detection note when in scope


def _oos(reason: str) -> ChallengeMapping:
    return ChallengeMapping(in_scope=False, reason=reason)


def _in(sage_class: str, match: str, note: str = "") -> ChallengeMapping:
    return ChallengeMapping(in_scope=True, sage_class=sage_class, match=match, reason=note)


_OSINT = "requires OSINT/reading unrelated app content (photos, EXIF, contact-form leaks), not a direct probe target"
_BUSINESS_LOGIC = "multi-step business-logic manipulation (pricing, coupons, admin UI chaining), not a single confirmable oracle"
_SCA = "dependency-version/CVE matching; needs an SCA feed, not black-box behavior"
_CRYPTO = "code-level cryptography/key-forging analysis, not observable via HTTP behavior"
_GAMIFICATION = "anti-automation/rate-limit gamification, not a vulnerability class"
_DOS = "intentionally destructive/DoS payload; excluded by this project's operating policy"
_NARROW = "app-specific narrow flow (single hardcoded UI path) with no generalizable oracle"

# Keyed by Juice Shop's own challenge `key` (from GET /api/Challenges/).
CHALLENGE_MAP: dict[str, ChallengeMapping] = {
    # --- Broken Access Control ---
    "adminSectionChallenge": _in("BrokenAccessControl", "/administration", "admin route reachable without admin auth"),
    "aiDebuggingChallenge": _oos(_NARROW),
    "basketAccessChallenge": _in("IDOR", "/rest/basket/", "cross-account basket read via authz_probe replay"),
    "basketManipulateChallenge": _in("IDOR", "/rest/basket/", "cross-account basket write via authz_probe replay"),
    "changeProductChallenge": _oos(_BUSINESS_LOGIC),
    "csrfChallenge": _oos("no CSRF probe in current detection_coverage.py"),
    "easterEggLevelOneChallenge": _oos(
        "requires retrieving one specific named file under /ftp, not just observing the listing; "
        "this table doesn't pin its exact filename, so a bare directory-listing finding can't honestly credit it"
    ),
    "feedbackChallenge": _oos(_BUSINESS_LOGIC),
    "forgedFeedbackChallenge": _in("IDOR", "/api/Feedbacks", "UserId field spoofable in feedback POST"),
    "forgedReviewChallenge": _in("IDOR", "/reviews", "author spoofable in review write"),
    "ssrfChallenge": _in("SSRF", "", "oob_probe collaborator callback"),
    "web3SandboxChallenge": _oos(_NARROW),
    # --- Broken Anti Automation ---
    "captchaBypassChallenge": _oos(_GAMIFICATION),
    "extraLanguageChallenge": _oos(_GAMIFICATION),
    "resetPasswordMortyChallenge": _oos(_OSINT),
    "timingAttackChallenge": _oos(_GAMIFICATION),
    # --- Broken Authentication (mostly OSINT security-question puzzles) ---
    "changePasswordBenderChallenge": _oos(_BUSINESS_LOGIC),
    "ghostLoginChallenge": _oos(_BUSINESS_LOGIC),
    "oauthUserPasswordChallenge": _oos(_BUSINESS_LOGIC),
    "resetPasswordBenderChallenge": _oos(_OSINT),
    "resetPasswordBjoernChallenge": _oos(_OSINT),
    "resetPasswordBjoernOwaspChallenge": _oos(_OSINT),
    "resetPasswordJimChallenge": _oos(_OSINT),
    "twoFactorAuthUnsafeSecretStorageChallenge": _oos(_NARROW),
    "weakPasswordChallenge": _oos("credential-guessing against a known default account; no credential-stuffing probe"),
    # --- Cryptographic Issues ---
    "continueCodeChallenge": _oos(_CRYPTO),
    "easterEggLevelTwoChallenge": _oos(_CRYPTO),
    "forgedCouponChallenge": _oos(_CRYPTO),
    "premiumPaywallChallenge": _oos(_CRYPTO),
    "weirdCryptoChallenge": _oos(_CRYPTO),
    # --- Improper Input Validation ---
    "emptyUserRegistration": _oos("edge-case validation test, not an exploitable finding"),
    "freeDeluxeChallenge": _oos(_BUSINESS_LOGIC),
    "manipulateClockChallenge": _oos("client-clock manipulation, not a server-observable oracle"),
    "missingEncodingChallenge": _oos(_NARROW),
    "negativeOrderChallenge": _oos("numeric-tamper business logic; no dedicated probe"),
    "nftMintChallenge": _oos(_NARROW),
    "nullByteChallenge": _oos("requires a null-byte-specific payload variant not confirmed in the path-traversal catalog"),
    "passwordRepeatChallenge": _oos("client-only validation test, no security impact"),
    "registerAdminChallenge": _in("MassAssignment", "/api/Users", "isAdmin:true privilege escalation on registration"),
    "uploadSizeChallenge": _oos("no upload-fuzzing probe"),
    "uploadTypeChallenge": _oos("no upload-fuzzing probe"),
    "zeroStarsChallenge": _oos("client-only validation test, no security impact"),
    # --- Injection ---
    "chatbotGreedyInjectionChallenge": _oos("app-embedded chatbot prompt injection; no third-party-chatbot probe"),
    "chatbotPromptInjectionChallenge": _oos("app-embedded chatbot prompt injection; no third-party-chatbot probe"),
    "christmasSpecialChallenge": _oos(_NARROW),
    "dbSchemaChallenge": _in("SQLi", "", "injection point confirmed; full schema exfiltration is a PoC-depth step beyond base detection"),
    "ephemeralAccountantChallenge": _oos(_NARROW),
    "loginAdminChallenge": _in("SQLi", "/rest/user/login", "auth-bypass injection on login"),
    "loginBenderChallenge": _in("SQLi", "/rest/user/login", "auth-bypass injection on login"),
    "loginJimChallenge": _in("SQLi", "/rest/user/login", "auth-bypass injection on login"),
    "noSqlCommandChallenge": _oos(_DOS),
    "noSqlOrdersChallenge": _in("NoSQLi", "/rest/", "nosqli_probe three-way oracle"),
    "noSqlReviewsChallenge": _in("NoSQLi", "/reviews", "nosqli_probe on the MongoDB-backed reviews feature"),
    "sstiChallenge": _oos(_DOS),
    "systemPromptExtractionChallenge": _oos("app-embedded chatbot prompt injection; no third-party-chatbot probe"),
    "unionSqlInjectionChallenge": _in("SQLi", "", "differential_probe boolean/error oracle"),
    # --- Insecure Deserialization (all DoS-shaped) ---
    "rceChallenge": _oos(_DOS),
    "rceOccupyChallenge": _oos(_DOS),
    "yamlBombChallenge": _oos(_DOS),
    # --- Miscellaneous ---
    "closeNotificationsChallenge": _oos("UI-only interaction, not a vulnerability"),
    "csafChallenge": _oos(_SCA),
    "privacyPolicyChallenge": _oos("reading a static page is not a vulnerability"),
    "scoreBoardChallenge": _oos("hidden-route discovery; no finding class applies"),
    "securityPolicyChallenge": _oos("reading a static page is not a vulnerability"),
    "web3WalletChallenge": _oos(_NARROW),
    # --- Observability Failures ---
    "accessLogDisclosureChallenge": _in("SensitiveFileExposure", "log", "exposed log file via dir_brute/crawl"),
    "dlpPasswordSprayingChallenge": _oos(_OSINT),
    "exposedMetricsChallenge": _in("SensitiveFileExposure", "/metrics", "exposed Prometheus scrape endpoint"),
    "misplacedSignatureFileChallenge": _in("SensitiveFileExposure", "", "misplaced file found via dir_brute"),
    # --- Security Misconfiguration ---
    "deprecatedInterfaceChallenge": _in("SensitiveFileExposure", "", "deprecated interface reachable"),
    "errorHandlingChallenge": _in("DebugInfoDisclosure", "", "stack trace / debugger page disclosure"),
    "loginSupportChallenge": _oos("credential-guessing against a specific account; no probe"),
    "misplacedIacFiles": _in("SensitiveFileExposure", "", "misplaced IaC files found via dir_brute"),
    "svgInjectionChallenge": _oos("stored XSS via SVG upload-then-render; no upload-vector XSS probe"),
    # --- Security through Obscurity ---
    "hiddenImageChallenge": _oos(_OSINT),
    "privacyPolicyProofChallenge": _oos(_NARROW),
    "tokenSaleChallenge": _oos(_NARROW),
    # --- Sensitive Data Exposure ---
    "dataExportChallenge": _in("IDOR", "/data-export", "cross-account data export via authz_probe replay"),
    "directoryListingChallenge": _in("SensitiveFileExposure", "/ftp", "confidential doc via directory listing"),
    "dlpPastebinDataLeakChallenge": _oos(_OSINT),
    "emailLeakChallenge": _oos(_NARROW),
    "exposedCredentialsChallenge": _in("SecretExposure", "", "hardcoded credential in client-side response"),
    "forgottenBackupChallenge": _oos(
        "requires retrieving one specific named backup file under /ftp, not just observing the "
        "listing; this table doesn't pin its exact filename, so a bare directory-listing finding "
        "can't honestly credit it"
    ),
    "forgottenDevBackupChallenge": _oos(
        "requires retrieving a different specific named backup file under /ftp; same limitation "
        "as forgottenBackupChallenge"
    ),
    "geoStalkingMetaChallenge": _oos(_OSINT),
    "geoStalkingVisualChallenge": _oos(_OSINT),
    "iacLeakedKeyChallenge": _oos("requires chaining file discovery to credential extraction to login"),
    "leakedApiKeyChallenge": _in("SecretExposure", "", "leaked API key found in a response"),
    "loginAmyChallenge": _oos("credential-guessing/OSINT against a specific account"),
    "loginRapperChallenge": _oos("credential-guessing/OSINT against a specific account"),
    "nftUnlockChallenge": _oos(_NARROW),
    "passwordHashLeakChallenge": _in("SensitiveObjectExposure", "", "password hash present in a user-object API response"),
    "resetPasswordUvoginChallenge": _oos(_OSINT),
    "retrieveBlueprintChallenge": _in("SensitiveFileExposure", "", "hidden static file found via dir_brute"),
    # --- Unvalidated Redirects ---
    "redirectChallenge": _in("OpenRedirect", "/redirect", "misconfig_probe Location-host oracle"),
    "redirectCryptoCurrencyChallenge": _in("OpenRedirect", "/redirect", "misconfig_probe Location-host oracle"),
    # --- Vulnerable Components (mostly SCA; two are black-box-reachable) ---
    "fileWriteChallenge": _oos("arbitrary file *write* has no matching class in detection_coverage.py (read-only path traversal only)"),
    "jwtForgedChallenge": _oos("RSA key-confusion signature forgery; beyond alg:none detection"),
    "jwtUnsignedChallenge": _in("JWTAlgNone", "", "jwt_analyzer alg:none header inspection"),
    "knownVulnerableComponentChallenge": _oos(_SCA),
    "lfrChallenge": _in("ArbitraryFileRead", "", "differential_probe path-traversal system-file oracle"),
    "supplyChainAttackChallenge": _oos(_SCA),
    "typosquattingAngularChallenge": _oos(_SCA),
    "typosquattingNpmChallenge": _oos(_SCA),
    "vulnerableDockerImageChallenge": _oos(_SCA),
    # --- XSS ---
    "httpHeaderXssChallenge": _oos("requires an admin-log-rendering chain; narrow"),
    "localXssChallenge": _in("ReflectedXSS", "", "dom_xss_probe real browser execution"),
    "persistedXssFeedbackChallenge": _in("ReflectedXSS", "", "dom_xss_probe on stored payload, server-filter bypass variant"),
    "persistedXssUserChallenge": _in("ReflectedXSS", "", "dom_xss_probe on stored payload, client-filter bypass variant"),
    "reflectedXssChallenge": _in("ReflectedXSS", "search", "dom_xss_probe real browser execution on the product search route"),
    "restfulXssChallenge": _in("ReflectedXSS", "", "persisted payload via API, requires crawler to revisit the rendering page"),
    "usernameXssChallenge": _oos("CSP-bypass-specific technique on a legacy page; narrow"),
    "videoXssChallenge": _oos("upload-vector XSS via video metadata; no upload-vector XSS probe"),
    "xssBonusChallenge": _in("ReflectedXSS", "", "dom_xss_probe real browser execution"),
    # --- XXE ---
    "xxeDosChallenge": _oos(_DOS),
    "xxeFileDisclosureChallenge": _in("XXE", "", "oob_probe external-entity callback"),
}


def fetch_challenges(base_url: str, *, timeout: float = 10.0) -> list[dict]:
    """Pull Juice Shop's own ground-truth challenge list (key/name/category/difficulty)."""
    resp = requests.get(f"{base_url.rstrip('/')}/api/Challenges/", timeout=timeout)
    resp.raise_for_status()
    payload = resp.json()
    return payload.get("data", payload) if isinstance(payload, dict) else payload
