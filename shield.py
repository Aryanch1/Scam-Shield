"""
Scam Shield
===========

Paste any message, SMS, email, or offer and Scam Shield scores how likely it
is to be a scam. It works fully offline: a rule engine checks the text against
weighted warning signals ("red flags"), explains every flag it found in plain
words, and ends with clear advice.

Author: Aryanmouli Cherupalli
License: MIT
"""

import json
import re
import sys

# ---------------------------------------------------------------------------
# Rule definitions.
#
# Each rule has:
#   id       - short machine name
#   family   - the group it belongs to (used for advice)
#   weight   - points added to the score when the rule fires
#   patterns - regular expressions; the rule fires if ANY pattern matches
#   why      - the plain-words explanation shown to the user
#
# Some rules need real logic instead of a regex (lookalike domains, shouting
# in capital letters). Those carry a "check" function name instead.
# ---------------------------------------------------------------------------

RULES = [
    # ---- Family: Urgency pressure -------------------------------------
    {
        "id": "urg_deadline",
        "family": "Urgency pressure",
        "weight": 10,
        "patterns": [
            r"\burgent(ly)?\b",
            r"\bimmediately\b",
            r"\bact now\b",
            r"\bright now\b",
            r"\bwithin (the next )?\d+ (hours?|hrs?|minutes?|mins?|days?)\b",
            r"\btime is running out\b",
        ],
        "why": "It pressures you to act fast. Scammers rush you so you do not have time to think or check.",
    },
    {
        "id": "urg_account_closure",
        "family": "Urgency pressure",
        "weight": 15,
        "patterns": [
            r"account (will be|is being|has been) (blocked|suspended|closed|frozen|deactivated|terminated)",
            r"(blocked|suspended|closed|frozen) (within|in) \d+",
            r"\b(sim card|number) will be (blocked|deactivated)\b",
        ],
        "why": "It threatens that your account will be blocked or closed. Real banks give written notice and time; they do not cut you off by text message.",
    },
    {
        "id": "urg_legal_threat",
        "family": "Urgency pressure",
        "weight": 15,
        "patterns": [
            r"\blegal action\b",
            r"\barrest warrant\b",
            r"\bpolice case\b",
            r"\bcourt notice\b",
            r"\bprosecution\b",
            r"\byou will be arrested\b",
        ],
        "why": "It threatens arrest or legal trouble. Police and courts do not threaten people over chat or collect money by phone.",
    },
    {
        "id": "urg_expiry",
        "family": "Urgency pressure",
        "weight": 8,
        "patterns": [
            r"\bexpires (today|soon|tonight|in \d+)\b",
            r"\blast chance\b",
            r"\blimited (seats|period|offer|slots|time offer)\b",
            r"\boffer ends\b",
            r"\bonly \d+ (seats|slots|places) left\b",
        ],
        "why": "It says the offer expires almost immediately. Fake deadlines are a classic pressure trick.",
    },
    # ---- Family: Money requests ---------------------------------------
    {
        "id": "mon_fee_to_receive",
        "family": "Money requests",
        "weight": 20,
        "patterns": [
            r"\b(processing|clearance|release|handling|delivery|insurance) fee\b",
            r"\bfee (to|for) (claim|receive|release|unlock|collect|withdraw)\b",
            r"\bpay [^.]{0,40} to (claim|receive|release|unlock) \b",
        ],
        "why": "It asks you to pay a fee before you can receive money or a prize. Real prizes and real refunds never work this way: you never pay to receive.",
    },
    {
        "id": "mon_gift_card",
        "family": "Money requests",
        "weight": 15,
        "patterns": [
            r"\bgift cards?\b",
            r"\b(google play|itunes|steam|amazon) cards?\b",
            r"\bscratch card (code|number)\b",
        ],
        "why": "It asks for payment in gift cards. No real company, bank, or government office accepts gift cards as payment. This request alone is a near-certain sign of a scam.",
    },
    {
        "id": "mon_crypto",
        "family": "Money requests",
        "weight": 15,
        "patterns": [
            r"\bbitcoin\b",
            r"\bcryptocurrency\b",
            r"\bcrypto\b",
            r"\busdt\b",
            r"\bethereum\b",
            r"\bcrypto wallet\b",
        ],
        "why": "It pushes payment or investment in cryptocurrency. Crypto payments cannot be reversed, which is exactly why scammers love them.",
    },
    {
        "id": "mon_wire_transfer",
        "family": "Money requests",
        "weight": 12,
        "patterns": [
            r"\bwire transfer\b",
            r"\bwestern union\b",
            r"\bmoneygram\b",
            r"\bmoney order\b",
        ],
        "why": "It asks for a wire transfer or money order. These payments are almost impossible to get back once sent.",
    },
    {
        "id": "mon_advance_fee",
        "family": "Money requests",
        "weight": 18,
        "patterns": [
            r"\bregistration fee\b",
            r"\bjoining fee\b",
            r"\bsecurity deposit\b",
            r"\badvance payment\b",
            r"\bactivation fee\b",
            r"\bpay [^.]{0,30} to (start|join|begin|activate)\b",
            r"\bdeposit of (rs\.?|inr|\$|₹) ?[\d,]+",
        ],
        "why": "It asks for money up front before a job, a prize, or a service starts. Honest employers pay you; they never charge you to start work.",
    },
    {
        "id": "mon_bank_details",
        "family": "Money requests",
        "weight": 18,
        "patterns": [
            r"(share|send|provide|give) [^.]{0,30}(bank account|account number|iban|routing number)",
            r"\byour bank account (number|details)\b",
        ],
        "why": "It asks for your bank account details. A stranger who needs your account number to 'send you money' is setting up a theft, not a payment.",
    },
    {
        "id": "mon_refund_bait",
        "family": "Money requests",
        "weight": 12,
        "patterns": [
            r"\brefund (is )?(pending|waiting|ready)\b",
            r"\bclaim your refund\b",
            r"\bcashback [^.]{0,25}(credited|claim|waiting)\b",
            r"\bmoney has been credited\b",
        ],
        "why": "It dangles a refund or cashback that you were not expecting. Fake refund messages are bait to steal card or account details.",
    },
    # ---- Family: Impersonation ----------------------------------------
    {
        "id": "imp_bank",
        "family": "Impersonation",
        "weight": 15,
        "patterns": [
            r"\bhdfc\b",
            r"\bicici\b",
            r"\bsbi\b",
            r"\bstate bank\b",
            r"\baxis bank\b",
            r"\bkotak\b",
            r"\bchase bank\b",
            r"\bbank of america\b",
            r"\bwells fargo\b",
            r"\bbarclays\b",
            r"\bhsbc\b",
            r"\breserve bank\b",
            r"\brbi\b",
            r"\byour bank\b",
        ],
        "why": "It claims to be a bank. Banks do not send links or ask for codes by message; check inside your official banking app instead.",
    },
    {
        "id": "imp_government",
        "family": "Impersonation",
        "weight": 15,
        "patterns": [
            r"\bincome tax (department|dept)\b",
            r"\birs\b",
            r"\bcustoms (department|office|officer)\b",
            r"\bgovernment (department|of india|office)\b",
            r"\bministry of\b",
            r"\bsocial security administration\b",
            r"\btax department\b",
        ],
        "why": "It claims to be a government office. Government departments send official letters; they do not demand instant payment or codes by message.",
    },
    {
        "id": "imp_police",
        "family": "Impersonation",
        "weight": 15,
        "patterns": [
            r"\bcyber (cell|crime|police)\b",
            r"\bcbi\b",
            r"\bfbi\b",
            r"\binterpol\b",
            r"\bpolice (department|officer|headquarters)\b",
            r"\bnarcotics (department|bureau)\b",
        ],
        "why": "It claims to be the police or an investigation agency. Real police never interrogate or fine people over a chat or a video call.",
    },
    {
        "id": "imp_delivery",
        "family": "Impersonation",
        "weight": 12,
        "patterns": [
            r"\b(parcel|package) (is|was) (held|stuck|undelivered|returned)\b",
            r"\bdelivery (failed|attempt failed|could not be completed)\b",
            r"\bpackage could not be delivered\b",
            r"\bfedex\b",
            r"\bdhl\b",
            r"\busps\b",
            r"\bcourier (charge|fee|partner)\b",
        ],
        "why": "It claims a parcel or delivery problem. Delivery companies do not ask for small extra payments or card details through random message links.",
    },
    {
        "id": "imp_support",
        "family": "Impersonation",
        "weight": 10,
        "patterns": [
            r"\bcustomer care (number|helpline|executive)\b",
            r"\b(technical )?support team [^.]{0,30}(call|contact|reach)\b",
            r"\bhelpline number\b",
            r"\bcall (our|the) (support|customer care|helpdesk)\b",
        ],
        "why": "It pushes you to call an unofficial 'customer care' number. Fake support numbers found in messages connect you to the scammer, not the company.",
    },
]

RULES += [
    # ---- Family: Link signals ------------------------------------------
    {
        "id": "lnk_shortener",
        "family": "Link signals",
        "weight": 15,
        "patterns": [
            r"\bbit\.ly\b",
            r"\btinyurl\.com\b",
            r"\bt\.co/",
            r"\bgoo\.gl\b",
            r"\brb\.gy\b",
            r"\bcutt\.ly\b",
            r"\bis\.gd\b",
            r"\bbuff\.ly\b",
            r"\bshorturl\.at\b",
        ],
        "why": "It uses a shortened link that hides where it really goes. Honest companies link to their own website, not to a hidden address.",
    },
    {
        "id": "lnk_ip_address",
        "family": "Link signals",
        "weight": 18,
        "patterns": [
            r"https?://\d{1,3}(\.\d{1,3}){3}",
        ],
        "why": "The link is a raw number address (an IP address) instead of a company website name. Real companies never send links like this.",
    },
    {
        "id": "lnk_bad_tld",
        "family": "Link signals",
        "weight": 8,
        "patterns": [
            r"https?://[^\s/]+\.(xyz|top|click|buzz|loan|win|rest|cam|icu|uno|fun|club)\b",
            r"\b[a-z0-9-]+\.(xyz|top|click|buzz|loan|win|rest|cam|icu|uno)\b",
        ],
        "why": "The link uses a cheap, unusual address ending (like .xyz or .top) that is strongly linked to throwaway scam sites.",
    },
    {
        "id": "lnk_http_only",
        "family": "Link signals",
        "weight": 5,
        "patterns": [
            r"http://[^\s]+",
        ],
        "why": "The link is not secure (it starts with http, not https). Never enter passwords, codes, or card details on such a page.",
    },
    {
        "id": "lnk_verify_words",
        "family": "Link signals",
        "weight": 10,
        "patterns": [
            r"https?://[^\s]*(verify|secure-login|login-verify|update-info|confirm-account|account-verify)[^\s]*",
        ],
        "why": "The link address itself is stuffed with words like 'verify' and 'secure-login' to look official. Real bank addresses are short and simple.",
    },
    # ---- Family: Too good to be true -----------------------------------
    {
        "id": "tgt_lottery",
        "family": "Too good to be true",
        "weight": 25,
        "patterns": [
            r"\blottery\b",
            r"\bjackpot\b",
            r"\blotto\b",
            r"\byou (have )?won\b",
            r"\blucky winner\b",
            r"\bwon a (prize|lottery|gift)\b",
        ],
        "why": "It says you won a lottery or prize. You cannot win a lottery you never entered, and real lotteries do not contact winners like this.",
    },
    {
        "id": "tgt_guaranteed_returns",
        "family": "Too good to be true",
        "weight": 18,
        "patterns": [
            r"\bguaranteed (returns?|profit|income|earnings)\b",
            r"\bdouble your money\b",
            r"\b100% (profit|returns?|guaranteed)\b",
            r"\brisk[- ]free (investment|income|returns?|profit)\b",
            r"\bno risk,? high returns?\b",
        ],
        "why": "It promises guaranteed profit or doubled money. No honest investment can guarantee returns; that promise is the scam.",
    },
    {
        "id": "tgt_work_from_home",
        "family": "Too good to be true",
        "weight": 18,
        "patterns": [
            r"(work from home|earn from home|work at home) [^.]{0,60}(per month|per day|/month|/day|monthly|daily)",
            r"\bearn [^.]{0,30}(per day|daily) [^.]{0,30}(from home|online|at home)\b",
            r"\bno experience (needed|required) [^.]{0,40}(earn|salary|income)\b",
        ],
        "why": "It promises big pay for easy work from home with no experience. Real jobs describe real work and never pay riches for almost nothing.",
    },
    {
        "id": "tgt_free_money",
        "family": "Too good to be true",
        "weight": 12,
        "patterns": [
            r"\bfree money\b",
            r"\bclaim your (reward|prize|bonus|cash|gift)\b",
            r"\bcash prize\b",
            r"\byou (have been|are) selected [^.]{0,30}(winner|receive|beneficiary)\b",
            r"\bselected winner\b",
        ],
        "why": "It offers free money, a reward, or a cash prize out of nowhere. Strangers do not give away money to people chosen at random.",
    },
    {
        "id": "tgt_investment_tip",
        "family": "Too good to be true",
        "weight": 15,
        "patterns": [
            r"\binsider (tip|trading|news)\b",
            r"\bforex signals?\b",
            r"\bstock tip\b",
            r"\bguaranteed stock\b",
            r"\bcrypto (tip|signal|doubling)\b",
        ],
        "why": "It offers a secret investment tip or signal. Real insiders do not share money-making secrets with strangers for free.",
    },
    # ---- Family: Secrecy and isolation ---------------------------------
    {
        "id": "sec_dont_tell",
        "family": "Secrecy and isolation",
        "weight": 15,
        "patterns": [
            r"\bdo not tell (anyone|anybody|your family|the bank)\b",
            r"\bdon'?t tell (anyone|anybody|your family)\b",
            r"\bkeep (this|it) (a )?secret\b",
            r"\bkeep this confidential\b",
            r"\bdo not (inform|share) [^.]{0,25}(family|bank staff|anyone)\b",
        ],
        "why": "It tells you to keep the matter secret from family or bank staff. Secrecy protects the scammer, never you. A real official encourages you to check with others.",
    },
    {
        "id": "sec_stay_on_line",
        "family": "Secrecy and isolation",
        "weight": 15,
        "patterns": [
            r"\bstay on the (line|call)\b",
            r"\bdo not hang up\b",
            r"\bdon'?t disconnect\b",
            r"\bremain on the call\b",
            r"\bkeep the call (connected|going)\b",
        ],
        "why": "It orders you to stay on the call and not hang up. That keeps you under the scammer's control and stops you from calling the real organisation to check.",
    },
    {
        "id": "sec_remote_access",
        "family": "Secrecy and isolation",
        "weight": 20,
        "patterns": [
            r"\banydesk\b",
            r"\bteamviewer\b",
            r"\bquicksupport\b",
            r"\bultraviewer\b",
            r"\bremote access\b",
            r"\bscreen shar(e|ing)\b",
            r"\binstall (the|this|our) app [^.]{0,30}(support|help|verify)\b",
        ],
        "why": "It wants you to install a remote access or screen sharing app. That hands control of your phone or computer, and your bank accounts, to a stranger.",
    },
    # ---- Family: OTP and credential requests ----------------------------
    {
        "id": "cred_otp",
        "family": "OTP and credential requests",
        "weight": 25,
        "patterns": [
            r"(share|enter|tell|provide|send|type) [^.]{0,25}\botp\b",
            r"\bone[- ]time password\b",
            r"(share|enter|send) [^.]{0,25}verification code\b",
            r"\botp [^.]{0,20}(to verify|to confirm|to unblock|to complete)\b",
        ],
        "why": "It asks for a one-time password (OTP) or verification code. An OTP is a key to your account. No bank, company, or official will ever ask you to share one.",
    },
    {
        "id": "cred_password",
        "family": "OTP and credential requests",
        "weight": 18,
        "patterns": [
            r"(enter|share|verify|confirm|type) [^.]{0,25}password\b",
            r"\blogin credentials\b",
            r"\byour password (has|is) (expired|compromised)\b",
            r"\breset your password (now|immediately|here)\b",
        ],
        "why": "It tries to get your password or push you to a password page. Passwords are yours alone; a message that wants yours is stealing it.",
    },
    {
        "id": "cred_pin_cvv",
        "family": "OTP and credential requests",
        "weight": 20,
        "patterns": [
            r"\bcvv\b",
            r"\batm pin\b",
            r"\bcard pin\b",
            r"\b(debit|credit) card (number|details)\b",
            r"\b16[- ]digit card\b",
        ],
        "why": "It asks for a card PIN, CVV, or full card number. Your bank already has your card details and will never ask for the PIN or CVV.",
    },
    {
        "id": "cred_kyc_docs",
        "family": "OTP and credential requests",
        "weight": 15,
        "patterns": [
            r"(update|complete|verify|finish) [^.]{0,20}\bkyc\b",
            r"\bkyc (update|verification|pending|expired)\b",
            r"\bshare your (aadhaar|pan card|ssn)\b",
            r"\bsocial security number\b",
            r"\bupload your (id|passport|documents|aadhaar)\b",
        ],
        "why": "It pushes an urgent 'KYC update' or asks for identity documents. Identity details are used to open accounts and loans in your name.",
    },
    # ---- Family: Language signals ---------------------------------------
    {
        "id": "lang_generic_greeting",
        "family": "Language signals",
        "weight": 5,
        "patterns": [
            r"\bdear (customer|user|beneficiary|winner|client|account holder|valued customer)\b",
        ],
        "why": "It greets you as 'Dear Customer' instead of using your name. Your real bank knows your name; mass scam messages do not.",
    },
    {
        "id": "lang_big_money_amount",
        "family": "Language signals",
        "weight": 8,
        "patterns": [
            r"\$\s?[\d,]{4,}",
            r"£\s?[\d,]{4,}",
            r"€\s?[\d,]{4,}",
            r"\b\d+(\.\d+)?\s?(lakh|crore)\b",
            r"\b[\d,]+ (dollars|usd)\b",
        ],
        "why": "It waves a very large sum of money at you. Big numbers are bait, meant to make you stop thinking clearly.",
    },
    {
        "id": "lang_whatsapp_move",
        "family": "Language signals",
        "weight": 8,
        "patterns": [
            r"\bwhatsapp\b",
            r"\btelegram\b",
        ],
        "why": "It moves the conversation to WhatsApp or Telegram. Real companies and officials do not run official business through chat apps.",
    },
]

# ---------------------------------------------------------------------------
# Rules that need real logic instead of a single regex.
# ---------------------------------------------------------------------------

# Brand name -> its one real website. A link that uses a brand name on any
# other address is a lookalike.
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "hdfc": "hdfcbank.com",
    "icici": "icicibank.com",
    "sbi": "sbi.co.in",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "netflix": "netflix.com",
    "fedex": "fedex.com",
    "dhl": "dhl.com",
    "usps": "usps.com",
    "irs": "irs.gov",
}

_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|top|click|buzz|loan|win|info|site|"
    r"online|live|icu|cam|rest|club|fun|best|today|uno|in|co|io|me|app)"
    r"(?:/[^\s\"'<>\)\]]*)?",
    re.IGNORECASE,
)


def _hosts_in(text):
    """Return the list of host names used by links in the text."""
    hosts = []
    for url in _URL_RE.findall(text):
        host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        hosts.append(host.lower())
    for match in _BARE_DOMAIN_RE.findall(text):
        host = match.split("/", 1)[0]
        if "://" not in host and host.lower() not in hosts:
            hosts.append(host.lower())
    return hosts


def _check_lookalike(text):
    """Fire when a link uses a famous brand name on a wrong address,
    including letter-swapped copies like paypa1 or amaz0n."""
    leet = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})
    for host in _hosts_in(text):
        bare = host[4:] if host.startswith("www.") else host
        for brand, official in BRAND_DOMAINS.items():
            if bare == official or bare.endswith("." + official):
                continue  # the real address is fine
            if brand in bare or brand in bare.translate(leet):
                return True
    return False


def _check_caps_shouting(text):
    """Fire when a large share of the message SHOUTS IN CAPITAL LETTERS."""
    words = re.findall(r"[A-Za-z]{4,}", text)
    if len(words) < 8:
        return False
    caps = [w for w in words if w.isupper()]
    return len(caps) >= 4 and len(caps) / len(words) >= 0.25


def _check_many_exclamations(text):
    return text.count("!") >= 3


FUNCTION_RULES = [
    {
        "id": "lnk_lookalike",
        "family": "Link signals",
        "weight": 20,
        "check": _check_lookalike,
        "why": "The link borrows a famous company's name but the address is not that company's real website. Lookalike addresses are built to fool you at a glance.",
    },
    {
        "id": "lang_caps_shouting",
        "family": "Language signals",
        "weight": 6,
        "check": _check_caps_shouting,
        "why": "Large parts of the message SHOUT IN CAPITAL LETTERS. Real companies write calmly; shouting is a pressure trick.",
    },
    {
        "id": "lang_many_exclamations",
        "family": "Language signals",
        "weight": 4,
        "check": _check_many_exclamations,
        "why": "The message is stuffed with exclamation marks to excite or panic you. Official messages rarely use even one.",
    },
]

ALL_RULES = RULES + FUNCTION_RULES

# ---------------------------------------------------------------------------
# Advice, adapted to the families that fired.
# ---------------------------------------------------------------------------

FAMILY_ADVICE = {
    "Urgency pressure": "Slow down. Pressure is the trick. Nothing real is lost by waiting a day and checking first.",
    "Money requests": "Do not pay anything. Never pay money to receive money, a prize, a refund, or a job.",
    "Impersonation": "Do not trust the name in the message. Contact the organisation through its official app, its real website, or the phone number on your card or statement.",
    "Link signals": "Do not tap the link. If you need the service, type the official website address yourself or open the official app.",
    "Too good to be true": "If it sounds too good to be true, it is. Real winnings and real investments never arrive like this.",
    "Secrecy and isolation": "Tell a family member or a friend before doing anything. Secrecy only protects the scammer.",
    "OTP and credential requests": "Never share an OTP, PIN, CVV, or password with anyone, for any reason. Your bank will never ask for them.",
    "Language signals": "Check the sender carefully. Small oddities in a message are often the only warning you get.",
}

ALWAYS_ADVICE = (
    "When in doubt, stop and verify on an official channel you already know: "
    "the official app, the website you type in yourself, or the phone number "
    "printed on your bank card."
)

VERDICT_BANDS = [
    (70, "Almost certainly scam"),
    (45, "Likely scam"),
    (20, "Be careful"),
    (0, "Likely safe"),
]


def verdict_for(score):
    for threshold, label in VERDICT_BANDS:
        if score >= threshold:
            return label
    return "Likely safe"


def analyze(text):
    """Score a message. Returns a dict with score, verdict, flags, advice."""
    lowered = text.lower()
    flags = []
    total = 0
    for rule in ALL_RULES:
        fired = False
        if "check" in rule:
            fired = bool(rule["check"](text))
        else:
            for pattern in rule["patterns"]:
                if re.search(pattern, lowered):
                    fired = True
                    break
        if fired:
            total += rule["weight"]
            flags.append(
                {
                    "id": rule["id"],
                    "family": rule["family"],
                    "points": rule["weight"],
                    "explanation": rule["why"],
                }
            )
    score = min(99, total)
    families = []
    for flag in flags:
        if flag["family"] not in families:
            families.append(flag["family"])
    advice = [FAMILY_ADVICE[family] for family in families]
    advice.append(ALWAYS_ADVICE)
    return {
        "score": score,
        "verdict": verdict_for(score),
        "flags": flags,
        "advice": advice,
    }


def format_report(result):
    lines = []
    lines.append("Scam Shield report")
    lines.append("==================")
    lines.append("Score: {}/100".format(result["score"]))
    lines.append("Verdict: {}".format(result["verdict"]))
    lines.append("")
    if result["flags"]:
        lines.append("Red flags found:")
        for flag in result["flags"]:
            lines.append(
                "- [{} +{}] {}".format(flag["family"], flag["points"], flag["explanation"])
            )
    else:
        lines.append("Red flags found: none of the known warning signs matched.")
    lines.append("")
    lines.append("What to do:")
    for item in result["advice"]:
        lines.append("- {}".format(item))
    return "\n".join(lines)


def main(argv):
    if len(argv) > 1:
        arg = argv[1]
        try:
            with open(arg, "r", encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            text = " ".join(argv[1:])
    else:
        text = sys.stdin.read()
    if not text.strip():
        print("Usage: python shield.py <message-file>   or   paste text via stdin")
        return 2
    result = analyze(text)
    if "--json" in argv:
        print(json.dumps(result, indent=2))
    else:
        print(format_report(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
