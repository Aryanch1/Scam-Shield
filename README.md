# Scam Shield

Paste any message, SMS, email, or offer, and Scam Shield scores how likely it
is to be a scam. It lists every red flag it found, in plain words, and ends
with clear advice: do not pay, do not click, verify on the official number.

It works completely offline. There is no account, no internet check, and no
data leaves your machine. Under the hood is a rule engine of **39 weighted
warning signals** grouped into 8 families, each one written to be understood
by someone who has never heard the word "phishing".

## Who it helps

- **Elders** who get frightening "bank" or "police" messages and need a calm,
  plain answer before they act.
- **First time internet users** who cannot yet tell a real delivery notice
  from a fake one.
- **Families**: check a suspicious message for a parent in seconds.
- **Anyone** who receives a job offer, lottery win, bank alert, investment
  tip, refund promise, or delivery notice that feels slightly wrong.

## Install

You need Python 3.10 or newer. The checker itself uses only the Python
standard library.

```bash
git clone <this repo> scam-shield
cd scam-shield
```

To use the web API you also need Flask:

```bash
pip install -r requirements.txt
```

## How to use

### Command line: check a saved message

```bash
python shield.py samples/bank_otp_phishing.txt
```

### Command line: paste or pipe a message

```bash
echo "URGENT: share the OTP sent to your phone or your account will be blocked" | python shield.py
```

That example scores **50/100, Likely scam**. You can also pass words directly:

```bash
python shield.py "You have won the lottery, claim your prize now"
```

Add `--json` for machine-readable output.

### Web API

```bash
python app.py
curl -X POST http://127.0.0.1:5000/check \
  -H 'Content-Type: application/json' \
  -d '{"text": "You have won the lottery! Pay a processing fee by gift card to claim."}'
```

The API returns the score, the verdict, every red flag with its explanation,
and the advice list. `GET /health` returns `{"status": "ok"}`.

### A real report

For the message in `samples/parcel_delivery_scam.txt` (a fake FedEx customs
fee notice), Scam Shield prints:

```
Scam Shield report
==================
Score: 65/100
Verdict: Likely scam

Red flags found:
- [Urgency pressure +10] It pressures you to act fast. Scammers rush you so you do not have time to think or check.
- [Impersonation +15] It claims to be a government office. Government departments send official letters; they do not demand instant payment or codes by message.
- [Impersonation +12] It claims a parcel or delivery problem. Delivery companies do not ask for small extra payments or card details through random message links.
- [Link signals +8] The link uses a cheap, unusual address ending (like .xyz or .top) that is strongly linked to throwaway scam sites.
- [Link signals +20] The link borrows a famous company's name but the address is not that company's real website. Lookalike addresses are built to fool you at a glance.

What to do:
- Slow down. Pressure is the trick. Nothing real is lost by waiting a day and checking first.
- Do not trust the name in the message. Contact the organisation through its official app, its real website, or the phone number on your card or statement.
- Do not tap the link. If you need the service, type the official website address yourself or open the official app.
- When in doubt, stop and verify on an official channel you already know: the official app, the website you type in yourself, or the phone number printed on your bank card.
```

### The sample messages and their real verdicts

Run any of them yourself with `python shield.py samples/<name>`:

| Sample | What it is | Score | Verdict |
|---|---|---|---|
| `bank_otp_phishing.txt` | Fake bank KYC message demanding an OTP and card PIN | 99/100 | Almost certainly scam |
| `lottery_winner.txt` | "You won $1,000,000" email asking for a gift card fee | 99/100 | Almost certainly scam |
| `parcel_delivery_scam.txt` | Fake FedEx customs fee with a lookalike link | 65/100 | Likely scam |
| `job_fee_scam.txt` | Work from home job charging a registration fee | 62/100 | Likely scam |
| `appointment_reminder.txt` | A genuine dental appointment reminder | 0/100 | Likely safe |

## How it works (the process)

1. **Read the message.** The text is lowercased and scanned as a whole; the
   links inside it are pulled out and examined separately.
2. **Check every signal.** Each of the 39 rules looks for its warning sign:
   a phrase pattern (for example "share the OTP"), or a small piece of logic
   (for example: does this link use a famous brand's name on a wrong address,
   letter swaps included, like `paypa1` or `amaz0n`?).
3. **Add the points.** Every signal that fires adds its weight. A polite fake
   that trips one weak signal scores low; a message that demands an OTP, uses
   a fake link, and threatens account closure piles up points fast. The score
   is capped at 99, because no checker is ever 100 percent sure.
4. **Give the verdict.** 0 to 19 is **Likely safe**, 20 to 44 is
   **Be careful**, 45 to 69 is **Likely scam**, and 70 to 99 is
   **Almost certainly scam**.
5. **Explain and advise.** Every fired signal prints one plain sentence about
   what it means, and the advice at the end is chosen from the families that
   fired, so an OTP scam gets OTP advice and a fake parcel gets link advice.

### The 8 signal families

| Family | Signals | What it catches |
|---|---|---|
| Urgency pressure | 4 | Deadlines, "account will be blocked", arrest threats, expiring offers |
| Money requests | 7 | Fees to receive money, gift cards, crypto, wire transfers, up front job fees, bank detail requests, fake refunds |
| Impersonation | 5 | Fake banks, government offices, police, delivery companies, support numbers |
| Link signals | 6 | Shortened links, number (IP) links, lookalike domains, throwaway endings, insecure http links, "verify" stuffed addresses |
| Too good to be true | 5 | Lotteries, guaranteed returns, work from home riches, free money, secret investment tips |
| Secrecy and isolation | 3 | "Do not tell anyone", "stay on the line", remote access apps like AnyDesk |
| OTP and credential requests | 4 | OTP and verification code requests, passwords, card PIN and CVV, fake KYC and ID document requests |
| Language signals | 5 | "Dear Customer" greetings, huge bait amounts, moves to WhatsApp or Telegram, CAPITAL LETTER shouting, exclamation stuffing |

## An honest limit, and the one rule that always works

No tool catches every scam, including this one. Scammers change their words
every week, and a low score is not a guarantee of safety; it only means none
of the known warning signs matched. So whatever any checker says, keep the
one rule that always works:

**Never act on a message alone. Stop, and verify through an official channel
you already know: the official app, the website address you type yourself, or
the phone number printed on your bank card or statement. Never use the phone
number or link inside the suspicious message.**

## Tests

```bash
python -m unittest discover -s tests -v
```

15 tests, all passing. They cover the sample verdicts above, the adaptive
advice, the score cap, the web API, and, most importantly, a trigger snippet
for every one of the 39 rules, with a coverage test that fails if any rule is
ever left untested.

## Project structure

```
scam-shield/
├── shield.py            the rule engine and the command line tool
├── app.py               the Flask web API (POST /check, GET /health)
├── samples/             five example messages with known verdicts
│   ├── bank_otp_phishing.txt
│   ├── lottery_winner.txt
│   ├── parcel_delivery_scam.txt
│   ├── job_fee_scam.txt
│   └── appointment_reminder.txt
├── tests/
│   └── test_shield.py   verdict tests, per-rule trigger tests, API tests
├── requirements.txt     Flask, only needed for the web API
├── LICENSE              MIT
└── README.md
```

## License

MIT. Copyright (c) 2026 Aryanmouli Cherupalli.
