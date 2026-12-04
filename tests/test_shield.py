"""
Tests for Scam Shield.

Run from the project root:  python -m unittest discover -s tests -v

Every rule in the engine has a trigger snippet here, and a test asserts the
set of snippets covers every rule id, so no rule can silently become dead
code.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shield import ALL_RULES, analyze  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def read_sample(name):
    with open(os.path.join(SAMPLES, name), "r", encoding="utf-8") as handle:
        return handle.read()


def fired_ids(text):
    return {flag["id"] for flag in analyze(text)["flags"]}


# One snippet per rule, written to trigger exactly that signal.
RULE_TRIGGERS = {
    "urg_deadline": "This is urgent, act within 24 hours.",
    "urg_account_closure": "Your account will be blocked tomorrow for security reasons.",
    "urg_legal_threat": "Legal action will start and an arrest warrant is being prepared.",
    "urg_expiry": "Hurry, this is your last chance, the offer expires today.",
    "mon_fee_to_receive": "Pay the processing fee to claim your money.",
    "mon_gift_card": "Buy a gift card and send us the code.",
    "mon_crypto": "Send the payment in bitcoin to this wallet.",
    "mon_wire_transfer": "Send the amount by wire transfer today.",
    "mon_advance_fee": "Pay the registration fee to start the job.",
    "mon_bank_details": "Please share your bank account number so we can proceed.",
    "mon_refund_bait": "Your refund is pending, claim it now.",
    "imp_bank": "Message from HDFC Bank about your statement.",
    "imp_government": "Notice from the Income Tax Department about your return.",
    "imp_police": "This is the Cyber Cell calling about your number.",
    "imp_delivery": "Your delivery failed, the package could not be delivered.",
    "imp_support": "Call our customer care number for help with your account.",
    "lnk_shortener": "Open this link bit.ly/3xYz9 to continue.",
    "lnk_ip_address": "Login here http://192.168.4.21/secure to continue.",
    "lnk_bad_tld": "Visit https://quick-prize.xyz/claim for details.",
    "lnk_http_only": "Open http://example.com/page for the details.",
    "lnk_verify_words": "Go to https://example.com/verify-account to continue.",
    "lnk_lookalike": "Login at https://www.paypal-secure-login.com/ to check.",
    "tgt_lottery": "You have won the lottery, congratulations!",
    "tgt_guaranteed_returns": "Invest with us for guaranteed returns every month.",
    "tgt_work_from_home": "Work from home and earn 45000 per month with simple typing work.",
    "tgt_free_money": "Claim your reward now, you deserve it.",
    "tgt_investment_tip": "Our insider tip will make you rich this week.",
    "sec_dont_tell": "Please keep this secret and do not tell anyone about this call.",
    "sec_stay_on_line": "Stay on the line and do not hang up until we finish.",
    "sec_remote_access": "Install AnyDesk so our team can help you faster.",
    "cred_otp": "Please share the OTP you received on your phone.",
    "cred_password": "Enter your password to continue to your account.",
    "cred_pin_cvv": "Type your card CVV and ATM PIN to proceed.",
    "cred_kyc_docs": "Your KYC update is pending, finish it this week.",
    "lang_generic_greeting": "Dear Customer, your statement is ready.",
    "lang_big_money_amount": "An amount of $50,000 is waiting for you.",
    "lang_whatsapp_move": "Message us on WhatsApp for more details.",
    "lang_caps_shouting": "WINNER ALERT YOUR PRIZE MONEY CLAIM TODAY BEFORE EXPIRY NOTICE FINAL WARNING",
    "lang_many_exclamations": "Great news!!! You are selected!!! Act now!!!",
}


class TestEveryRuleFires(unittest.TestCase):
    def test_trigger_snippets_cover_all_rules(self):
        all_ids = {rule["id"] for rule in ALL_RULES}
        self.assertEqual(all_ids, set(RULE_TRIGGERS.keys()))

    def test_each_rule_fires_on_its_snippet(self):
        for rule_id, snippet in RULE_TRIGGERS.items():
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, fired_ids(snippet))

    def test_rule_count(self):
        self.assertGreaterEqual(len(ALL_RULES), 30)


class TestSamples(unittest.TestCase):
    def test_bank_otp_phishing_is_almost_certainly_scam(self):
        result = analyze(read_sample("bank_otp_phishing.txt"))
        self.assertEqual(result["verdict"], "Almost certainly scam")
        self.assertGreaterEqual(result["score"], 70)

    def test_lottery_scores_high(self):
        result = analyze(read_sample("lottery_winner.txt"))
        self.assertGreaterEqual(result["score"], 45)
        self.assertIn(result["verdict"], ("Likely scam", "Almost certainly scam"))

    def test_appointment_reminder_is_likely_safe(self):
        result = analyze(read_sample("appointment_reminder.txt"))
        self.assertEqual(result["verdict"], "Likely safe")
        self.assertLess(result["score"], 20)

    def test_job_fee_fires_money_and_too_good_families(self):
        result = analyze(read_sample("job_fee_scam.txt"))
        families = {flag["family"] for flag in result["flags"]}
        self.assertIn("Money requests", families)
        self.assertIn("Too good to be true", families)

    def test_parcel_sample_is_flagged(self):
        result = analyze(read_sample("parcel_delivery_scam.txt"))
        self.assertIn(result["verdict"], ("Likely scam", "Almost certainly scam"))


class TestBehaviour(unittest.TestCase):
    def test_plain_message_is_safe(self):
        result = analyze("Hello, how are you today? See you at lunch.")
        self.assertEqual(result["verdict"], "Likely safe")
        self.assertEqual(result["flags"], [])

    def test_score_is_capped(self):
        text = read_sample("bank_otp_phishing.txt") + read_sample("lottery_winner.txt")
        self.assertLessEqual(analyze(text)["score"], 99)

    def test_advice_adapts_to_fired_families(self):
        result = analyze(read_sample("bank_otp_phishing.txt"))
        joined = " ".join(result["advice"])
        self.assertIn("Never share an OTP", joined)
        self.assertIn("verify on an official channel", joined)

    def test_every_flag_has_an_explanation(self):
        result = analyze(read_sample("lottery_winner.txt"))
        for flag in result["flags"]:
            self.assertTrue(flag["explanation"])
            self.assertGreater(flag["points"], 0)


class TestApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from app import app

            cls.client = app.test_client()
        except ImportError:
            cls.client = None

    def setUp(self):
        if self.client is None:
            self.skipTest("Flask not installed")

    def test_health(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)

    def test_check_scam_message(self):
        response = self.client.post(
            "/check", json={"text": read_sample("bank_otp_phishing.txt")}
        )
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["verdict"], "Almost certainly scam")
        self.assertGreaterEqual(body["score"], 70)

    def test_check_rejects_empty_text(self):
        response = self.client.post("/check", json={})
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
