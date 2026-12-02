import time
import unittest
from unittest import mock

try:
    import pyotp  # noqa: F401
    HAS_PYOTP = True
except ImportError:
    HAS_PYOTP = False

try:
    import cryptography  # noqa: F401
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

from ai_yori_murasaki import monitor_challenges
from ai_yori_murasaki import monitor_auth
from ai_yori_murasaki.google_sso import GoogleLoginError

PORT = 8123
TOKEN = "fixture-token"


def _make_auth(provider, factors):
    auth = monitor_auth.MonitorAuth(provider, factors)
    return auth


def _insert_challenge(auth, subject="fixture-user", seed="fixture-seed",
                      target="/fixture-target"):
    now = time.time()
    challenge = monitor_challenges.Challenge(
        subject=subject,
        expiry=now + 300,
        identity_expiry=now + 3600,
        target=monitor_auth.return_target(target),
        seed=seed,
    )
    auth.challenges.insert(TOKEN, challenge, now)
    return challenge


def _headers(cookie_value=TOKEN):
    return {"Cookie": f"aym_factor_{PORT}={cookie_value}"}


def _read_form(**fields):
    return dict(fields)


def _csrf_for(auth):
    return auth.for_session(TOKEN)


def _no_active_session_cookie(headers):
    return not any(
        value.startswith(f"aym_session_{PORT}=")
        for value in headers.get("Set-Cookie", ())
    )


def _no_leak_in_location(headers):
    for name, value in headers.items():
        if name.lower() == "location":
            if f"aym_session_{PORT}=" in value or f"aym_factor_{PORT}=" in value:
                return False
    return True


@unittest.skipUnless(HAS_PYOTP and HAS_CRYPTO,
                     "pyotp/cryptography not available")
class FactorPageSuccessTests(unittest.TestCase):
    def setUp(self):
        self.provider = mock.Mock()
        self.factors = mock.Mock()
        self.factors.enrolled.return_value = True
        self.factors.confirm.return_value = ["fixture-recovery"]
        self.provider.issue_session.side_effect = GoogleLoginError("unavailable")
        self.auth = _make_auth(self.provider, self.factors)
        _insert_challenge(self.auth, seed="fixture-seed")

    def test_enroll_success_shows_recovery_without_active_session(self):
        csrf = _csrf_for(self.auth)
        status, headers, body = monitor_challenges.factor_page(
            self.auth, "POST", {},
            _headers(), PORT,
            lambda: {"csrf": csrf, "mode": "enroll", "code": "123456"})
        self.assertEqual(status, 200)
        self.assertIn(b"fixture-recovery", body)
        self.assertTrue(_no_active_session_cookie(headers))
        self.assertNotIn(TOKEN, self.auth.challenges)
        self.assertTrue(_no_leak_in_location(headers))
        self.factors.confirm.assert_called_once_with(
            "fixture-user", "fixture-seed", "123456")
        self.provider.issue_session.assert_called_once()


@unittest.skipUnless(HAS_PYOTP and HAS_CRYPTO, "MFA dependencies required")
class FactorPageGuardTests(unittest.TestCase):
    def test_challenge_pool_lifecycle(self):
        from ai_yori_murasaki._monitor_auth import Challenge, ChallengePool

        now = 100
        pool = ChallengePool()

        for i in range(256):
            token = f"token-{i}"
            challenge = Challenge(
                f"subject-{i}", 200, 200, f"target-{i}", "sample"
            )
            pool.insert(token, challenge, now)

        fresh_token = "fresh-token"
        fresh_challenge = Challenge(
            "fresh-subject", 300, 300, "fresh-target", "sample"
        )
        pool.insert(fresh_token, fresh_challenge, now)

        self.assertFalse(pool.active("token-0", now))
        self.assertIsNotNone(pool.active("token-255", now))

        self.assertTrue(pool.active(fresh_token, now))

        self.assertTrue(pool.active(fresh_token, 200))

        self.assertIsNone(pool.active("token-255", 200))
        self.assertNotIn("token-255", pool)

        self.assertEqual(fresh_challenge.reveal_seed(), "sample")
        self.assertEqual(fresh_challenge.reveal_seed(), "")

    def setUp(self):
        self.provider = mock.Mock()
        self.factors = mock.Mock()
        self.factors.enrolled.return_value = True
        self.auth = _make_auth(self.provider, self.factors)
        _insert_challenge(self.auth, seed="fixture-seed")

    def test_missing_csrf_does_not_confirm_or_issue_session(self):
        status, headers, body = monitor_challenges.factor_page(
            self.auth, "POST", {},
            _headers(), PORT,
            lambda: {"mode": "enroll", "code": "123456"})
        self.assertEqual(status, 403)
        self.factors.confirm.assert_not_called()
        self.factors.verify.assert_not_called()
        self.provider.issue_session.assert_not_called()

    def test_mode_mismatch_does_not_confirm_or_issue_session(self):
        csrf = _csrf_for(self.auth)
        status, headers, body = monitor_challenges.factor_page(
            self.auth, "POST", {},
            _headers(), PORT,
            lambda: {"csrf": csrf, "mode": "verify", "code": "123456"})
        self.assertEqual(status, 400)
        self.factors.confirm.assert_not_called()
        self.factors.verify.assert_not_called()
        self.provider.issue_session.assert_not_called()


@unittest.skipUnless(HAS_PYOTP and HAS_CRYPTO,
                     "pyotp/cryptography not available")
class ExpiredChallengeTests(unittest.TestCase):
    def setUp(self):
        self.provider = mock.Mock()
        self.factors = mock.Mock()
        self.auth = _make_auth(self.provider, self.factors)
        challenge = _insert_challenge(self.auth)
        challenge.expiry = time.time() - 1

    def test_expired_challenge_get_returns_login_and_removes(self):
        status, headers, body = monitor_challenges.factor_page(
            self.auth, "GET", {}, _headers(), PORT, lambda: {})
        self.assertEqual(status, 401)
        self.assertIn("モニターにログイン".encode(), body)
        self.assertNotIn(TOKEN, self.auth.challenges)
        self.factors.confirm.assert_not_called()
        self.factors.verify.assert_not_called()
        self.provider.issue_session.assert_not_called()


if __name__ == "__main__":
    unittest.main()
