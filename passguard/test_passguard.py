"""Run with:  python -m unittest -v"""
import unittest
import passguard as p

COMMON = p.load_common_passwords()


class TestChecks(unittest.TestCase):
    def test_length_scores(self):
        self.assertEqual(p.check_length("abc"), 6)
        self.assertEqual(p.check_length("abcdefgh"), 25)
        self.assertEqual(p.check_length("a" * 12), 32)
        self.assertEqual(p.check_length("a" * 16), 40)

    def test_character_types(self):
        self.assertEqual(p.check_lowercase("ABC"), 0)
        self.assertEqual(p.check_lowercase("abc"), 15)
        self.assertEqual(p.check_uppercase("abc"), 0)
        self.assertEqual(p.check_digits("abc"), 0)
        self.assertEqual(p.check_digits("a1"), 15)
        self.assertEqual(p.check_symbols("abc1"), 0)
        self.assertEqual(p.check_symbols("a!"), 15)

    def test_patterns(self):
        self.assertTrue(p.has_repeated_chars("xaaay"))
        self.assertTrue(p.has_sequence("my123pw"))
        self.assertTrue(p.has_sequence("QWErty"))
        self.assertTrue(p.has_repeated_block("aB3$aB3$"))
        self.assertFalse(p.has_sequence("Zx9!pRv2"))


class TestRatings(unittest.TestCase):
    def label(self, pw):
        return p.rate(pw, COMMON)[1]

    def test_required_examples(self):
        self.assertEqual(self.label("abc123"), "Weak")
        self.assertEqual(self.label("Tr!ckyHorse$Battery-9"), "Strong")
        self.assertEqual(self.label("Sunshine#Beach42"), "Strong")

    def test_common_passwords_are_weak(self):
        for pw in ["password", "Password123", "P@ssw0rd2024", "Passw0rd!", "Qwerty123!@#"]:
            self.assertEqual(self.label(pw), "Weak", pw)

    def test_common_score_is_capped(self):
        self.assertLessEqual(p.rate("Passw0rd!", COMMON)[0], p.COMMON_SCORE_CAP)

    def test_predictable_not_strong(self):
        for pw in ["aB3$aB3$aB3$", "Abcdef123!@#", "aaaaaaaaaaaaA1!"]:
            self.assertNotEqual(self.label(pw), "Strong", pw)

    def test_short_mixed_is_not_strong(self):
        self.assertEqual(self.label("Zx9!pRv2"), "Medium")

    def test_passphrase_is_strong(self):
        self.assertEqual(self.label("correct horse battery staple"), "Strong")

    def test_tips_for_missing_rules(self):
        tips = " ".join(p.get_tips("zxcvbnmq", set()))
        self.assertIn("uppercase", tips)
        self.assertIn("digit", tips)
        self.assertIn("symbol", tips)

    def test_score_in_range(self):
        for pw in ["", "a", "aaaaaaaaaa", "Zx9!pRv2#Qw8vB5&"]:
            self.assertTrue(0 <= p.total_score(pw) <= 100)


if __name__ == "__main__":
    unittest.main()
