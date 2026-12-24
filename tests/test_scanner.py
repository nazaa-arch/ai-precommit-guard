import unittest

from guard.scanner import scan_text


class TestGuardScanner(unittest.TestCase):
    def test_detects_secret_and_unsafe_code(self):
        sample = (
            'AWS_KEY = "AKIA1234567890ABCDEF"\n'
            'subprocess.run("ls", shell=True)\n'
            'cursor.execute(f"SELECT * FROM users WHERE id={uid}")\n'
        )
        findings = scan_text(sample, "app.py")
        ids = {f["rule_id"] for f in findings}
        self.assertIn("SECRET_AWS_KEY", ids)
        self.assertIn("AI_SHELL_TRUE", ids)
        self.assertIn("AI_SQL_FSTRING", ids)

    def test_respects_ignore_comment(self):
        sample = 'eval(user_expr)  # guard:ignore\n'
        self.assertEqual(scan_text(sample, "safe.py"), [])


if __name__ == "__main__":
    unittest.main()
