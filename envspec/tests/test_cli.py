import tempfile
import unittest
from pathlib import Path

from envspec.cli import main


class TestEnvspecCLI(unittest.TestCase):
    def test_check_passes_valid_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            schema = tmp_path / ".env.example"
            env = tmp_path / ".env"
            schema.write_text("API_URL=\nPORT=8080\n", encoding="utf-8")
            env.write_text("API_URL=https://api.example.com\nPORT=3000\n", encoding="utf-8")

            code = main(["check", "--schema", str(schema), "--env", str(env)])
            self.assertEqual(code, 0)

    def test_check_fails_on_missing_or_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            schema = tmp_path / ".env.example"
            env = tmp_path / ".env"
            schema.write_text("API_URL=\nSECRET_KEY=\n", encoding="utf-8")
            env.write_text("API_URL=\n", encoding="utf-8")

            code = main(["check", "--schema", str(schema), "--env", str(env)])
            self.assertEqual(code, 1)

    def test_check_strict_detects_undocumented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            schema = tmp_path / ".env.example"
            env = tmp_path / ".env"
            schema.write_text("API_URL=\n", encoding="utf-8")
            env.write_text("API_URL=https://example.com\nEXTRA_VAR=1\n", encoding="utf-8")

            code = main(["check", "--schema", str(schema), "--env", str(env), "--strict"])
            self.assertEqual(code, 1)

    def test_scan_detects_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            leaked = tmp_path / "config.env"
            leaked.write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")

            code = main(["scan", str(leaked)])
            self.assertEqual(code, 1)

    def test_scan_clean_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            clean = tmp_path / ".env.example"
            clean.write_text("AWS_ACCESS_KEY_ID=your_key_here\n", encoding="utf-8")

            code = main(["scan", str(clean)])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
          
