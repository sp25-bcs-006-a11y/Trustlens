import os
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class RepositoryHygieneTests(unittest.TestCase):
    def test_runtime_and_local_environment_paths_are_ignored(self):
        ignore_path = os.path.join(ROOT, ".gitignore")
        with open(ignore_path, encoding="utf-8") as ignore_file:
            ignored_paths = set(ignore_file.read().splitlines())
        self.assertTrue({"instance/", "logs/", "__pycache__/", ".venv/"}.issubset(ignored_paths))

    def test_duplicate_analyzer_test_copy_is_removed(self):
        self.assertFalse(os.path.exists(os.path.join(ROOT, "tests", "test_analyzer 1.py")))


if __name__ == "__main__":
    unittest.main()
