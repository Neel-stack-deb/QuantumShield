import unittest
from unittest.mock import patch

from github_source.repository import (
    GitHubRepositoryError,
    clone_public_repository,
    is_github_repository_url,
)


class TestGitHubURLValidation(unittest.TestCase):
    def test_valid_https_repository(self):
        self.assertTrue(is_github_repository_url("https://github.com/example/project"))

    def test_trailing_slash(self):
        self.assertTrue(is_github_repository_url("https://github.com/example/project/"))

    def test_http_rejected(self):
        self.assertFalse(is_github_repository_url("http://github.com/example/project"))

    def test_non_github_host_rejected(self):
        self.assertFalse(is_github_repository_url("https://gitlab.com/example/project"))

    def test_nested_path_rejected(self):
        self.assertFalse(is_github_repository_url("https://github.com/example/project/tree/main"))

    def test_query_and_fragment_rejected(self):
        self.assertFalse(is_github_repository_url("https://github.com/example/project?tab=readme"))
        self.assertFalse(is_github_repository_url("https://github.com/example/project#readme"))


@patch("github_source.repository.subprocess.run")
def test_clone_command(self, mock_run):
    import tempfile
    from pathlib import Path

    mock_run.return_value.returncode = 0
    mock_run.return_value.stdout = ""
    mock_run.return_value.stderr = ""

    with patch(
        "github_source.repository.tempfile.TemporaryDirectory"
    ) as mock_temp_dir:

        real_temp = tempfile.TemporaryDirectory()
        repo_path = Path(real_temp.name) / "repo"
        repo_path.mkdir()

        mock_temp_dir.return_value = real_temp

        result_path, temp_dir = clone_public_repository(
            "https://github.com/example/project"
        )

        command = mock_run.call_args.args[0]

        self.assertEqual(
            command[:6],
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--single-branch",
                "--no-tags",
            ],
        )

        self.assertEqual(
            command[6],
            "https://github.com/example/project",
        )

        self.assertEqual(
            Path(result_path),
            repo_path,
        )

        real_temp.cleanup()

if __name__ == "__main__":
    unittest.main()
