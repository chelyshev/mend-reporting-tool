import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mend_reporting_tool import main


PROJECT = "22f5d7ce-83d0-4ce1-a16c-c98a720172e1"


class ImportSBOMTests(unittest.TestCase):
  def test_access_token_is_scoped_to_organization(self):
    response = Mock()
    response.json.return_value = {"response": {"jwtToken": "jwt"}}
    with patch.object(main.requests, "post", return_value=response) as post:
      self.assertEqual(main.getAccessToken("api.example.com", "refresh", "org"), "jwt")
    self.assertEqual(post.call_args.kwargs["params"], {"orgUuid": "org"})
    response.raise_for_status.assert_called_once()

  def test_import_sends_multipart_and_propagates_http_errors(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      sbom.write(b'{"bomFormat":"CycloneDX"}')
      sbom.flush()
      response = Mock()
      response.json.return_value = {"scan": {"scanUuid": "scan-id"}}
      with patch.object(main.requests, "post", return_value=response) as post:
        self.assertEqual(main.importSBOM("api.example.com", PROJECT, sbom.name, "jwt"),
                         {"scan": {"scanUuid": "scan-id"}})
      args, kwargs = post.call_args
      self.assertEqual(args[0], f"https://api.example.com/api/v3.0/projects/{PROJECT}/dependencies/importSbom")
      self.assertEqual(kwargs["headers"], {"Authorization": "Bearer jwt"})
      self.assertEqual(kwargs["files"]["sbomFile"][0], os.path.basename(sbom.name))
      response.raise_for_status.assert_called_once()

      response.raise_for_status.side_effect = main.requests.HTTPError("403")
      with patch.object(main.requests, "post", return_value=response):
        with self.assertRaises(main.requests.HTTPError):
          main.importSBOM("api.example.com", PROJECT, sbom.name, "jwt")

  def test_cli_import_selects_organization_and_does_not_generate_report(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      argv = ["mend-reporting-tool", "-mendAPI", "api.example.com", "-orgUUID", "org",
              "-projectUUID", PROJECT, "-importSbom", sbom.name]
      with patch.object(sys, "argv", argv), \
           patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
           patch.object(main, "getRefreshToken", return_value="refresh"), \
           patch.object(main, "getAccessToken", return_value="jwt") as token, \
           patch.object(main, "importSBOM", return_value={"scan": {"scanUuid": "scan-id"}}) as upload, \
           patch.object(main, "generateSBOM") as report, contextlib.redirect_stdout(io.StringIO()):
        main.main()
      token.assert_called_once_with("api.example.com", "refresh", "org")
      upload.assert_called_once_with("api.example.com", PROJECT, sbom.name, "jwt")
      report.assert_not_called()

  def test_cli_rejects_multiple_projects_before_authentication(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      argv = ["mend-reporting-tool", "-mendAPI", "api.example.com", "-orgUUID", "org",
              "-projectUUID", PROJECT + "," + PROJECT, "-importSbom", sbom.name]
      with patch.object(sys, "argv", argv), \
           patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
           patch.object(main, "getRefreshToken") as login, contextlib.redirect_stderr(io.StringIO()):
        with self.assertRaises(SystemExit):
          main.main()
      login.assert_not_called()

  def test_cli_fails_when_import_fails(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      argv = ["mend-reporting-tool", "-mendAPI", "api.example.com", "-orgUUID", "org",
              "-projectUUID", PROJECT, "-importSbom", sbom.name]
      with patch.object(sys, "argv", argv), \
           patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
           patch.object(main, "getRefreshToken", return_value="refresh"), \
           patch.object(main, "getAccessToken", return_value="jwt"), \
           patch.object(main, "importSBOM", side_effect=main.requests.HTTPError("403")), \
           contextlib.redirect_stderr(io.StringIO()) as errors:
        with self.assertRaises(SystemExit) as result:
          main.main()
      self.assertEqual(result.exception.code, 1)
      self.assertIn("SBOM upload failed", errors.getvalue())


if __name__ == "__main__":
  unittest.main()
