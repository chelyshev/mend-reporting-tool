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
  def test_login_rejection_explains_credentials_without_exposing_them(self):
    for status in (401, 403):
      response = Mock(status_code=status)
      with patch.object(main.requests, "post", return_value=response):
        with self.assertRaises(main.requests.HTTPError) as result:
          main.getRefreshToken("api.example.com", "private@example.com", "private-key")
      self.assertIn(f"HTTP {status}", str(result.exception))
      self.assertIn("MEND_USER_KEY", str(result.exception))
      self.assertNotIn("private-key", str(result.exception))
      self.assertNotIn("private@example.com", str(result.exception))
      response.json.assert_not_called()

  def test_access_token_is_scoped_to_organization(self):
    response = Mock()
    response.json.return_value = {"response": {"jwtToken": "jwt", "orgName": "Acme", "orgUuid": "org"}}
    with patch.object(main.requests, "post", return_value=response) as post:
      self.assertEqual(main.getAccessTokenDetails("api.example.com", "refresh", "org"),
                       {"jwtToken": "jwt", "orgName": "Acme", "orgUuid": "org"})
    self.assertEqual(post.call_args.kwargs["params"], {"orgUuid": "org"})
    response.raise_for_status.assert_called_once()
    with patch.object(main.requests, "post", return_value=response):
      self.assertEqual(main.getAccessToken("api.example.com", "refresh", "org"), "jwt")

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
      response = {"response": {"scan": {"scanUuid": "scan-id"}}}
      with patch.object(sys, "argv", argv), \
           patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
           patch.object(main, "getRefreshToken", return_value="refresh"), \
           patch.object(main, "getAccessTokenDetails", return_value={"jwtToken": "jwt", "orgName": "Acme", "orgUuid": "org"}) as token, \
           patch.object(main, "importSBOM", return_value=response) as upload, \
           patch.object(main, "generateSBOM") as report, contextlib.redirect_stdout(io.StringIO()) as output:
        main.main()
      token.assert_called_once_with("api.example.com", "refresh", "org")
      upload.assert_called_once_with("api.example.com", PROJECT, sbom.name, "jwt")
      report.assert_not_called()
      self.assertIn("Scan UUID: scan-id", output.getvalue())
      self.assertIn(f"Scan logs: https://api.example.com/app/orgs/Acme/scans/scan-id/log/sca?project={PROJECT}", output.getvalue())

  def test_cli_import_handles_unwrapped_and_missing_fields(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      argv = ["mend-reporting-tool", "-mendAPI", "api.example.com", "-orgUUID", "org",
              "-projectUUID", PROJECT, "-importSbom", sbom.name]
      for result, expected in [
          ({"scan": {"scanUuid": "scan-id"}, "link": {"logs": "/logs"}}, "Scan UUID: scan-id"),
          ({"response": {}}, "Scan UUID not provided"),
          ({"response": {"scan": None, "link": {"logs": "//other.example/logs"}}}, "Scan UUID not provided"),
      ]:
        with self.subTest(result=result), patch.object(sys, "argv", argv), \
             patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
             patch.object(main, "getRefreshToken", return_value="refresh"), \
             patch.object(main, "getAccessTokenDetails", return_value={"jwtToken": "jwt", "orgName": "Acme"}), \
             patch.object(main, "importSBOM", return_value=result), \
             contextlib.redirect_stdout(io.StringIO()) as output, \
             contextlib.redirect_stderr(io.StringIO()) as errors:
          main.main()
          self.assertIn(expected, output.getvalue() + errors.getvalue())
          self.assertNotIn("https://api.example.com//other.example", output.getvalue())

  def test_cli_log_url_removes_only_leading_api_prefix(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      argv = ["mend-reporting-tool", "-mendAPI", "api-saas-eu.example.com", "-orgUUID", "org",
              "-projectUUID", PROJECT, "-importSbom", sbom.name]
      with patch.object(sys, "argv", argv), \
           patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
           patch.object(main, "getRefreshToken", return_value="refresh"), \
           patch.object(main, "getAccessTokenDetails", return_value={"jwtToken": "jwt", "orgName": "Test Org"}), \
           patch.object(main, "importSBOM", return_value={"response": {"scan": {"scanUuid": "scan-id"}, "link": {"logs": "/api/v3.0/logs"}}}), \
           contextlib.redirect_stdout(io.StringIO()) as output:
        main.main()
      self.assertIn(f"Scan logs: https://saas-eu.example.com/app/orgs/Test%20Org/scans/scan-id/log/sca?project={PROJECT}", output.getvalue())

  def test_cli_log_url_encodes_organization_and_warns_when_missing(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      argv = ["mend-reporting-tool", "-mendAPI", "api-saas.example.com", "-orgUUID", "org",
              "-projectUUID", PROJECT, "-importSbom", sbom.name]
      for org_name, expected in [
          ("A/B & Café", "app/orgs/A%2FB%20%26%20Caf%C3%A9/scans/scan-id/log/sca"),
          (None, "organization name not provided"),
      ]:
        with self.subTest(org_name=org_name), patch.object(sys, "argv", argv), \
             patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
             patch.object(main, "getRefreshToken", return_value="refresh"), \
             patch.object(main, "getAccessTokenDetails", return_value={"jwtToken": "jwt", "orgName": org_name}), \
             patch.object(main, "importSBOM", return_value={"scan": {"scanUuid": "scan-id"}}), \
             contextlib.redirect_stdout(io.StringIO()) as output, \
             contextlib.redirect_stderr(io.StringIO()) as errors:
          main.main()
          self.assertIn(expected, output.getvalue() + errors.getvalue())
          if org_name is None:
            self.assertNotIn("Scan logs:", output.getvalue())

  def test_cli_rejects_mismatched_token_organization_before_upload(self):
    with tempfile.NamedTemporaryFile(suffix=".json") as sbom:
      argv = ["mend-reporting-tool", "-mendAPI", "api.example.com", "-orgUUID", "org",
              "-projectUUID", PROJECT, "-importSbom", sbom.name]
      with patch.object(sys, "argv", argv), \
           patch.dict(os.environ, {"MEND_EMAIL": "test@example.com", "MEND_USER_KEY": "secret"}), \
           patch.object(main, "getRefreshToken", return_value="refresh"), \
           patch.object(main, "getAccessTokenDetails", return_value={"jwtToken": "jwt", "orgUuid": "other"}), \
           patch.object(main, "importSBOM") as upload, \
           contextlib.redirect_stderr(io.StringIO()) as errors:
        with self.assertRaises(SystemExit):
          main.main()
      upload.assert_not_called()
      self.assertIn("different organization", errors.getvalue())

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
           patch.object(main, "getAccessTokenDetails", return_value={"jwtToken": "jwt", "orgName": "Acme"}), \
           patch.object(main, "importSBOM", side_effect=main.requests.HTTPError("403")), \
           contextlib.redirect_stderr(io.StringIO()) as errors:
        with self.assertRaises(SystemExit) as result:
          main.main()
      self.assertEqual(result.exception.code, 1)
      self.assertIn("SBOM upload failed", errors.getvalue())


if __name__ == "__main__":
  unittest.main()
