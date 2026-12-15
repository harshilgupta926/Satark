"""Regression tests for FIRSTLIGHT rule false positives fixed in December 2026.

Each test pins one bug: a wording or data shape that used to produce a finding it should not
(or lost one it should keep). The JavaScript port is held to the same behaviour through the
shared parity fixture (scripts/generate_firstlight_parity_fixture.py).
"""
import unittest

from firstlight_attack_catalog import get_technique_context
from firstlight_correlation import correlate_indicators
from firstlight_engine import _has_word, investigate_case, seal_evidence


def _event(event_id, kind, summary, details=None, timestamp="2026-12-01T10:00:00Z", source="IdP"):
    return seal_evidence({"event_id": event_id, "timestamp": timestamp, "source": source, "kind": kind,
                          "summary": summary, "details": details or {}})


def _titles(evidence):
    return [item["title"] for item in investigate_case({"case_id": "c"}, evidence)["findings"]]


class LoginRuleTests(unittest.TestCase):
    def test_unsuccessful_login_from_new_device_is_not_a_successful_login(self):
        titles = _titles([_event("E1", "authentication", "Unsuccessful login from a new device")])
        self.assertNotIn("Unfamiliar successful login", titles)

    def test_failed_result_vetoes_success_wording(self):
        titles = _titles([_event("E1", "login", "successful login page shown from new browser", {"result": "failed"})])
        self.assertNotIn("Unfamiliar successful login", titles)

    def test_successful_login_from_new_device_still_matches(self):
        titles = _titles([_event("E1", "authentication", "Successful login from a new device")])
        self.assertIn("Unfamiliar successful login", titles)


class MfaRuleTests(unittest.TestCase):
    def test_mfa_mention_without_a_change_is_not_a_setting_change(self):
        for summary in ("Successful sign-in with MFA", "MFA challenge approved", "Login completed using 2FA"):
            self.assertNotIn("Authentication setting changed", _titles([_event("E1", "audit", summary)]), summary)

    def test_mfa_word_inside_another_word_does_not_match(self):
        self.assertNotIn("Authentication setting changed", _titles([_event("E1", "audit", "Reset of the comfa widget")]))

    def test_mfa_change_matches_and_maps_to_mfa_technique(self):
        result = investigate_case({"case_id": "c"}, [_event("E1", "audit", "MFA method removed for the account")])
        finding = next(item for item in result["findings"] if item["title"] == "Authentication setting changed")
        self.assertEqual(finding["attack_techniques"], ["T1098", "T1556.006"])


class StagingRuleTests(unittest.TestCase):
    def test_template_or_attempt_paths_are_not_temp_directories(self):
        for path in ("/srv/templates/report.html", "C:\\Users\\ana\\attempts\\notes.txt", "/home/contemporary/a.txt"):
            titles = _titles([_event("E1", "file", "File created", {"path": path}, source="EDR")])
            self.assertNotIn("Possible data staging", titles, path)

    def test_file_in_temp_directory_still_matches(self):
        for path in ("C:\\Users\\ana\\AppData\\Local\\Temp\\out.bin", "/tmp/out.bin"):
            titles = _titles([_event("E1", "file", "File created", {"path": path}, source="EDR")])
            self.assertIn("Possible data staging", titles, path)


class SessionRuleTests(unittest.TestCase):
    def test_session_after_only_failed_authentication_is_not_follow_on(self):
        evidence = [
            _event("A1", "authentication", "Login failed", {"account": "bo", "result": "failure"}),
            _event("S1", "session", "Session established", {"account": "bo"}, timestamp="2026-12-01T10:01:00Z"),
        ]
        self.assertNotIn("Follow-on identity session", _titles(evidence))

    def test_session_after_successful_authentication_still_matches(self):
        evidence = [
            _event("A1", "authentication", "Login", {"account": "bo", "result": "success"}),
            _event("S1", "session", "Session established", {"account": "bo"}, timestamp="2026-12-01T10:01:00Z"),
        ]
        self.assertIn("Follow-on identity session", _titles(evidence))


class NativeNetworkRuleTests(unittest.TestCase):
    def _connection(self, remote_ip):
        return _event("N1", "network_connection", "native network_connection",
                      {"provider": "firstlight-native-sensor", "details": {"remote_ip": remote_ip, "remote_port": 4444}},
                      source="native-sensor")

    def test_multicast_destination_is_not_public(self):
        self.assertNotIn("Outbound connection to a commonly abused service port", _titles([self._connection("224.0.0.251")]))

    def test_public_destination_maps_to_non_standard_port(self):
        result = investigate_case({"case_id": "c"}, [self._connection("192.0.1.10")])
        finding = next(item for item in result["findings"] if item["rule_id"] == "FL-NATIVE-NET-001")
        self.assertEqual(finding["attack_techniques"], ["T1571"])


class CorrelationDomainTests(unittest.TestCase):
    def test_host_starting_with_w_keeps_its_name(self):
        records = [
            ("E1", {"source": "proxy", "summary": "request", "details": {"host": "web.example.org"}}),
            ("E2", {"source": "dns", "summary": "lookup", "details": {"hostname": "www.web.example.org"}}),
        ]
        values = {item["indicator_value"] for item in correlate_indicators(records)}
        self.assertIn("web.example.org", values)
        self.assertNotIn("eb.example.org", values)


class HelperTests(unittest.TestCase):
    def test_has_word_respects_ascii_boundaries(self):
        self.assertTrue(_has_word("login successful", "successful"))
        self.assertFalse(_has_word("unsuccessful login", "successful"))
        self.assertTrue(_has_word("mfa-reset", "mfa"))
        self.assertFalse(_has_word("", "mfa"))


class AttackCatalogCurrencyTests(unittest.TestCase):
    def test_tactics_follow_attack_v20_tactic_split(self):
        # ATT&CK v19+ replaced Defense Evasion (TA0005) with Stealth and Defense Impairment.
        for item in get_technique_context(["T1078", "T1548.003", "T1556.006", "T1571"]):
            self.assertNotIn("defense-evasion", item["tactics"], item["id"])
        self.assertEqual(get_technique_context(["T1548.003"])[0]["tactics"], ["privilege-escalation"])
        self.assertIn("stealth", get_technique_context(["T1078"])[0]["tactics"])


if __name__ == "__main__":
    unittest.main()
