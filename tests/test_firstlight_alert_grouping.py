"""Alert grouping lists related findings together without merging, dropping or inventing them."""
import unittest
from datetime import datetime, timedelta, timezone

from firstlight_engine import investigate_case, seal_evidence, stored_evidence_details

CASE = {"case_id": "GROUPING-CASE", "title": "Alert grouping"}
BASE = datetime(2026, 10, 10, 8, 0, tzinfo=timezone.utc)


def temp_script(event_id: str, minutes: int, agent: str | None) -> dict:
    details = {"provider": "firstlight-native-sensor", "details": {"process": "bash", "executable": f"/tmp/{event_id}.sh"}}
    if agent:
        details["agent_id"] = agent
    return seal_evidence({"event_id": event_id, "timestamp": (BASE + timedelta(minutes=minutes)).isoformat(),
                          "source": "native-sensor", "kind": "process_start", "summary": "native process_start", "details": details})


class AlertGroupingTests(unittest.TestCase):
    def test_a_burst_on_one_endpoint_is_one_group_and_every_finding_is_kept(self):
        evidence = [temp_script(f"E{index}", index * 5, "lab-01") for index in range(12)]
        result = investigate_case(CASE, evidence)
        self.assertEqual(len(result["findings"]), 12)
        self.assertEqual(len(result["finding_groups"]), 1)
        group = result["finding_groups"][0]
        self.assertEqual((group["entity_type"], group["entity_value"]), ("endpoint", "lab-01"))
        self.assertEqual(group["finding_count"], 12)
        self.assertEqual(group["finding_ids"], [item["finding_id"] for item in result["findings"]])
        self.assertEqual(group["evidence_ids"], [f"E{index}" for index in range(12)])
        self.assertEqual(group["first_seen"], BASE.isoformat())
        self.assertEqual(group["last_seen"], (BASE + timedelta(minutes=55)).isoformat())
        self.assertIn("does not show they are one incident", group["explanation"])

    def test_gap_over_sixty_minutes_or_another_endpoint_starts_a_new_group(self):
        evidence = [temp_script("A", 0, "lab-01"), temp_script("B", 60, "lab-01"),
                    temp_script("C", 121, "lab-01"), temp_script("D", 1, "lab-02")]
        groups = investigate_case(CASE, evidence)["finding_groups"]
        self.assertEqual([(g["entity_value"], g["evidence_ids"]) for g in groups],
                         [("lab-01", ["A", "B"]), ("lab-01", ["C"]), ("lab-02", ["D"])])

    def test_entity_is_never_guessed_from_free_text(self):
        evidence = [seal_evidence({"event_id": "M1", "timestamp": BASE.isoformat(), "source": "Mail", "kind": "email",
                                   "summary": "Mailbox rule created on host lab-01 for bob", "details": {}})]
        group = investigate_case(CASE, evidence)["finding_groups"][0]
        self.assertEqual((group["entity_type"], group["entity_value"]), ("unattributed", ""))

    def test_tampered_evidence_and_no_match_results_are_not_grouped(self):
        tampered = temp_script("T", 0, "lab-01")
        tampered["record"]["summary"] = "edited after sealing"
        self.assertEqual(investigate_case(CASE, [tampered])["finding_groups"], [])
        note = seal_evidence({"event_id": "N", "timestamp": BASE.isoformat(), "source": "Analyst", "kind": "note", "summary": "routine"})
        result = investigate_case(CASE, [note])
        self.assertEqual(result["findings"][0]["rule_id"], "FL-GENERIC-000")
        self.assertEqual(result["finding_groups"], [])

    def test_group_severity_is_the_highest_member_severity(self):
        evidence = [temp_script("A", 0, "lab-01"), temp_script("B", 5, "lab-01")]
        result = investigate_case(CASE, evidence)
        self.assertEqual(result["finding_groups"][0]["severity"], max(f["severity"] for f in result["findings"]))


class StoredEvidenceDetailsTests(unittest.TestCase):
    def test_sensor_identity_is_kept_beside_the_original_event_fields(self):
        event = {"provider": "firstlight-native-sensor", "event_type": "auth_failed", "details": {"source_ip": "192.0.2.4"}}
        details = stored_evidence_details({"provider": "firstlight-native-sensor", "sensor_id": "sensor-7", "source_details": event}, {})
        self.assertEqual(details["agent_id"], "sensor-7")
        self.assertEqual(details["details"], {"source_ip": "192.0.2.4"})
        self.assertNotIn("source_details", details)
        self.assertNotIn("agent_id", event, "the stored event must not be mutated")

    def test_an_agent_id_already_in_the_event_wins(self):
        details = stored_evidence_details({"sensor_id": "sensor-7", "source_details": {"agent_id": "from-event"}}, {})
        self.assertEqual(details["agent_id"], "from-event")

    def test_rows_without_source_details_are_unchanged(self):
        self.assertEqual(stored_evidence_details({"host": "h"}, {"ignored": True}), {"host": "h"})
        self.assertEqual(stored_evidence_details({}, {"host": "p"}), {"host": "p"})
        self.assertEqual(stored_evidence_details(None, "not-a-dict"), {})


if __name__ == "__main__":
    unittest.main()
