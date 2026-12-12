"""R7 status models: parser hardening; no Windows task touched."""
import unittest
from pathlib import Path
from qryptpath.offline_scheduler_status_r7 import bare, status, validated
class Schedule(unittest.TestCase):
 def test_absent_is_distinct_from_failure(self):
  self.assertEqual(status(Path('C:/synthetic/app'))["state"],"not_configured")
  self.assertFalse(status(Path('C:/synthetic/app'))["running"])
  self.assertIsNone(bare("unavailable","status_unavailable")["running"])
 def test_realistic_utc_shape(self):
  o=bare("ready",None)|{"interval_minutes":30,"running":False,"exit_code":0,"elapsed_ms":4024.33,"last_collection_utc":"2026-12-12T06:28:16.6209339+00:00","next_utc":"2026-12-12T06:58:16Z"}
  self.assertEqual(validated(o)["interval_minutes"],30)
  self.assertEqual(validated(o|{"next_utc":None})["next_utc"],None)
 def test_refuses_unknown_or_unsafe_fields(self):
  for fields in ({"interval_minutes":15},{"last_collection_utc":"2026-12-12T06:28:16-05:00"},
                 {"duration":1},{"exit_code":True},{"error_category":"raw subprocess output"},
                 {"elapsed_ms":float("nan")},{"running":"true"}):
   with self.subTest(fields=fields), self.assertRaises(ValueError):
    validated(bare("ready")|fields)
if __name__=="__main__":unittest.main()
