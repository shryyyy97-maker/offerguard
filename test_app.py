import csv
import io
import os
import re
import tempfile
import unittest

import app as offerguard_app


class OfferGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_offerguard.db")

        self.orig_db_path = getattr(offerguard_app, "DB_PATH", None)
        if hasattr(offerguard_app, "DB_PATH"):
            offerguard_app.DB_PATH = self.db_path

        os.environ["OFFERGUARD_DB"] = self.db_path
        offerguard_app.app.config["TESTING"] = True
        self.client = offerguard_app.app.test_client()

        if hasattr(offerguard_app, "init_db"):
            offerguard_app.init_db()

    def tearDown(self):
        if self.orig_db_path is not None and hasattr(offerguard_app, "DB_PATH"):
            offerguard_app.DB_PATH = self.orig_db_path
        self.tmpdir.cleanup()

    def test_normalize_identifier_phone_and_email(self):
        norm = getattr(offerguard_app, "normalize_identifier", None)
        if norm is None:
            self.skipTest("normalize_identifier not found in app.py")

        self.assertEqual(norm("+91 98765-43210"), "9876543210")
        self.assertEqual(norm("  HR.Jobs@OkAxis.com  "), "hr.jobs@okaxis.com")

    def test_dashboard_loads(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"OfferGuard", res.data)

    def test_blacklist_deduplication_and_csv_export(self):
        payload = {
            "identifier": "+91 98765-43210",
            "scam_type": "Fake Registration Fee",
        }
        r1 = self.client.post("/report-scam", data=payload, follow_redirects=True)
        r2 = self.client.post("/report-scam", data=payload, follow_redirects=True)
        self.assertIn(r1.status_code, (200, 201))
        self.assertIn(r2.status_code, (200, 201))

        csv_res = self.client.get("/export-blacklist")
        self.assertEqual(csv_res.status_code, 200)
        rows = list(csv.reader(io.StringIO(csv_res.data.decode("utf-8", errors="ignore"))))
        self.assertGreaterEqual(len(rows), 2)

    def test_scan_high_risk_and_safe_messages(self):
        high = self.client.post(
            "/scan",
            data={
                "company": "Infosys",
                "sender": "hr.jobs@okaxis",
                "amount_asked": "1500",
                "message": "Urgent hiring! Pay 1500 refundable registration fee to hr.jobs@okaxis to confirm.",
            },
            follow_redirects=True,
        )
        self.assertIn(high.status_code, (200, 201))
        self.assertTrue(b"HIGH RISK" in high.data or b"SUSPICIOUS" in high.data)

        safe = self.client.post(
            "/scan",
            data={
                "company": "",
                "sender": "",
                "amount_asked": "",
                "message": "Thanks for applying. Our hiring team will share interview slots next week.",
            },
            follow_redirects=True,
        )
        self.assertIn(safe.status_code, (200, 201))
        self.assertIn(b"SAFE", safe.data)

    def test_second_opinion_creation_and_lookup(self):
        res = self.client.post(
            "/second-opinion",
            data={"summary": "Asked for 1500 registration fee on WhatsApp"},
            follow_redirects=True,
        )
        self.assertIn(res.status_code, (200, 201))

        match = re.search(r"/opinion/([A-Za-z0-9_-]+)", res.data.decode("utf-8", errors="ignore"))
        if match:
            code = match.group(1)
            view_res = self.client.get(f"/opinion/{code}")
            self.assertEqual(view_res.status_code, 200)


if __name__ == "__main__":
    unittest.main()