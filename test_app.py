import base64
import io
import json
import os
import re
import sqlite3
import tempfile
import time
import unittest
from http.cookies import SimpleCookie
from datetime import date, timedelta
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit

from app import create_app
from nexttransit_desktop import create_application
import license_check
from license_check import LicenseError, verify_token
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class WsgiClient:
    def __init__(self, application):
        self.application = application
        self.cookie = ""

    def request(self, method, path, form=None, data=None, headers=None, raw=None, content_type=None):
        if form is not None:
            body = urlencode(form).encode("utf-8")
            body_type = "application/x-www-form-urlencoded"
        elif data is not None:
            body = json.dumps(data).encode("utf-8")
            body_type = "application/json"
        elif raw is not None:
            body = raw
            body_type = content_type or "application/octet-stream"
        else:
            body = b""
            body_type = content_type or ""
        parsed = urlsplit(path)
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": parsed.path,
            "QUERY_STRING": parsed.query,
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": body_type,
            "HTTP_COOKIE": self.cookie,
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
        }
        for key, value in (headers or {}).items():
            environ["HTTP_" + key.upper().replace("-", "_")] = value
        captured = {}

        def start_response(status, response_headers):
            captured["status"] = status
            captured["headers_list"] = response_headers

        captured["body"] = b"".join(self.application(environ, start_response))
        captured["headers"] = dict(captured["headers_list"])
        for key, value in captured["headers_list"]:
            if key.lower() == "set-cookie" and "nexttransit_session=" in value:
                cookie = SimpleCookie()
                cookie.load(value)
                self.cookie = "nexttransit_session={}".format(cookie["nexttransit_session"].value)
        return captured

    def form_csrf(self, path):
        response = self.request("GET", path)
        match = re.search(rb'name="_csrf_token" value="([^"]+)"', response["body"])
        if not match:
            raise AssertionError("Page did not contain a CSRF token.")
        return match.group(1).decode("ascii")

    def api_session(self):
        response = self.request("GET", "/api/session")
        self.assert_ok(response)
        return json.loads(response["body"])

    @staticmethod
    def assert_ok(response):
        if not response["status"].startswith(("200", "201")):
            raise AssertionError("{}: {}".format(response["status"], response["body"].decode("utf-8")))


class LicenseCheckTests(unittest.TestCase):
    def test_signed_organization_license_requires_matching_tenant(self):
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        encode = lambda raw: base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        payload = {
            "product": "NextTransit ERP",
            "machine": "ANY",
            "tenant_id": "organization_123",
            "modules": ["engineering"],
            "expires": (date.today() + timedelta(days=30)).isoformat(),
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        token = "NT1.{}.{}".format(encode(raw), encode(private_key.sign(raw)))
        with patch.object(license_check, "PUBLIC_KEY_B64", encode(public_key)):
            self.assertEqual(
                verify_token(token, tenant_id="organization_123")["tenant_id"],
                "organization_123",
            )
            with self.assertRaises(LicenseError):
                verify_token(token, tenant_id="another_organization")
            with self.assertRaises(LicenseError):
                verify_token(token)


class NextTransitAppTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app({
            "DATABASE": os.path.join(self.temp_dir.name, "test.sqlite3"),
        })
        self.client = WsgiClient(self.app)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_desktop_local_test_mode_works_offline_without_disabling_default_license(self):
        with patch("nexttransit_desktop.erp.is_online", return_value=False):
            local_app = create_application(local_test=True)
            local_response = WsgiClient(local_app).request("GET", "/")
            self.assertTrue(local_response["status"].startswith("303"))
            self.assertEqual(local_response["headers"]["Location"], "/setup")

            licensed_app = create_application()
            licensed_response = WsgiClient(licensed_app).request("GET", "/")
            self.assertTrue(licensed_response["status"].startswith("503"))

    def setup_admin(self):
        response = self.client.request("GET", "/")
        self.assertTrue(response["status"].startswith("303"))
        self.assertEqual(response["headers"]["Location"], "/setup")
        setup_page = self.client.request("GET", "/setup")
        self.assertIn(b'name="email"', setup_page["body"])
        self.assertNotIn(b"NEXTTRANSIT_PRIVACY", setup_page["body"])
        token = self.client.form_csrf("/setup")
        response = self.client.request(
            "POST", "/setup",
            form={
                "_csrf_token": token,
                "name": "Amina Admin",
                "email": "amina@example.test",
                "password": "a-strong-password-123",
            },
        )
        self.assertTrue(response["status"].startswith("303"))
        self.assertEqual(response["headers"]["Location"], "/")
        return self.client.api_session()

    def create_user(self, session, profile=None, email="engineer@example.test"):
        profile = profile or {
            "name": "Engineer",
            "role": "user",
            "status": "active",
            "levels": {"engineering": "edit", "catalog": "edit", "accounts": "view"},
            "opts": {},
        }
        response = self.client.request(
            "POST", "/api/users",
            data={
                "name": profile["name"],
                "email": email,
                "password": "another-strong-password-456",
                "profileId": "profile-" + email.split("@")[0],
                "profile": profile,
            },
            headers={"X-CSRF-Token": session["csrf"]},
        )
        self.assertTrue(response["status"].startswith("201"), response["body"])
        return json.loads(response["body"])

    def test_setup_creates_hashed_admin_and_serves_original_erp(self):
        session = self.setup_admin()
        self.assertTrue(session["user"]["isAdmin"])
        root = self.client.request("GET", "/")
        self.assertTrue(root["status"].startswith("200"))
        self.assertIn(b'<script src="/static/platform-adapter.js"></script>', root["body"])
        with self.app.connect() as db:
            user = db.execute("SELECT * FROM users").fetchone()
            profile = db.execute(
                "SELECT data FROM records WHERE collection='erpusers' AND id='admin'"
            ).fetchone()
        self.assertNotEqual(user["password_hash"], "a-strong-password-123")
        self.assertTrue(user["password_hash"].startswith("scrypt$"))
        self.assertEqual(json.loads(profile["data"])["role"], "admin")

    def test_setup_and_data_writes_work_without_privacy_configuration(self):
        session = self.setup_admin()
        blocked_page = self.client.request("GET", "/")
        self.assertNotIn(b"Personal-data changes are disabled", blocked_page["body"])
        saved = self.client.request(
            "POST", "/api/data/accounts/test-record",
            data={"name": "Northstar Freight"},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        self.assertTrue(saved["status"].startswith(("200", "201")), saved["body"])
        with self.app.connect() as db:
            record = db.execute(
                "SELECT data FROM records WHERE collection='accounts' AND id='test-record'"
            ).fetchone()
        self.assertEqual(json.loads(record["data"])["name"], "Northstar Freight")

    def test_tenants_can_store_same_record_id_without_cross_tenant_reads(self):
        local_session = self.setup_admin()
        local_write = self.client.request(
            "POST", "/api/data/accounts/shared-id",
            data={"name": "Local customer"},
            headers={"X-CSRF-Token": local_session["csrf"]},
        )
        self.assertTrue(local_write["status"].startswith("200"))

        with self.app.connect() as db:
            db.execute(
                "INSERT INTO organizations(id,name,slug,subscription_status) VALUES(?,?,?,'active')",
                ("tenant-two", "Second organization", "second-org"),
            )
        self.app.create_account(
            "Second Admin", "second@example.test", "a-second-strong-password-123",
            "admin", "admin", {"status": "active"}, tenant_id="tenant-two",
        )
        tenant_sid = "second-tenant-session"
        tenant_session = self.app.new_session(
            tenant_sid, now=time.time(),
            user_id=self.app.find_user_id("second@example.test", "tenant-two"),
            tenant_id="tenant-two",
        )
        tenant_session["csrf"] = "second-tenant-csrf"
        self.app.save_session(tenant_session)
        tenant_client = WsgiClient(self.app)
        tenant_client.cookie = "nexttransit_session=" + tenant_sid
        tenant_session = tenant_client.api_session()
        tenant_write = tenant_client.request(
            "POST", "/api/data/accounts/shared-id",
            data={"name": "Second tenant customer"},
            headers={"X-CSRF-Token": tenant_session["csrf"]},
        )
        self.assertTrue(tenant_write["status"].startswith("200"), tenant_write["body"])

        local_docs = json.loads(self.client.request("GET", "/api/data/accounts")["body"])["docs"]
        tenant_docs = json.loads(tenant_client.request("GET", "/api/data/accounts")["body"])["docs"]
        self.assertEqual([doc["data"]["name"] for doc in local_docs], ["Local customer"])
        self.assertEqual([doc["data"]["name"] for doc in tenant_docs], ["Second tenant customer"])

    def test_saas_signup_payment_and_tenant_bound_activation(self):
        saas_app = create_app({
            "DATABASE": os.path.join(self.temp_dir.name, "saas.sqlite3"),
            "SAAS_MODE": True,
        })
        client = WsgiClient(saas_app)
        csrf = client.form_csrf("/signup")
        response = client.request(
            "POST", "/signup",
            form={
                "_csrf_token": csrf,
                "organization_name": "Northstar Freight",
                "organization_slug": "northstar-freight",
                "name": "Amina Admin",
                "email": "amina@example.test",
                "password": "a-strong-password-123",
            },
        )
        self.assertTrue(response["status"].startswith("303"))
        self.assertEqual(response["headers"]["Location"], "/billing")
        with saas_app.connect() as db:
            organization = db.execute(
                "SELECT id,subscription_status FROM organizations WHERE slug=?",
                ("northstar-freight",),
            ).fetchone()
        tenant_id = organization["id"]
        self.assertEqual(organization["subscription_status"], "pending")
        session = client.api_session()
        client.request(
            "POST", "/logout", data={},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        login_page = client.request("GET", "/login")
        self.assertIn(b'name="organization"', login_page["body"])
        csrf = client.form_csrf("/login")
        logged_in = client.request(
            "POST", "/login",
            form={
                "_csrf_token": csrf, "organization": "northstar-freight",
                "email": "amina@example.test", "password": "a-strong-password-123",
            },
        )
        self.assertTrue(logged_in["status"].startswith("303"))
        self.assertEqual(client.api_session()["user"]["email"], "amina@example.test")
        plan = {"id": "annual", "name": "Annual", "days": 365, "price_dzd": 12000, "modules": ["*"]}
        saas_app.license.fetch_plans = lambda: [plan]
        saas_app.license.create_tenant_order = lambda customer, email, plan_id, org_id: {
            "order_id": 41, "secret": "order-secret", "checkout_url": "https://pay.example.test/checkout",
            "payment_instructions": "Reference NT-41",
        }
        csrf = client.form_csrf("/billing")
        response = client.request("POST", "/billing/order", form={"_csrf_token": csrf, "plan": "annual"})
        self.assertTrue(response["status"].startswith("303"), response["body"])
        pending = client.request("GET", "/billing")
        self.assertTrue(pending["status"].startswith("200"), pending["body"])
        self.assertIn(b"Continue to secure payment", pending["body"])
        self.assertIn(b"NT-41", pending["body"])
        saas_app.license.check_tenant_order = lambda order_id, secret: {
            "status": "approved", "license": "signed-for-northstar",
        }

        def verify_tenant_token(token, machine=None, today=None, tenant_id=None):
            if token != "signed-for-northstar" or tenant_id != tenant_id_expected:
                raise LicenseError("Wrong organization license.")
            return {"customer": "Northstar Freight", "expires": "2099-12-31", "modules": ["engineering"]}

        tenant_id_expected = tenant_id
        with patch("app.verify_token", side_effect=verify_tenant_token):
            session = client.api_session()
            activated = client.request(
                "POST", "/billing/status", data={},
                headers={"X-CSRF-Token": session["csrf"]},
            )
            self.assertTrue(activated["status"].startswith("200"), activated["body"])
            self.assertTrue(json.loads(activated["body"])["active"])
            root = client.request("GET", "/")
            self.assertTrue(root["status"].startswith("200"), root["body"])
            with saas_app.connect() as db:
                saved = db.execute(
                    "SELECT subscription_status,license_token FROM organizations WHERE id=?",
                    (tenant_id,),
                ).fetchone()
                db.execute(
                    "INSERT INTO organizations(id,name,slug,subscription_status,license_token) "
                    "VALUES('other-tenant','Other tenant','other-tenant','active',?)",
                    ("signed-for-northstar",),
                )
            self.assertEqual(saved["subscription_status"], "active")
            self.assertEqual(saved["license_token"], "signed-for-northstar")
            tenant_user = {"tenant_id": tenant_id}
            self.assertTrue(saas_app.module_enabled("engineering", tenant_user))
            self.assertFalse(saas_app.module_enabled("sales", tenant_user))
            self.assertIsNone(saas_app.tenant_license("other-tenant"))

    def test_login_session_survives_a_new_application_instance(self):
        self.setup_admin()
        restarted_app = create_app({"DATABASE": str(self.app.database)})
        restarted_client = WsgiClient(restarted_app)
        restarted_client.cookie = self.client.cookie
        session = restarted_client.api_session()
        self.assertEqual(session["user"]["email"], "amina@example.test")

    def test_existing_sqlite_data_migrates_into_local_organization(self):
        legacy_path = os.path.join(self.temp_dir.name, "legacy.sqlite3")
        db = sqlite3.connect(legacy_path)
        db.executescript("""
            PRAGMA foreign_keys=ON;
            CREATE TABLE records (
                collection TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(collection,id));
            CREATE TABLE users (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL,
                email_normalized TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE assets (
                id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
                collection TEXT NOT NULL, record_id TEXT NOT NULL, content_type TEXT NOT NULL,
                file_name TEXT NOT NULL, data BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        """)
        db.execute(
            "INSERT INTO users(id,name,email,email_normalized,password_hash) VALUES(?,?,?,?,?)",
            ("legacy-user", "Legacy User", "legacy@example.test", "legacy@example.test", "hash"),
        )
        db.execute(
            "INSERT INTO records(collection,id,data) VALUES(?,?,?)",
            ("accounts", "legacy-account", '{"name":"Legacy account"}'),
        )
        db.execute(
            "INSERT INTO assets(id,owner_id,collection,record_id,content_type,file_name,data) "
            "VALUES(?,?,?,?,?,?,?)",
            ("legacy-asset", "legacy-user", "accounts", "legacy-account", "text/plain", "a.txt", b"legacy"),
        )
        db.commit()
        db.close()

        migrated_app = create_app({"DATABASE": legacy_path})
        with migrated_app.connect() as migrated:
            record = migrated.execute(
                "SELECT tenant_id,data FROM records WHERE collection='accounts' AND id='legacy-account'"
            ).fetchone()
            user = migrated.execute(
                "SELECT tenant_id FROM users WHERE id='legacy-user'"
            ).fetchone()
            asset = migrated.execute(
                "SELECT tenant_id,data FROM assets WHERE id='legacy-asset'"
            ).fetchone()
            fk_errors = migrated.execute("PRAGMA foreign_key_check").fetchall()
        self.assertEqual(record["tenant_id"], "local")
        self.assertEqual(json.loads(record["data"])["name"], "Legacy account")
        self.assertEqual(user["tenant_id"], "local")
        self.assertEqual(asset["tenant_id"], "local")
        self.assertEqual(bytes(asset["data"]), b"legacy")
        self.assertEqual(fk_errors, [])

    def test_login_requires_csrf_and_authenticates_with_password(self):
        self.setup_admin()
        logged_out = WsgiClient(self.app)
        token = logged_out.form_csrf("/login")
        denied = logged_out.request(
            "POST", "/login",
            form={"_csrf_token": "invalid", "email": "amina@example.test", "password": "a-strong-password-123"},
        )
        self.assertTrue(denied["status"].startswith("400"))
        response = logged_out.request(
            "POST", "/login",
            form={"_csrf_token": token, "email": "amina@example.test", "password": "a-strong-password-123"},
        )
        self.assertTrue(response["status"].startswith("303"))
        self.assertEqual(response["headers"]["Location"], "/")
        self.assertTrue(logged_out.request("GET", "/").get("status", "").startswith("200"))

    def test_collection_crud_persists_and_requires_login_and_csrf(self):
        session = self.setup_admin()
        denied = WsgiClient(self.app).request(
            "GET", "/api/snapshot"
        )
        self.assertTrue(denied["status"].startswith("401"))
        response = self.client.request(
            "POST", "/api/data/accounts/acct-1",
            data={"name": "Northstar Freight", "status": "Customer"},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        self.assertTrue(response["status"].startswith("200"), response["body"])
        response = self.client.request(
            "PATCH", "/api/data/accounts/acct-1",
            data={"status": "Pilot"},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        self.assertTrue(response["status"].startswith("200"), response["body"])
        snapshot = self.client.request("GET", "/api/snapshot")
        account = json.loads(snapshot["body"])["collections"]["accounts"][0]["data"]
        self.assertEqual(account, {"name": "Northstar Freight", "status": "Pilot"})
        denied = self.client.request("DELETE", "/api/data/accounts/acct-1")
        self.assertTrue(denied["status"].startswith("403"))
        deleted = self.client.request(
            "DELETE", "/api/data/accounts/acct-1",
            headers={"X-CSRF-Token": session["csrf"]},
        )
        self.assertTrue(deleted["status"].startswith("200"))

    def test_profile_rights_allow_engineering_and_catalogue_but_block_other_modules(self):
        admin_session = self.setup_admin()
        self.create_user(admin_session)
        user = WsgiClient(self.app)
        token = user.form_csrf("/login")
        logged_in = user.request(
            "POST", "/login",
            form={"_csrf_token": token, "email": "engineer@example.test", "password": "another-strong-password-456"},
        )
        self.assertTrue(logged_in["status"].startswith("303"))
        user_session = user.api_session()
        self.assertFalse(user_session["user"]["isAdmin"])

        engineering = user.request(
            "POST", "/api/data/eng/cell-1",
            data={"status": "In build"},
            headers={"X-CSRF-Token": user_session["csrf"]},
        )
        self.assertTrue(engineering["status"].startswith("200"), engineering["body"])
        catalogue = user.request(
            "POST", "/api/data/settings/company",
            data={"catalog": {"offers": {"basic": {"price": 1000}}}},
            headers={"X-CSRF-Token": user_session["csrf"]},
        )
        self.assertTrue(catalogue["status"].startswith("200"), catalogue["body"])
        catalogue_update = user.request(
            "PATCH", "/api/data/settings/company",
            data={"units": [{"id": "u_vehicle", "label": "Vehicle", "unit": "vehicle"}]},
            headers={"X-CSRF-Token": user_session["csrf"]},
        )
        self.assertTrue(catalogue_update["status"].startswith("200"), catalogue_update["body"])
        protected_setting = user.request(
            "PATCH", "/api/data/settings/company",
            data={"payroll": {"rate": 100}},
            headers={"X-CSRF-Token": user_session["csrf"]},
        )
        self.assertTrue(protected_setting["status"].startswith("403"))
        forbidden = user.request(
            "POST", "/api/data/expenses/expense-1",
            data={"amount": 100},
            headers={"X-CSRF-Token": user_session["csrf"]},
        )
        self.assertTrue(forbidden["status"].startswith("403"))
        delete_forbidden = user.request(
            "DELETE", "/api/data/eng/cell-1",
            headers={"X-CSRF-Token": user_session["csrf"]},
        )
        self.assertTrue(delete_forbidden["status"].startswith("403"))

    def test_scf_chart_settings_are_limited_to_accounting_readers_and_admin_writes(self):
        admin_session = self.setup_admin()
        saved = self.client.request(
            "POST", "/api/data/settings/company",
            data={
                "scfAccounts": [{"code": "215", "label": "Equipment", "type": "A"}],
                "scfExpenseMapping": {"equipment": "215"},
            },
            headers={"X-CSRF-Token": admin_session["csrf"]},
        )
        self.assertTrue(saved["status"].startswith("200"), saved["body"])
        profile = {
            "name": "Catalogue editor",
            "role": "user",
            "status": "active",
            "levels": {"catalog": "edit"},
            "opts": {},
        }
        self.create_user(admin_session, profile, "catalogue@example.test")
        user = WsgiClient(self.app)
        token = user.form_csrf("/login")
        user.request(
            "POST", "/login",
            form={"_csrf_token": token, "email": "catalogue@example.test", "password": "another-strong-password-456"},
        )
        snapshot = user.request("GET", "/api/snapshot")
        company = next(
            row["data"] for row in json.loads(snapshot["body"])["collections"]["settings"]
            if row["id"] == "company"
        )
        self.assertNotIn("scfAccounts", company)
        self.assertNotIn("scfExpenseMapping", company)
        denied = user.request(
            "PATCH", "/api/data/settings/company",
            data={"scfExpenseMapping": {"equipment": "215"}},
            headers={"X-CSRF-Token": user.api_session()["csrf"]},
        )
        self.assertTrue(denied["status"].startswith("403"))

    def test_file_uploads_are_persistent_and_follow_module_access(self):
        admin_session = self.setup_admin()
        self.client.request(
            "POST", "/api/data/eng/eng-1",
            data={"status": "Specified"},
            headers={"X-CSRF-Token": admin_session["csrf"]},
        )
        self.create_user(admin_session)
        engineer = WsgiClient(self.app)
        token = engineer.form_csrf("/login")
        engineer.request(
            "POST", "/login",
            form={"_csrf_token": token, "email": "engineer@example.test", "password": "another-strong-password-456"},
        )
        engineer_session = engineer.api_session()
        uploaded = engineer.request(
            "POST", "/api/assets",
            raw=b"%PDF-1.4\nERP attachment\n%%EOF",
            content_type="application/pdf",
            headers={
                "X-CSRF-Token": engineer_session["csrf"],
                "X-File-Collection": "eng",
                "X-File-Record": "eng-1",
                "X-File-Name": "design.pdf",
            },
        )
        self.assertTrue(uploaded["status"].startswith("201"), uploaded["body"])
        asset_id = json.loads(uploaded["body"])["id"]
        engineer.request(
            "POST", "/api/data/files/attachment-1",
            data={"coll": "eng", "rid": "eng-1", "assetId": asset_id, "name": "design.pdf"},
            headers={"X-CSRF-Token": engineer_session["csrf"]},
        )
        blob = engineer.request("GET", "/_blob/" + asset_id)
        self.assertEqual(blob["body"], b"%PDF-1.4\nERP attachment\n%%EOF")

        restricted_profile = {
            "name": "Accounts viewer",
            "role": "user",
            "status": "active",
            "levels": {"accounts": "view"},
            "opts": {},
        }
        self.create_user(admin_session, restricted_profile, "viewer@example.test")
        viewer = WsgiClient(self.app)
        token = viewer.form_csrf("/login")
        viewer.request(
            "POST", "/login",
            form={"_csrf_token": token, "email": "viewer@example.test", "password": "another-strong-password-456"},
        )
        denied = viewer.request("GET", "/_blob/" + asset_id)
        self.assertTrue(denied["status"].startswith("403"))

        deleted = self.client.request(
            "DELETE", "/api/data/eng/eng-1",
            headers={"X-CSRF-Token": admin_session["csrf"]},
        )
        self.assertTrue(deleted["status"].startswith("200"), deleted["body"])
        self.assertTrue(self.client.request("GET", "/_blob/" + asset_id)["status"].startswith("404"))
        with self.app.connect() as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM records WHERE collection='files' AND id='attachment-1'"
            ).fetchone())

    def test_erasing_user_profile_pseudonymizes_login_and_removes_profile_uploads(self):
        admin_session = self.setup_admin()
        employee = {
            "name": "Private Employee",
            "email": "private.employee@example.test",
            "phone": "+213555010203",
            "nationalId": "123456789",
            "grossBase": 90000,
        }
        created_employee = self.client.request(
            "POST", "/api/data/team/employee-1",
            data=employee,
            headers={"X-CSRF-Token": admin_session["csrf"]},
        )
        self.assertTrue(created_employee["status"].startswith("200"))
        profile = {
            "name": "Private Employee",
            "email": "private.employee@example.test",
            "employeeId": "employee-1",
            "role": "user",
            "status": "active",
            "levels": {"accounts": "view"},
            "opts": {},
        }
        user_info = self.create_user(admin_session, profile, "private.employee@example.test")
        uploaded = self.client.request(
            "POST", "/api/assets",
            raw=b"%PDF-1.4\nProfile attachment\n%%EOF",
            content_type="application/pdf",
            headers={
                "X-CSRF-Token": admin_session["csrf"],
                "X-File-Collection": "erpusers",
                "X-File-Record": "profile-private.employee",
                "X-File-Name": "profile.pdf",
            },
        )
        self.assertTrue(uploaded["status"].startswith("201"), uploaded["body"])

        erased = self.client.request(
            "DELETE", "/api/data/erpusers/profile-private.employee",
            headers={"X-CSRF-Token": admin_session["csrf"]},
        )
        self.assertTrue(erased["status"].startswith("200"), erased["body"])
        with self.app.connect() as db:
            account = db.execute("SELECT * FROM users WHERE id=?", (user_info["id"],)).fetchone()
            self.assertEqual(account["name"], "Erased account")
            self.assertTrue(account["email"].endswith("@invalid.invalid"))
            self.assertFalse(account["is_active"])
            self.assertFalse(account["is_admin"])
            self.assertIsNone(db.execute(
                "SELECT 1 FROM records WHERE collection='erpusers' AND id='profile-private.employee'"
            ).fetchone())
            self.assertEqual(db.execute("SELECT COUNT(*) FROM assets WHERE collection='erpusers'").fetchone()[0], 0)
            retained_employee = json.loads(db.execute(
                "SELECT data FROM records WHERE collection='team' AND id='employee-1'"
            ).fetchone()["data"])
            self.assertEqual(retained_employee, employee)

    def test_suspended_profile_cannot_use_backend(self):
        admin_session = self.setup_admin()
        user_info = self.create_user(admin_session)
        with self.app.connect() as db:
            db.execute("UPDATE users SET is_active=0 WHERE id=?", (user_info["id"],))
        user = WsgiClient(self.app)
        token = user.form_csrf("/login")
        response = user.request(
            "POST", "/login",
            form={"_csrf_token": token, "email": "engineer@example.test", "password": "another-strong-password-456"},
        )
        self.assertTrue(response["status"].startswith("401"))


if __name__ == "__main__":
    unittest.main()
