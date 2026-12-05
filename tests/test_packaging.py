"""Offline production startup and sample configuration checks."""
from pathlib import Path
import io
import tempfile
import unittest
from unittest.mock import patch

from secrets_service.auth import Human
from secrets_service.store import Store
from secrets_service.web import main


class Packaging(unittest.TestCase):
    def test_production_requires_key_before_state_access(self):
        with tempfile.TemporaryDirectory() as root:
            data = Path(root)/"state"
            args = ["secrets-service","serve","--production","--data",str(data)]
            for key in (None,b"",b"x"*31):
                with patch("sys.argv",args), patch("os.umask"), patch("secrets_service.web.service_credential",return_value=key):
                    with self.assertRaisesRegex(SystemExit,"vault-master"):
                        main()
                self.assertFalse(data.exists())

    def test_production_opens_existing_injected_vault(self):
        with tempfile.TemporaryDirectory() as root:
            data = Path(root)
            key = bytes(range(32))
            Human(data).initialize("fixture","synthetic fixture password")
            store = Store(data,master_key=key)
            store.create_folder("Fixture")
            store.put("Fixture","item","test only")
            args = ["secrets-service","serve","--production","--data",str(data)]
            with (patch("sys.argv",args), patch("os.umask"), patch("sys.stdout",new_callable=io.StringIO),
                  patch("secrets_service.web.service_credential",side_effect=lambda name,limit: key if name=="vault-master" else None),
                  patch("secrets_service.web.LimitedServer") as server):
                main()
                server.return_value.__enter__.return_value.serve_forever.assert_called_once()
            self.assertFalse((data/"master.key").exists())
            self.assertEqual(Store(data,master_key=key).get("Fixture","item"),"test only")

    def test_unit_matches_both_operator_guides(self):
        root = Path(__file__).resolve().parents[1]
        unit = (root/"packaging/secrets-service.service").read_text()
        interpreter = "/opt/secrets-service/venv/bin/python"
        self.assertIn(f"ExecStart={interpreter} -I -m secrets_service serve --production --data %S/mega-secrets-service",unit)
        self.assertIn("DynamicUser=yes",unit)
        for doc in ("operator.md","operator.nl.md"):
            guide = (root/"docs"/doc).read_text()
            for required in (interpreter,"--production","LoadCredential=vault-master:",
                             "LoadCredential=bootstrap:","rm -f /run/systemd/system/",
                             "systemctl daemon-reload","systemctl restart secrets-service.service"):
                self.assertIn(required,guide)
