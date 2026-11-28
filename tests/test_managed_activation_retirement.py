"""Normal owned stop and conservative orphan reconciliation."""

import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from workeros import managed_activation_retirement as retirement, roles_cli


class EndpointRetirementTest(TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory(prefix='.wr-', dir=Path.cwd())))
        self.path = self.directory / 'listener.sock'
        self.enterContext(patch.object(retirement.managed_cli, '_TRUSTED_UID', os.getuid()))

    def record(self):
        return {'path': str(self.path), 'socket': retirement._inode(self.path.lstat()),
                'directory': retirement._inode(self.directory.stat())}

    def test_normal_owned_interrupt_removes_path_and_permits_restart(self):
        program = """
import os
import sys
from workeros import managed_activation
from workeros.managed_listeners import registered_listener

def idle():
    with registered_listener(sys.argv[1], os.getuid()) as listener:
        print('ready', flush=True)
        listener.accept()

managed_activation.managed_cli.main = idle
raise SystemExit(managed_activation.serve_endpoint())
"""
        for _ in range(2):
            with subprocess.Popen([sys.executable, '-c', program, str(self.path)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
                try:
                    self.assertEqual(child.stdout.readline().strip(), 'ready')
                    self.assertTrue(self.path.is_socket())
                    child.send_signal(signal.SIGINT)
                    _, error = child.communicate(timeout=5)
                    self.assertEqual((child.returncode, error), (0, ''))
                    self.assertFalse(os.path.lexists(self.path))
                finally:
                    if child.poll() is None:
                        child.kill()

    def test_exact_admin_orphan_removed_only_after_host_retirement(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
            endpoint.bind(str(self.path))
            record = self.record()
        with patch.object(retirement, '_unit_gone', return_value=False):
            with self.assertRaisesRegex(roles_cli.Refusal, 'retirement_unconfirmed'):
                retirement.reconcile(None, [record])
        self.assertTrue(self.path.is_socket())
        with patch.object(retirement, '_unit_gone', return_value=True):
            self.assertEqual(retirement.reconcile(None, [record], preview=True), (0, 0))
            self.assertTrue(self.path.is_socket())
            self.assertEqual(retirement.reconcile(None, [record]), (1, 0))
            self.assertEqual(retirement.reconcile(None, [record]), (0, 0))
        self.assertFalse(os.path.lexists(self.path))

    def test_live_or_foreign_path_refuses(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
            endpoint.bind(str(self.path))
            endpoint.listen()
            record = self.record()
            with patch.object(retirement, '_unit_gone', return_value=True):
                with self.assertRaisesRegex(roles_cli.Refusal, 'still_listening'):
                    retirement.reconcile(None, [record])
            self.assertTrue(self.path.is_socket())
        self.path.unlink()
        self.path.write_bytes(b'owned separate file')
        with patch.object(retirement, '_unit_gone', return_value=True):
            with self.assertRaisesRegex(roles_cli.Refusal, 'endpoint_identity_changed'):
                retirement.reconcile(None, [record])
        self.assertEqual(self.path.read_bytes(), b'owned separate file')

    def test_nonadmin_owner_orphan_is_preserved(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
            endpoint.bind(str(self.path))
            record = self.record()
        with patch.object(retirement, '_unit_gone', return_value=True), patch.object(
                retirement.managed_cli, '_TRUSTED_UID', os.getuid() + 1):
            self.assertEqual(retirement.reconcile(None, [record]), (0, 1))
        self.assertTrue(self.path.is_socket())

    def test_activation_record_is_exclusive_and_matches(self):
        scope = retirement.ServiceParent('approved.slice', '/approved.slice', 1, 2, 3)
        plan = {'version': 1}
        status = {'managed_registration_pins': {'managed_setup_sha256': '0' * 64}}
        with patch.object(retirement, 'setup_clock_id', return_value='clock'):
            retirement.retain(self.directory, plan=plan, status=status, scope=scope, endpoints=[])
            with self.assertRaises(FileExistsError):
                retirement.retain(self.directory, plan=plan, status=status, scope=scope, endpoints=[])
        result = retirement.read(self.directory)
        self.assertEqual((result['clock'], result['scope']['unit'], result['pins']),
                         ('clock', 'approved.slice', status['managed_registration_pins']))
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_no_record_has_exact_no_action_refusal(self):
        with self.assertRaisesRegex(roles_cli.Refusal, 'retirement_record_unavailable') as missing:
            retirement.read(self.directory)
        self.assertFalse(missing.exception.uncertain)
