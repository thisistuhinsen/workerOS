"""Exercise the commissioning orchestrator without delegating a host scope."""

import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from time import monotonic_ns, time
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from workeros import managed_activation as activation
from workeros.managed_service_parent import PlacementRefusal, ServiceParent


class GuardedActivationTest(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.directory = self.root / 'commission space'
        self.directory.mkdir()
        self.deadline = monotonic_ns() + 30_000_000_000
        self.plan = {
            'version': 1, 'commissioning_directory': str(self.directory),
            'guard_journal': str(self.root / 'journal'), 'slice': 'approved.slice',
            'originals': {'stdout': str(self.root / 'protected output')},
            'draft': {
                'workflow': 'record', 'profile': 'diagnostics', 'revision': 'r1',
                'workflow_revision': 'r1', 'generation': 'r1', 'role': 'approved-writer',
                'principal': 'fixture-user', 'launcher': 'launcher', 'manager': 'manager', 'authority': 'guard',
                'wheel_path': '/approved/workeros.whl', 'wheel_sha256': 'a' * 64,
                'executable_sha256': 'b' * 64, 'expires_at': int(time()) + 60, 'operation_key': 'c' * 64,
                'run_uids': [114], 'result_uids': [114], 'journal_directory': str(self.root / 'setup'),
                'authority_uid': 111, 'authority_socket': str(self.root / 'guard.sock'),
                'holder': {'uid': 112, 'socket': str(self.root / 'holder.sock')},
                'result_observer': {'uid': 113, 'socket': str(self.root / 'witness.sock'), 'handoff': True},
                'client_socket': str(self.root / 'client.sock'), 'expires_ns': self.deadline,
                'service': {'root_directory': '/approved/root', 'root_device': 1, 'root_inode': 2,
                            'executable': '/worker', 'principal_gid': 114, 'active_ms': 2000,
                            'cleanup_ms': 2000, 'metered': False,
                            'descriptors': [{'slot': 'stdout', 'scope': 'output', 'owner_uid': 112,
                                             'mode': 'write', 'device': 3, 'inode': 4, 'fd': 3}]},
            },
        }
        self.enterContext(patch.object(activation.managed_registration, '_require_administrator'))
        self.enterContext(patch.object(activation, '_require_owned_bwrap_platform'))
        self.enterContext(patch.object(activation, 'verify_install'))
        self.enterContext(patch.object(activation.pwd, 'getpwuid',
                                       side_effect=lambda uid: SimpleNamespace(pw_uid=uid, pw_gid=uid)))
        self.enterContext(patch.object(activation, '_commissioning_directory'))
        self.slice = ServiceParent('approved.slice', '/approved.slice', 1, 2, 3)
        self.enterContext(patch.object(activation, '_authorized_slice', return_value=self.slice))
        self.trace = []

        def start(units, tag, name, slice_name, account, deadline, argv, *, properties):
            self.trace.append(('start', name, account.pw_uid, argv, properties))
            unit = f'workeros-commission-{tag}-{name}.service'
            identity = name, account.pw_uid + 1
            units.append((unit, identity[0]))
            return unit, identity

        def discover(unit, *args, **kwargs):
            return ServiceParent(unit, f'/approved.slice/{unit}', 1, 3, 3), 'guard'

        def create_draft(spec):
            self.trace.append(('draft', spec['service']['parent']))
            return {'managed_setup': {}, 'launch_executor': {}}

        def apply(*args, **kwargs):
            self.trace.append(('apply', kwargs))
            return {'status': 'configured', 'effect': 'recorded', 'local_client_routing': 'verified'}

        self.start = self.enterContext(patch.object(activation, '_start', side_effect=start))
        self.enterContext(patch.object(activation.system, 'discover_guard_parent', side_effect=discover))
        self.place = self.enterContext(patch.object(activation.system, 'verify_parent', return_value='guard'))
        self.ready = self.enterContext(patch.object(activation, '_socket_ready',
                                        side_effect=lambda path, *args: self.trace.append(('ready', Path(path).stem))))
        self.enterContext(patch.object(activation.retirement, 'capture'))
        self.retain = self.enterContext(patch.object(activation.retirement, 'retain'))
        self.draft = self.enterContext(patch.object(activation.managed_drafts, 'draft', side_effect=create_draft))
        self.apply = self.enterContext(patch.object(activation.managed_registration, 'apply', side_effect=apply))
        self.enterContext(patch.object(activation.managed_drafts, 'guard', return_value={}))
        real_stat = os.stat

        def role_lock(path, *args, **kwargs):
            return SimpleNamespace() if path == '/var/lib/workeros' else real_stat(path, *args, **kwargs)

        self.enterContext(patch.object(activation.os, 'stat', side_effect=role_lock))
        self.enterContext(patch.object(activation.os, 'chown'))
        self.enterContext(patch.object(activation.os, 'fchown'))
        self.stop = self.enterContext(patch.object(activation, '_stop', return_value='stop_requested'))

    def test_preview_never_starts_or_applies(self):
        result = activation.activate(self.plan, preview=True)
        self.assertEqual((result['status'], result['effect'], result['guard_parent']),
                         ('preview', 'not_attempted', 'pending_live_manager'))
        self.assertFalse(result['workload_requested'])
        self.start.assert_not_called()
        self.apply.assert_not_called()
        self.retain.assert_not_called()

    def test_one_durable_apply_and_entitled_endpoints_before_caller_admission(self):
        result = activation.activate(self.plan)
        self.assertEqual((result['status'], result['activation']), ('configured', 'listeners_bound'))
        self.assertFalse(result['workload_requested'])
        self.assertEqual([(item[0], item[1]) for item in self.trace if item[0] in ('start', 'ready')],
                         [('start', 'guard'), ('start', 'holder'), ('ready', 'holder'),
                          ('start', 'witness'), ('ready', 'witness'), ('ready', 'guard'),
                          ('start', 'launcher'), ('ready', 'client')])
        self.assertEqual([item[2] for item in self.trace if item[0] == 'start'], [111, 112, 113, 0])
        _, parent = self.trace[1]
        self.assertEqual(parent['control_group'], '/approved.slice/' + result['units'][0])
        self.apply.assert_called_once()
        self.retain.assert_called_once()
        self.assertTrue(self.apply.call_args.kwargs['provision'])
        holder = self.trace[3]
        self.assertTrue(any('commission space/registration/workeros-setup.json:' in prop for prop in holder[4]))

    def test_unavailable_meter_refuses_before_apply(self):
        self.plan['draft']['service']['metered'] = True
        self.place.side_effect = PlacementRefusal('service_parent_memory_controller_unavailable')
        result = activation.activate(self.plan)
        self.assertEqual((result['code'], result['effect'], result['admission']),
                         ('service_parent_memory_controller_unavailable', 'not_attempted', 'not_opened'))
        self.assertEqual(self.start.call_count, 1)
        self.apply.assert_not_called()
        self.stop.assert_called_once()

    def test_rotation_uses_exact_source_pins_in_existing_apply(self):
        source = {'revision': 'r0', 'managed_setup_sha256': '1' * 64,
                  'launch_executor_sha256': '2' * 64, 'launch_client_sha256': '3' * 64}
        self.plan['draft']['rotate_from'] = source
        self.assertEqual(activation.activate(self.plan)['status'], 'configured')
        self.assertEqual(self.draft.call_args.args[0]['rotate_from'], source)

    def test_interrupted_after_apply_preserves_effect_and_admission_refusal(self):
        self.ready.side_effect = KeyboardInterrupt()
        result = activation.activate(self.plan)
        self.assertEqual((result['status'], result['effect'], result['activation'], result['admission']),
                         ('incomplete', 'recorded', 'holder', 'not_opened'))
        self.assertIn('profile-status', result['next_action'])
        self.assertEqual(self.start.call_count, 2)
        self.stop.assert_called_once()


class ActivationPeerTest(TestCase):
    def test_unix_peer_uses_exact_credentials_and_sends_no_request(self):
        with TemporaryDirectory() as directory:
            path = str(Path(directory) / 'endpoint.sock')
            account = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            identity = 'fixture-incarnation', os.getpid()
            deadline = monotonic_ns() + 5_000_000_000
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen(2)
                with patch.object(activation, '_unit', return_value=identity):
                    activation._socket_ready(path, account, 'fixture.service', identity, deadline)
                with listener.accept()[0] as connected:
                    self.assertEqual(connected.recv(1), b'')
                wrong = identity[0], identity[1] + 1
                with patch.object(activation, '_unit', return_value=wrong):
                    with self.assertRaisesRegex(PermissionError, 'peer_mismatch'):
                        activation._socket_ready(path, account, 'fixture.service', wrong, deadline)

    def test_systemd_openfile_path_rejects_delimiter(self):
        self.assertEqual(activation._commissioning_path('/run/a path'), '/run/a path')
        with self.assertRaisesRegex(ValueError, 'directory_invalid'):
            activation._commissioning_path('/run/a:path')

    def test_interrupted_start_retains_unit_name_and_passes_literal_original(self):
        account = SimpleNamespace(pw_uid=112, pw_gid=112)
        deadline = monotonic_ns() + 5_000_000_000
        units = []
        original = '/run/approved $output'
        with patch.object(activation, '_run', side_effect=KeyboardInterrupt) as run:
            with self.assertRaises(KeyboardInterrupt):
                activation._start(units, 'fixture', 'holder', 'approved.slice', account, deadline,
                                  ('serve-holder', '--original-stdout', original))
        self.assertEqual(units, [('workeros-commission-fixture-holder.service', None)])
        argv = run.call_args.args[0]
        self.assertIn('--expand-environment=no', argv)
        self.assertEqual(argv[-2:], ['--original-stdout', original])
