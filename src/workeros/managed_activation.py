"""Finite commissioning of existing guarded endpoints by the host administrator."""

from contextlib import ExitStack
from dataclasses import asdict
import fcntl
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
from tempfile import mkdtemp
from time import monotonic_ns, sleep
from uuid import uuid4

from . import managed_cli, managed_drafts, managed_registration, managed_system_bus as system, roles_cli
from . import managed_activation_retirement as retirement
from .managed_bootstrap import setup_clock_id
from .managed_executor import OwnedRuntimePlatformRefusal, _require_owned_bwrap_platform
from .managed_guard_server import _commissioning_path
from .managed_service_parent import _DIR, _directory_for, _identity, PlacementRefusal, ServiceParent
from .managed_service_scope import ServiceBundle, _path
from .recording import RecordError
from .verify_install import VerificationError, verify_install

_SYSTEMD_RUN = '/usr/bin/systemd-run'
_SYSTEMCTL = '/usr/bin/systemctl'
_SLICE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,232}\.slice\Z')
_ENDPOINT = 'from workeros.managed_activation import serve_endpoint; raise SystemExit(serve_endpoint())'
_SECONDS = 1_000_000_000
_CREDENTIALS = struct.Struct('3i')


def serve_endpoint():
    # Systemd signals only the owned main process first. Python then unwinds
    # the listener context, which can remove the exact inode it bound.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        return managed_cli.main()
    except KeyboardInterrupt:
        return 0


def _remaining(deadline):
    seconds = (deadline - monotonic_ns()) / _SECONDS
    if seconds <= 0:
        raise TimeoutError('guarded_activation_deadline_exhausted')
    return seconds


def _until(check, deadline):
    while True:
        seconds = _remaining(deadline)
        if value := check():
            return value
        sleep(min(0.05, seconds))


def _run(command, deadline):
    subprocess.run(command, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=min(managed_cli._TIMEOUT, _remaining(deadline)))


def _unit(unit, deadline):
    """Read identity from the same authenticated system manager as the guard."""
    try:
        with system._system_bus() as bus:
            owner = bus.manager(deadline)
            path = bus.unit(owner, unit, deadline)
            if bus.property(owner, path, system._UNIT, b'Id', b's', deadline) != unit.encode():
                return None
            invocation = bus.property(owner, path, system._UNIT, b'InvocationID', b'ay', deadline)
            pid = bus.property(owner, path, system._WORKER, b'MainPID', b'u', deadline)
            if invocation != '0' * 32 and pid > 0:
                return invocation, pid
    except OSError:
        return None


def _stop(units):
    """Request stop only on observed incarnations. The manager bounds every unit."""
    deadline = monotonic_ns() + 5 * _SECONDS
    unconfirmed = False
    for name, invocation in reversed(units):
        try:
            current = _unit(name, deadline)
            if invocation is not None and current is not None and current[0] == invocation:
                _run([_SYSTEMCTL, 'stop', '--', name], deadline)
            else:
                unconfirmed = True
        except (OSError, subprocess.SubprocessError):
            unconfirmed = True
    return 'unconfirmed' if unconfirmed else 'stop_requested' if units else 'not_needed'


def _start(units, tag, name, slice_name, account, deadline, command, *, properties=()):
    unit = f'workeros-commission-{tag}-{name}.service'
    seconds = int(_remaining(deadline)) + 1
    options = (f'Slice={slice_name}', 'Restart=no', 'TimeoutStopSec=5s',
               'KillSignal=SIGINT', 'KillMode=mixed',
               f'RuntimeMaxSec={seconds}s', *properties)
    cut = min(deadline, monotonic_ns() + 5 * _SECONDS)
    # Keep the finite unit's name even if submission is interrupted or its reply is lost.
    units.append((unit, None))
    _run([_SYSTEMD_RUN, '--quiet', '--collect', '--expand-environment=no',
          f'--unit={unit}', f'--uid={account.pw_uid}', f'--gid={account.pw_gid}',
          *(f'--property={option}' for option in options),
          '--', sys.executable, '-I', '-c', _ENDPOINT, *command], cut)
    observed = _until(lambda: _unit(unit, cut), cut)
    units[-1] = unit, observed[0]
    return unit, observed


def _authorized_slice(name, deadline):
    cut = min(deadline, monotonic_ns() + 5 * _SECONDS)
    try:
        with system._system_bus() as bus:
            owner = bus.manager(cut)
            path = bus.unit(owner, name, cut)
            group = bus.property(owner, path, system._SLICE, b'ControlGroup', b's', cut).decode('ascii')
            stub = ServiceParent(name, group, 0, 1, 1)
            with _directory_for(stub.control_group[1:].split('/')) as fd:
                identity = _identity(fd)
            scope = ServiceParent(name, group, identity.device, identity.inode, identity.mount_id)
            bus.check_parent(owner, scope, cut)
            return scope
    except (OSError, ValueError) as exc:
        raise PlacementRefusal('guarded_activation_entitled_slice_unavailable') from exc


def _socket_ready(path, account, unit, expected, deadline):
    cut = min(deadline, monotonic_ns() + 5 * _SECONDS)

    def check():
        try:
            info = os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != account.pw_uid:
            raise PermissionError('guarded_activation_endpoint_untrusted')
        if _unit(unit, cut) != expected:
            raise PermissionError('guarded_activation_endpoint_incarnation_changed')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(_remaining(cut))
            try:
                peer.connect(path)
            except ConnectionRefusedError:
                return False
            creds = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
            if _CREDENTIALS.unpack(creds) != (expected[1], account.pw_uid, account.pw_gid):
                raise PermissionError('guarded_activation_endpoint_peer_mismatch')
        # Connecting sends no protocol bytes, creates no ticket and reserves no run.
        if _unit(unit, cut) != expected:
            raise PermissionError('guarded_activation_endpoint_incarnation_changed')
        return [info.st_dev, info.st_ino, info.st_uid]

    return _until(check, cut)


def _open_file(directory, name):
    # The planned directory allows spaces, while rejecting systemd delimiters/specifiers.
    return f'OpenFile={directory}/workeros-{name}.json:workeros-{name}:read-only'


def _write_registration(directory, name, value, gid):
    file = Path(directory) / f'workeros-{name}.json'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(file, flags, 0o640), 'wb') as output:
        os.fchown(output.fileno(), -1, gid)
        os.fchmod(output.fileno(), 0o640)
        output.write(roles_cli._canonical(value))


def _commissioning_directory(path, gid, held, *, previous=False):
    _commissioning_path(path)
    fd = os.open('/', _DIR)
    held.callback(os.close, fd)
    for part in path[1:].split('/'):
        fd = os.open(part, _DIR, dir_fd=fd)
        held.callback(os.close, fd)
        managed_cli._safe_directory(fd)
    end = os.fstat(fd)
    if end.st_gid != gid or stat.S_IMODE(end.st_mode) != 0o750:
        raise roles_cli.Refusal('guarded_activation_directory_untrusted')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise roles_cli.Refusal('guarded_activation_busy') from exc
    if not previous and os.path.lexists(Path(path) / 'registration'):
        raise roles_cli.Refusal('guarded_activation_registration_already_present')


def _account(uid):
    if type(uid) is not int or uid <= 0:
        raise roles_cli.Refusal('guarded_activation_principal_invalid')
    try:
        return pwd.getpwuid(uid)
    except KeyError as exc:
        raise roles_cli.Refusal('guarded_activation_principal_unavailable') from exc


def _validate(plan):
    roles_cli._fields(plan, ('version', 'draft', 'commissioning_directory', 'guard_journal', 'slice', 'originals'))
    if type(plan['version']) is not int or plan['version'] != 1:
        raise roles_cli.Refusal('guarded_activation_version_invalid')
    spec, slice_name = plan['draft'], plan['slice']
    managed_drafts.check_fields(spec)
    if (type(slice_name) is not str or _SLICE.fullmatch(slice_name) is None
            or slice_name in ('system.slice', 'user.slice', 'machine.slice')
            or 'parent' in spec['service'] or 'holder' not in spec):
        raise roles_cli.Refusal('guarded_activation_plan_invalid')
    service = ServiceBundle(**spec['service'])
    originals = plan['originals']
    if type(originals) is not dict or originals.keys() != service.streams.keys():
        raise roles_cli.Refusal('guarded_activation_originals_mismatch')
    for path in originals.values():
        if (type(path) is not str or not path.startswith('/') or Path(path).as_posix() != path
                or '\x00' in path or any(part in ('', '.', '..') for part in path[1:].split('/'))):
            raise roles_cli.Refusal('guarded_activation_original_path_invalid')
    _path(plan['guard_journal'])
    deadline = spec['expires_ns']
    if type(deadline) is not int or deadline <= monotonic_ns():
        raise roles_cli.Refusal('guarded_activation_deadline_invalid')
    try:
        verify_install(spec['wheel_path'], spec['wheel_sha256'])
        _require_owned_bwrap_platform()
    except VerificationError as exc:
        raise roles_cli.Refusal('installed_package_unverified') from exc
    except OwnedRuntimePlatformRefusal as exc:
        raise roles_cli.Refusal(str(exc)) from exc
    roles_cli._name(spec['workflow'])
    guard = _account(spec['authority_uid'])
    holder = _account(spec['holder']['uid'])
    observer = spec.get('result_observer')
    accounts = {'guard': guard, 'holder': holder, 'launcher': pwd.getpwuid(0)}
    endpoints = [spec['authority_socket'], spec['holder']['socket'], spec['client_socket']]
    if observer is not None:
        if observer.get('handoff') is not True or 'stdout' not in originals:
            raise roles_cli.Refusal('guarded_activation_observer_unsupported')
        accounts['witness'] = _account(observer['uid'])
        endpoints.append(observer['socket'])
    if len(set(endpoints)) != len(endpoints) or any(os.path.lexists(_path(path)) for path in endpoints):
        raise roles_cli.Refusal('guarded_activation_endpoint_in_use')
    return spec, service, originals, accounts


def reconcile(plan, *, preview=False):
    """Reconcile an exact earlier activation after its entire scope is gone."""
    managed_registration._require_administrator()
    _fields = roles_cli._fields
    _fields(plan, ('version', 'draft', 'commissioning_directory', 'guard_journal', 'slice', 'originals'))
    spec = plan['draft']
    profile, revision = roles_cli._name(spec['profile']), roles_cli._name(spec['revision'])
    directory = plan['commissioning_directory']
    with ExitStack() as held:
        _commissioning_directory(directory, _account(spec['authority_uid']).pw_gid, held, previous=True)
        seal = retirement.read(directory)
        _fields(seal, ('version', 'clock', 'plan', 'pins', 'scope', 'endpoints'))
        with roles_cli._store(create=False) as store:
            prior = roles_cli._commission_status_store(store, profile, revision)
        if (type(seal['version']) is not int or seal['version'] != 1 or seal['clock'] != setup_clock_id()
                or seal['plan'] != managed_registration._fingerprint(plan)
                or not isinstance(seal['endpoints'], list) or len(seal['endpoints']) not in (3, 4)
                or seal['pins'] != prior.get('managed_registration_pins')):
            raise roles_cli.Refusal('guarded_activation_retirement_binding_unverified')
        removed, retained = retirement.reconcile(ServiceParent(**seal['scope']), seal['endpoints'], preview=preview)
    return {'status': 'preview' if preview else 'reconciled', 'effect': 'removed' if removed else 'not_attempted',
            'profile': profile, 'revision': revision, 'profile_status': prior['status'],
            'activation': 'endpoint_retirement_verified',
            'removed_sockets': removed, 'retained_owner_sockets': retained, 'workload_requested': False,
            'next_action': ('Use the same request ID and explicit old revision for archived history. '
                            'For new launch authority, apply an approved revision using protected rotation '
                            'and fresh endpoint paths for any retained owner sockets.')}


def activate(plan, *, preview=False):
    """Apply an approved draft against its live parent and open its finite endpoints."""
    managed_registration._require_administrator()
    spec, service, originals, accounts = _validate(plan)
    deadline, workflow = spec['expires_ns'], spec['workflow']
    slice_name, directory = plan['slice'], plan['commissioning_directory']
    guard, holder = accounts['guard'], accounts['holder']
    observer = spec.get('result_observer')
    units = []
    status = {}
    phase = 'guard_parent'
    with ExitStack() as held:
        _commissioning_directory(directory, guard.pw_gid, held)
        if preview:
            return {'status': 'preview', 'effect': 'not_attempted', 'activation': 'inputs_checked',
                    'workload_requested': False, 'guard_parent': 'pending_live_manager',
                    'plan_sha256': managed_registration._fingerprint(plan),
                    'next_action': 'Apply this approved plan as the host administrator without --preview.'}
        try:
            supplied = _authorized_slice(slice_name, deadline)
            tag = uuid4().hex
            guard_unit = f'workeros-commission-{tag}-guard.service'
            _, guard_identity = _start(
                units, tag, 'guard', slice_name, guard, deadline,
                ('serve-guard', '--commissioned', '--commissioning-unit', guard_unit,
                 '--commissioning-directory', directory, '--commissioning-deadline-ns', str(deadline),
                 '--reuse-until-ns', str(deadline)),
                properties=('Type=simple', 'Delegate=cpu memory' if service.metered else 'Delegate=yes',
                            'DelegateSubgroup=anchor', 'AmbientCapabilities=CAP_SETUID CAP_SETGID',
                            'CapabilityBoundingSet=CAP_SETUID CAP_SETGID'))
            invocation, pid = guard_identity
            cut = min(deadline, monotonic_ns() + 5 * _SECONDS)
            principal = {'guard_uid': guard.pw_uid, 'guard_pid': pid}
            parent, current = system.discover_guard_parent(guard_unit, cut, **principal)
            if (current != invocation or parent.control_group.rsplit('/', 1)[0] != supplied.control_group
                    or _authorized_slice(slice_name, deadline) != supplied
                    or system.verify_parent(parent, cut, metered=service.metered, **principal) != invocation):
                raise PlacementRefusal('guarded_activation_parent_changed')

            phase = 'apply'
            bundle = managed_drafts.draft({**spec, 'service': {**spec['service'], 'parent': asdict(parent)}})
            raw = roles_cli._canonical(bundle)
            status = managed_registration.apply(raw, input_sha256=managed_registration._fingerprint(bundle),
                                                provision=True)
            if status['status'] != 'configured' or status.get('local_client_routing') != 'verified':
                raise roles_cli.Refusal(status.get('code', 'guarded_activation_apply_unconfirmed'))

            phase = 'registration'
            config = managed_drafts.guard(bundle, status, workflow, journal=plan['guard_journal'],
                                          lock=os.stat('/var/lib/workeros', follow_symlinks=False))
            pending = mkdtemp(prefix='pending.', dir=directory)
            os.chown(pending, -1, guard.pw_gid)
            os.chmod(pending, 0o750)
            for name, document in (('guard', config), ('setup', bundle['managed_setup']),
                                   ('executor', bundle['launch_executor'])):
                _write_registration(pending, name, document, guard.pw_gid)
            registration = Path(directory) / 'registration'
            os.rename(pending, registration)
            bindings = tuple(_open_file(registration, name) for name in ('setup', 'executor'))
            dependency = (f'BindsTo={guard_unit}', f'After={guard_unit}')
            reusable = ('--commissioned', workflow, '--reuse-until-ns', str(deadline))
            endpoints = []

            def ready(path, principal, name, pin):
                observed = _socket_ready(path, principal, name, pin, deadline)
                cut = min(deadline, monotonic_ns() + 5 * _SECONDS)
                endpoints.append(retirement.capture(path, observed, name, pin[0], supplied, cut))

            phase = 'holder'
            streams = tuple(value for slot, path in originals.items() for value in (f'--original-{slot}', path))
            unit, identity = _start(units, tag, 'holder', slice_name, holder, deadline,
                                    ('serve-holder', *reusable, *streams), properties=(*bindings, *dependency))
            ready(spec['holder']['socket'], holder, unit, identity)
            if observer is not None:
                phase = 'observer'
                witness = accounts['witness']
                unit, identity = _start(
                    units, tag, 'witness', slice_name, witness, deadline,
                    ('serve-witness', *reusable, '--observed-output', originals['stdout']),
                    properties=(*bindings, *dependency))
                ready(observer['socket'], witness, unit, identity)
            phase = 'guard_listener'
            ready(spec['authority_socket'], guard, guard_unit, guard_identity)
            phase = 'caller_listener'
            caller = accounts['launcher']
            unit, identity = _start(units, tag, 'launcher', slice_name, caller, deadline,
                                    ('serve-launch', *reusable), properties=dependency)
            ready(spec['client_socket'], caller, unit, identity)
            retirement.retain(directory, plan=plan, status=status, scope=supplied, endpoints=endpoints)
        except (OSError, ValueError, RecordError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
            code = str(exc) if isinstance(exc, (roles_cli.Refusal, PlacementRefusal)) else (
                f'guarded_activation_{phase}_unconfirmed')
            return {**status, 'status': 'incomplete', 'code': code, 'activation': phase,
                    'effect': status.get('effect', 'unknown' if phase == 'apply' else 'not_attempted'),
                    'profile': spec['profile'], 'revision': spec['revision'],
                    'admission': 'unconfirmed' if phase == 'caller_listener' else 'not_opened',
                    'endpoint_cleanup': _stop(units), 'workload_requested': False,
                    'units': [unit for unit, _ in units],
                    'next_action': ('Check profile-status --registered-managed for this profile and revision. '
                                    'Reconcile the finite endpoint units before applying again.')}
    return {**status, 'activation': 'listeners_bound', 'workload_requested': False,
            'guard_invocation_id': invocation, 'expires_ns': deadline,
            'units': [unit for unit, _ in units],
            'next_action': ('The enrolled caller can use managed run-approved with this workflow and a fresh ID. '
                            'Use managed launch-status with the same ID to reconcile an unconfirmed reply.')}
