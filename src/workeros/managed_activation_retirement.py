"""Reconcile exact pathnames left by a commissioned listener after host retirement."""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict
import os
from pathlib import Path
import socket
import stat
from tempfile import NamedTemporaryFile
from time import monotonic_ns

from . import managed_cli, managed_system_bus as system, roles_cli
from .managed_bootstrap import setup_clock_id
from .managed_service_parent import _DIR, _directory_for, _identity, ServiceParent

_SEAL = 'activation.json'


@contextmanager
def _socket_directory(path, uid):
    target = Path(path)
    with ExitStack() as held:
        directory = os.open('/', _DIR)
        held.callback(os.close, directory)
        ancestors = target.parts[1:-1]
        for index, part in enumerate(ancestors):
            directory = os.open(part, _DIR, dir_fd=directory)
            held.callback(os.close, directory)
            info = os.fstat(directory)
            sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX and index + 1 < len(ancestors)
            if info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not sticky):
                raise PermissionError('guarded_activation_endpoint_directory_untrusted')
        if info.st_uid != uid:
            raise PermissionError('guarded_activation_endpoint_directory_untrusted')
        yield directory, target.name


def _inode(info):
    return [info.st_dev, info.st_ino, info.st_uid]


def _unit_scope(unit, invocation, scope, deadline):
    group = scope.control_group + '/' + unit
    with system._system_bus() as bus:
        owner = bus.manager(deadline)
        path = bus.unit(owner, unit, deadline)
        if (bus.property(owner, path, system._UNIT, b'Id', b's', deadline) != unit.encode()
                or bus.property(owner, path, system._UNIT, b'InvocationID', b'ay', deadline) != invocation
                or bus.property(owner, path, system._WORKER, b'ControlGroup', b's', deadline) != group.encode()):
            raise PermissionError('guarded_activation_endpoint_incarnation_changed')
        with scope.directory(), _directory_for(group[1:].split('/')) as directory:
            identity = _identity(directory)
        return ServiceParent(unit, group, identity.device, identity.inode, identity.mount_id)


def capture(path, observed, unit, invocation, scope, deadline):
    leaf = _unit_scope(unit, invocation, scope, deadline)
    with _socket_directory(path, observed[2]) as (directory, name):
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or _inode(info) != observed:
            raise PermissionError('guarded_activation_endpoint_incarnation_changed')
        return {'path': path, 'socket': observed, 'directory': _inode(os.fstat(directory)),
                'unit': asdict(leaf), 'invocation': invocation}


def retain(directory, *, plan, status, scope, endpoints):
    from .managed_registration import _fingerprint

    value = {'version': 1, 'clock': setup_clock_id(), 'plan': _fingerprint(plan),
             'pins': status['managed_registration_pins'], 'scope': asdict(scope), 'endpoints': endpoints}
    with NamedTemporaryFile(dir=directory, prefix='activation.', delete=True) as stream:
        stream.write(roles_cli._canonical(value))
        stream.flush()
        os.fsync(stream.fileno())
        parent = os.open(directory, _DIR)
        try:
            os.link(stream.name, _SEAL, dst_dir_fd=parent, follow_symlinks=False)
            os.fsync(parent)
        finally:
            os.close(parent)


def read(directory):
    from .managed_provider import _read_registration

    try:
        fd = os.open(Path(directory) / _SEAL, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError as exc:
        raise roles_cli.Refusal('guarded_activation_retirement_record_unavailable') from exc
    try:
        try:
            return _read_registration(fd)
        except ValueError as exc:
            raise roles_cli.Refusal('guarded_activation_retirement_record_untrusted') from exc
    finally:
        os.close(fd)


def _unit_gone(scope, record):
    unit = ServiceParent(**record['unit'])
    if (unit.control_group != scope.control_group + '/' + unit.unit
            or (unit.device, unit.mount_id) != (scope.device, scope.mount_id)
            or _inode(os.stat('/proc/self/ns/cgroup')) != _inode(os.stat('/proc/1/ns/cgroup'))):
        return False
    deadline = monotonic_ns() + int(managed_cli._TIMEOUT * 1_000_000_000)
    with system._system_bus() as bus:
        owner = bus.manager(deadline)
        if bus.unit(owner, unit.unit, deadline, allow_missing=True) is not None:
            return False
    with scope.directory() as parent:
        try:
            os.stat(unit.unit, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return True
    return False


def _no_listener(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(managed_cli._TIMEOUT)
        try:
            peer.connect(path)
        except ConnectionRefusedError:
            return True
    return False


def _exact_socket(directory, name, expected):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    return stat.S_ISSOCK(info.st_mode) and _inode(info) == expected


def reconcile(scope, endpoints, *, preview=False):
    """Remove only exact recorded, orphaned sockets in still-protected directories."""
    if not all(_unit_gone(scope, record) for record in endpoints):
        raise roles_cli.Refusal('guarded_activation_endpoint_retirement_unconfirmed')
    stale = []
    retained = 0
    with ExitStack() as held:
        for record in endpoints:
            path, expected = record['path'], record['socket']
            directory, name = held.enter_context(_socket_directory(path, expected[2]))
            if _inode(os.fstat(directory)) != record['directory']:
                raise roles_cli.Refusal('guarded_activation_endpoint_directory_changed')
            try:
                matches = _exact_socket(directory, name, expected)
            except FileNotFoundError:
                continue
            if not matches:
                raise roles_cli.Refusal('guarded_activation_endpoint_identity_changed')
            if not _no_listener(path):
                raise roles_cli.Refusal('guarded_activation_endpoint_still_listening')
            if expected[2] == managed_cli._TRUSTED_UID:
                stale.append((record, directory, name))
            else:
                # An appointed owner can still replace the name in its own
                # directory. This command cannot atomically compare-and-unlink.
                retained += 1
        if preview:
            return 0, retained
        removed = 0
        for record, directory, name in stale:
            # Recheck across the manager and pinned pathname immediately before
            # unlink. The pinned directory admits only trusted admin writes.
            if (not _unit_gone(scope, record) or not _no_listener(record['path'])
                    or not _exact_socket(directory, name, record['socket'])):
                raise roles_cli.Refusal('guarded_activation_endpoint_retirement_unconfirmed', uncertain=bool(removed))
            os.unlink(name, dir_fd=directory)
            removed += 1
    return removed, retained
