"""Check the console platform before importing the Linux controller."""

from importlib import import_module
import sys


def _run(module):
    if sys.platform != 'linux':
        print('WorkerOS requires Linux. On Windows, install and run it inside Ubuntu WSL2.',
              file=sys.stderr)
        return 2
    return import_module(f'workeros.{module}').main()


def main():
    return _run('cli')


def config():
    return _run('configuration_cli')


def demo():
    return _run('quickstart')


def managed():
    return _run('managed_cli')


def owner_access():
    return _run('owner_access')


def roles():
    return _run('roles_cli')
