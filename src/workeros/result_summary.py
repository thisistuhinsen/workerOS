"""Project a count over the authorized part of a finite historical result set."""

from .managed_launch import _digest, _unsigned
from .recording import _name
from .result_export import RESULT_VERSION


def scoped_activity(result):
    """Label only the evidence in an authorized, exact-request response."""
    phase = result.get('phase_observation')
    if phase is not None:
        return {'state': 'active' if phase['populated'] else 'settling', 'basis': 'guard_cgroup_sample',
                'clock_id': phase['clock_id'], 'observed_ns': phase['observed_ns']}
    if result.get('code') == 'independent_service_result_verified':
        return {'state': 'completed', 'basis': 'independent_result'}
    if result.get('code') == 'service_terminal_reported':
        life = result['provider_report']['service']['lifecycle']
        failed = (life['terminal_disposition'], life['terminal_status']) != ('exited', 0)
        return {'state': 'failed' if failed else 'unknown', 'basis': 'guard_terminal'}
    state = result['status'] if result['status'] in ('refused', 'not_started') else 'unknown'
    return {'state': state, 'basis': 'managed_result'}


def summarize_activity_samples(phases, requested):
    """Count exact guard samples without treating serial reads as a live snapshot."""
    summary = {'version': RESULT_VERSION, 'basis': 'authenticated_guard_samples', 'liveness': 'unavailable'}
    counts = {'active': None, 'settling': None, 'refused': None}
    coverage = {'requested': requested, 'sampled': 0}
    if (not phases or len({phase['clock_id'] for phase in phases}) != 1
            or len({phase['invocation_key'] for phase in phases}) != len(phases)):
        return {**summary, 'status': 'unavailable', 'counts': counts, 'coverage': coverage}
    ticks = [phase['observed_ns'] for phase in phases]
    coverage.update(sampled=len(phases), clock_id=phases[0]['clock_id'], first_ns=min(ticks), last_ns=max(ticks))
    active = sum(phase['populated'] for phase in phases)
    counts.update(active=active, settling=len(phases) - active)
    status = 'sampled' if len(phases) == requested else 'partial'
    return {**summary, 'status': status, 'counts': counts, 'coverage': coverage}


def _archived_proof(result):
    invocation = result['invocation_key']
    if (result['status'], result['effect'], result['code'], result.get('cleanup')) == (
            'terminal', 'dispatched', 'independent_service_result_verified', 'verified'):
        observer = result['observer_result']
        return (invocation, result['receipt_sha256'], observer['receipt_sha256'], observer['effect_sha256'])
    if (result['status'], result['effect'], result['code']) == ('unknown', 'unknown', 'service_terminal_reported'):
        report = result['provider_report']
        return invocation, report['receipt_sha256']
    return None


def archived_terminal_sample(result):
    """Return the observed terminal tick from one verified archived lifecycle."""
    try:
        service = result['service'] if result['code'] == 'independent_service_result_verified' else (
            result['provider_report']['service'])
        lifecycle = service['lifecycle']
        clock, tick = lifecycle['clock_id'], lifecycle['terminal_ns']
        _name(clock)
        _unsigned(tick)
        return clock, tick
    except (KeyError, TypeError, ValueError):
        return None


def summarize_archived_results(results, *, profile, revision, workflow, role, scope_sha256, requested_count=None):
    """Count available historical evidence for one pinned selection.

    The caller supplies only historical responses already authorized and
    verified by the stock archive reader. Caller-owned report copies are not
    that source. This projection does not enumerate storage, establish that
    the input covers the whole selection, or report current activity.
    """
    for name in (profile, revision, workflow, role):
        _name(name)
    _digest(scope_sha256)
    summary = {'version': RESULT_VERSION, 'basis': 'verified_archived_requests', 'liveness': 'unavailable'}
    counts = dict.fromkeys(('active', 'settling', 'completed', 'refused', 'failed', 'unknown'))
    unavailable = {**summary, 'status': 'unavailable', 'code': 'verified_archive_unavailable',
                   'verified_count': None, 'counts': counts}
    if results is None:
        return unavailable

    requests = {}
    invocation_requests = {}
    for result in results:
        if type(result) is not dict:
            continue
        selected = result.get('selection')
        history = result.get('history')
        if (type(selected) is not dict or type(history) is not dict
                or (selected.get('workflow'), selected.get('role'), selected.get('scope_sha256'))
                != (workflow, role, scope_sha256)
                or (history.get('status'), history.get('profile'), history.get('revision'))
                != ('recorded', profile, revision)):
            continue
        try:
            request_id = result['request_id']
            proof = _archived_proof(result)
            if proof is None:
                continue
            state = scoped_activity(result)['state']
            if state not in ('completed', 'failed', 'unknown'):
                return unavailable
            _digest(request_id)
            for digest in proof:
                _digest(digest)
        except (KeyError, TypeError, ValueError):
            return unavailable
        invocation_key = proof[0]
        row = proof, state, archived_terminal_sample(result)
        if (requests.setdefault(request_id, row) != row
                or invocation_requests.setdefault(invocation_key, request_id) != request_id):
            # Conflicting correlations in the selected archive do not
            # establish a count. Never choose one receipt by arrival order.
            return unavailable
    if not requests:
        return unavailable
    counts = {**counts, 'completed': 0, 'failed': 0, 'unknown': 0}
    for _, state, _ in requests.values():
        counts[state] += 1
    if requested_count is not None and len(requests) < requested_count:
        coverage = {'requested': requested_count, 'counted': len(requests)}
        samples = [sample for _, _, sample in requests.values()]
        if all(sample is not None for sample in samples) and len({sample[0] for sample in samples}) == 1:
            ticks = [sample[1] for sample in samples]
            coverage['terminal_observations'] = {'clock_id': samples[0][0], 'first_ns': min(ticks),
                                                 'last_ns': max(ticks)}
        return {**summary, 'status': 'partial', 'code': 'verified_archive_partial',
                'verified_count': counts['completed'], 'counts': counts, 'coverage': coverage}
    return {**summary, 'status': 'reported', 'code': 'verified_archive_count',
            'verified_count': counts['completed'], 'counts': counts}
