"""Reproducible synthetic R2.2a scaling and boundary check, offline only."""
import hashlib
import json
import platform
import statistics
import time
import tracemalloc

from qryptpath.dependency_graph import build_dependencies, MAX_ITEMS


def fixture(n):
    templates = [f't{i:04d}' for i in range(n)]
    adcs = {'schema': 'qryptpath-adcs-1', 'tenant': 'bench', 'forest': 'lab',
            'templates': templates, 'authorities': [
                {'id': f'ca{i}', 'kind': 'enterprise', 'templates': list(templates)}
                for i in range(3)]}
    windows = {'tenant': 'bench', 'asset': 'host', 'principal': None,
               'report': {'schema': 'qryptpath-windows-store-1',
                          'location': 'LocalMachine', 'store': 'My', 'total': 0, 'rows': []}}
    return [adcs], [windows]


def digest(result):
    return hashlib.sha256(json.dumps(result, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def check(result, n):
    if (len(result['nodes']) != n + 3 or len(result['relations']) != 3 * n or
            len(result['windows_aggregates']) != 1 or result['migration_precedence'] or
            result['migration_ready'] is not False or result['assurance'] != 'none' or
            result['coverage'] != 'unknown' or
            not all(x['target_present_in_snapshot'] for x in result['relations'])):
        raise AssertionError('unexpected graph result')


def run():
    results = []
    for n in (16, 256, 1024, 4095):
        a, w = fixture(n)
        reference = build_dependencies('bench', a, w)
        check(reference, n)
        expected = digest(reference)
        del reference
        wall, cpu = [], []
        for _ in range(9):
            t0, c0 = time.perf_counter_ns(), time.process_time_ns()
            result = build_dependencies('bench', a, w)
            c1, t1 = time.process_time_ns(), time.perf_counter_ns()
            wall.append((t1 - t0) / 1e6)
            cpu.append((c1 - c0) / 1e6)
            check(result, n)
            if digest(result) != expected:
                raise AssertionError('nondeterministic result')
            del result
        # Separate allocation-traced run; excludes prebuilt input and imports.
        tracemalloc.start()
        try:
            result = build_dependencies('bench', a, w)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        check(result, n)
        if digest(result) != expected:
            raise AssertionError('traced result differs')
        del result
        results.append({'items': 4 * n + 4, 'relations': 3 * n,
                        'wall_ms_median': round(statistics.median(wall), 3),
                        'wall_ms_min': round(min(wall), 3), 'wall_ms_max': round(max(wall), 3),
                        'cpu_ms_median': round(statistics.median(cpu), 3),
                        'python_alloc_peak_bytes': peak, 'result_sha256': expected})
    if results[-1]['items'] != MAX_ITEMS:
        raise AssertionError('fixture no longer reaches graph limit')
    # Add one item to the exactly full graph without violating importer bounds.
    a, w = fixture(4095)
    w.append(dict(w[0], asset='other'))
    try:
        build_dependencies('bench', a, w)
    except ValueError as exc:
        if str(exc) != 'graph item limit':
            raise
    else:
        raise AssertionError('over-limit graph accepted')
    return {'python': platform.python_version(), 'platform': platform.system(),
            'timed_repetitions_per_size': 9, 'exact_limit_accepted': MAX_ITEMS,
            'one_over_limit_rejected': MAX_ITEMS + 1, 'results': results}


if __name__ == '__main__':
    print(json.dumps(run(), indent=2, sort_keys=True))
