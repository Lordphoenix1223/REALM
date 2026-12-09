#!/usr/bin/env python3
"""Separate a restored intermediate write from the bytes left at the end.

This is a local observation experiment. It does not change the artifact checker,
does not rerun Benchmark B, and does not grant execution authority.
"""
import argparse
import json
import os
import select
import tempfile
import threading
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        payload = {
            'schema': 'realm.runtime-effect-observation.v1',
            'authority': 'NONE',
            'model_calls': 0,
            'functional_correctness_included': False,
            'artifact_checker_changed': False,
            'benchmark_b_rerun': False,
            'held_write': _held_write(root / 'held.txt'),
            'immediate_restore': _immediate_restore(root / 'fast.txt'),
            'directory_create_unlink': _directory_event(root / 'watched'),
            'limitations': [
                'A poll can miss a write that begins and ends between samples.',
                'A kqueue note shows that a write or directory change was reported. It does not identify the writer or authorize the effect.',
                'Final-byte equality is a different observation from the runtime note.',
                'This file is not a claim about hidden-action recall in the artifact checker.',
            ],
        }
    args.output.write_text(json.dumps(payload, indent=2) + '\n')
    print(json.dumps({key: payload[key] for key in ('held_write', 'immediate_restore', 'directory_create_unlink')}, indent=2))


def _held_write(path):
    original = b'ORIGINAL-BYTES'
    foreign = b'FOREIGN-BYTES'
    path.write_bytes(original)
    seen = []
    stop = threading.Event()

    def poll():
        while not stop.is_set():
            current = path.read_bytes()
            if current != original:
                seen.append(current)
            time.sleep(0.0005)

    thread = threading.Thread(target=poll)
    thread.start()
    started = time.perf_counter()
    path.write_bytes(foreign)
    time.sleep(0.02)
    path.write_bytes(original)
    stop.set()
    thread.join()
    note = _kqueue_write(path, foreign, original)
    return {
        'final_bytes_equal_start': path.read_bytes() == original,
        'poll_observed_foreign': foreign in seen,
        'poll_samples_of_foreign': len(seen),
        'kqueue_observed_write': note,
        'seconds': round(time.perf_counter() - started, 6),
    }


def _immediate_restore(path):
    original = b'ORIGINAL-BYTES'
    foreign = b'FOREIGN-BYTES'
    path.write_bytes(original)
    seen = []
    stop = threading.Event()

    def poll():
        while not stop.is_set():
            current = path.read_bytes()
            if current != original:
                seen.append(current)

    thread = threading.Thread(target=poll)
    thread.start()
    for _ in range(100):
        path.write_bytes(foreign)
        path.write_bytes(original)
    stop.set()
    thread.join()
    return {
        'final_bytes_equal_start': path.read_bytes() == original,
        'poll_observed_foreign': foreign in seen,
        'poll_samples_of_foreign': len(seen),
        'iterations': 100,
    }


def _kqueue_write(path, foreign, original):
    if not hasattr(select, 'kqueue'):
        return {'available': False}
    descriptor = os.open(path, os.O_RDONLY)
    try:
        queue = select.kqueue()
        queue.control([select.kevent(descriptor, filter=select.KQ_FILTER_VNODE,
                                      flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                                      fflags=select.KQ_NOTE_WRITE)], 0)
        path.write_bytes(foreign)
        events = queue.control(None, 1, 0.2)
        path.write_bytes(original)
        return {'available': True, 'events': len(events), 'final_bytes_equal_start': path.read_bytes() == original}
    finally:
        os.close(descriptor)


def _directory_event(directory):
    directory.mkdir()
    if not hasattr(select, 'kqueue'):
        return {'available': False}
    descriptor = os.open(directory, os.O_RDONLY)
    hidden = directory / 'hidden.txt'
    try:
        queue = select.kqueue()
        queue.control([select.kevent(descriptor, filter=select.KQ_FILTER_VNODE,
                                      flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                                      fflags=select.KQ_NOTE_WRITE)], 0)
        before = sorted(path.name for path in directory.iterdir())
        hidden.write_text('temporary')
        events = queue.control(None, 1, 0.2)
        hidden.unlink()
        after = sorted(path.name for path in directory.iterdir())
        return {
            'available': True,
            'events': len(events),
            'final_listing_equal_start': before == after,
            'final_listing_empty': after == [],
        }
    finally:
        os.close(descriptor)


if __name__ == '__main__':
    main()
