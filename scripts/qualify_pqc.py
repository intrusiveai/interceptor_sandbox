#!/usr/bin/env python3
"""Run the PQC reference targets end to end using a local CLI and Docker.

Accepts an extracted release CLI or a development CLI (run from the checkout).
Each target is built, sealed, wrapped and run without a model, and the client
compares what Interceptor observed with what that target is known to do.
Evidence stays in --output. Only isolated test state/images are cleaned up.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import uuid

EXAMPLE = Path(__file__).resolve().parents[1] / 'examples/pqc-reference'
TARGETS = ('classical', 'compatible', 'enforced', 'fallback', 'openssl-classical', 'openssl-pq')


def stop(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=45)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def qualify(cli, client, output, targets, transport):
    if os.getuid() == 0:
        raise ValueError('qualification requires a non-root supervisor host identity')
    output.mkdir(parents=True, exist_ok=False)
    suffix = uuid.uuid4().hex
    images = []
    with tempfile.TemporaryDirectory(prefix='interceptor-pqc-') as temp:
        work = Path(temp).resolve()
        env = dict(os.environ, INTERCEPTOR_DATA_DIR=str(work / 'data'))

        def run(*args, timeout=180):
            result = subprocess.run([str(a) for a in args], env=env, text=True, capture_output=True, timeout=timeout)
            if result.returncode:
                raise RuntimeError(f'{args}: {result.stdout}\n{result.stderr}')
            return result.stdout.strip()

        def session(target):
            image, wrapper = f'interceptor-pqc-{target}:{suffix}', f'interceptor-pqc-{target}-wrapper:{suffix}'
            images.extend((image, wrapper))
            openssl = target.startswith('openssl-')
            run('docker', 'build', '--tag', image, *(['--target', target] if openssl else []),
                EXAMPLE / ('openssl-target' if openssl else 'target'), timeout=900)
            identity = run('docker', 'image', 'inspect', '--format', '{{.Id}}', image)
            blueprint = work / target
            run('sh', EXAMPLE / 'render.sh', target, f'{image}@{identity}', blueprint)
            run(cli, 'environment', 'seal', blueprint)
            run(cli, 'app', 'build', '--environment', blueprint, '--tag', wrapper, timeout=900)
            log_path = output / f'{target}.run.log'
            with log_path.open('w') as log:
                process = subprocess.Popen([str(cli), 'run', '--environment', str(blueprint), '--bridge-transport', transport],
                                           env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 60
                while 'Interceptor local API:' not in log_path.read_text():
                    if process.poll() is not None:
                        raise RuntimeError(log_path.read_text())
                    if time.monotonic() > deadline:
                        raise TimeoutError('wrapper did not become ready')
                    time.sleep(.2)
                run(client, '--pqc', target, '--output', output / target, timeout=360)
            finally:
                stop(process)
            if process.returncode:
                raise RuntimeError(log_path.read_text())
            return json.loads((output / target / 'result.json').read_text())

        try:
            results = {}
            for target in targets:
                started = time.monotonic()
                results[target] = session(target)
                print(f'{target}: passed over {transport} in {time.monotonic() - started:.0f} s', flush=True)
            (output / 'result.json').write_text(json.dumps({'passed': True, 'transport': transport, 'targets': results}, indent=2) + '\n')
        finally:
            if (work / 'data').exists():
                # Session logs explain a failure; the data root is about to go.
                for path in (work / 'data').rglob('*.log'):
                    destination = output / 'logs' / path.relative_to(work / 'data')
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, destination)
                run(cli, 'purge', '--all')
            for image in images:
                subprocess.run(['docker', 'image', 'rm', image], capture_output=True, timeout=60)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--client', type=Path, required=True, help='prebuilt examples/local-api-smoke qualification client')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--target', choices=TARGETS, action='append', help='repeat for several; default is every target')
    parser.add_argument('--transport', choices=['spool', 'unix'], default='spool')
    args = parser.parse_args()
    qualify(args.cli.resolve(), args.client.resolve(), args.output.resolve(), args.target or TARGETS, args.transport)
