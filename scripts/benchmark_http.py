"""Measure the Filebox HTTP API against an isolated local instance."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import http.client
import json
import math
import os
from pathlib import Path
import random
import socket
from statistics import median
import subprocess
import tempfile
import threading
import time


MIB = 1 << 20
ROOT = Path(__file__).resolve().parents[1]


def request(conn, method, path, status, token="", body=None, content_type=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if content_type:
        headers["Content-Type"] = content_type
    conn.request(method, path, body, headers)
    response = conn.getresponse()
    if response.status != status:
        raise RuntimeError(f"{method} {path}: HTTP {response.status}, expected {status}")
    if path.endswith("/content"):
        return sum(len(chunk) for chunk in iter(lambda: response.read(256 * 1024), b""))
    return response.read()


def wait_for_server(process, port):
    deadline = time.monotonic() + 15
    while process.poll() is None and time.monotonic() < deadline:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            request(conn, "GET", "/readyz", 200)
            return
        except OSError:
            time.sleep(0.1)
        finally:
            conn.close()
    raise RuntimeError("The local benchmark instance did not become ready")


def measure(port, workers, samples, operation):
    def run(worker):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        timings, results = [], []
        try:
            for index in range(worker, samples, workers):
                started = time.perf_counter()
                results.append(operation(conn, index))
                timings.append((time.perf_counter() - started) * 1000)
        finally:
            conn.close()
        return timings, results

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        runs = list(pool.map(run, range(workers)))
    elapsed = time.perf_counter() - started
    timings = sorted(ms for group, _ in runs for ms in group)
    results = [item for _, group in runs for item in group]
    return (median(timings), timings[math.ceil(0.95 * samples) - 1], samples / elapsed), results


def conversion_load(port, token, source, stop, ready):
    """Keep two jobs outstanding and remove every converted copy after use."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=65)
    pending, waits, durations = [], [], []
    try:
        while not stop.is_set() or pending:
            while len(pending) < 2 and not stop.is_set():
                job = request(conn, "POST", f"/v1/documents/{source}/conversions",
                              202, token, b'{"target_format":"xlsx"}', "application/json")
                pending.append(json.loads(job)["id"])
            ready.set()
            if not pending:
                break
            job = json.loads(request(conn, "GET", f"/v1/conversions/{pending[0]}", 200, token))
            if job["status"] == "failed":
                raise RuntimeError(f"Conversion failed: {job['error_code']}")
            if job["status"] != "succeeded":
                time.sleep(0.025)
                continue
            created, started, finished = (datetime.fromisoformat(job[key].replace("Z", "+00:00"))
                                          for key in ("created_at", "started_at", "finished_at"))
            waits.append((started - created).total_seconds() * 1000)
            durations.append((finished - started).total_seconds() * 1000)
            request(conn, "DELETE", f"/v1/documents/{job['output_document_id']}", 204, token)
            pending.pop(0)
    finally:
        conn.close()
        ready.set()
    index = math.ceil(len(waits) * 0.95) - 1
    print(f"CSV to XLSX: jobs={len(waits)}, queue p95={sorted(waits)[index]:.2f} ms, "
          f"execution p95={sorted(durations)[index]:.2f} ms")


def peak_rss(pid, stop):
    """Sample server and codec RSS together on Linux, including shared mappings."""
    proc = Path("/proc")
    server = proc / str(pid)
    if not (server / "status").exists():
        return
    peak = 0
    while not stop.is_set():
        try:
            children = {child for f in (server / "task").glob("*/children")
                        for child in f.read_text().split()}
            paths = [server] + [proc / child for child in children]
            total = sum(int(line.split()[1]) for p in paths
                        for line in (p / "status").read_text().splitlines()
                        if line.startswith("VmRSS:"))
            peak = max(peak, total)
        except (FileNotFoundError, ProcessLookupError):
            pass  # A codec may have exited between samples.
        stop.wait(0.05)
    print(f"Sampled peak RSS (server + codecs): {peak / 1024:.1f} MiB")


def benchmark(port, args, password, pid):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    pool = ThreadPoolExecutor(max_workers=2)
    stop, ready = threading.Event(), threading.Event()
    tasks = []
    try:
        credentials = json.dumps({"nickname": "benchmark", "password": password})
        session = request(conn, "POST", "/v1/auth/login", 200, body=credentials,
                          content_type="application/json")
        token = json.loads(session)["access_token"]
        payload = random.Random(42).randbytes(args.payload_mib * MIB)

        def upload(target, data):
            result = request(target, "POST", "/v1/documents?name=benchmark.bin", 201,
                             token, data, "application/octet-stream")
            return json.loads(result)["id"]

        document_id = upload(conn, payload)
        for index in range(9):
            upload(conn, f"fixture-{index}".encode())
        content_path = f"/v1/documents/{document_id}/content"

        def listing(target, _index):
            request(target, "GET", "/v1/documents", 200, token)

        def download(target, _index):
            received = request(target, "GET", content_path, 200, token)
            if received != len(payload):
                raise RuntimeError(f"Download returned {received} bytes, expected {len(payload)}")

        def upload_sample(target, index):
            # Vary the input so each request writes a new blob.
            unique = index.to_bytes(8, "big")
            return upload(target, unique + payload[8:])

        tasks.append(pool.submit(peak_rss, pid, stop))
        if args.conversions:
            csv = b"id,value\n" + b"0001,sample\n" * 5000
            source = json.loads(request(conn, "POST", "/v1/documents?name=load.csv",
                                        201, token, csv, "text/csv"))["id"]
            tasks.append(pool.submit(conversion_load, port, token, source, stop, ready))
            ready.wait()
            if tasks[-1].done():
                tasks[-1].result()
        print("operation  clients  sample/round  p50(ms)  p95(ms)     req/s    MiB/s", flush=True)
        for workers in args.concurrency:
            for label, operation, samples in (
                ("list", listing, args.query_samples),
                ("download", download, args.transfer_samples),
                ("upload", upload_sample, args.transfer_samples),
            ):
                rounds = []
                for _ in range(args.rounds):
                    metrics, results = measure(port, workers, samples, operation)
                    rounds.append(metrics)
                    if label == "upload":
                        for uploaded_id in results:
                            request(conn, "DELETE", f"/v1/documents/{uploaded_id}", 204, token)

                p50, p95, rate = (median(values) for values in zip(*rounds))
                bandwidth = "-" if label == "list" else f"{rate * args.payload_mib:.2f}"
                print(f"{label:9} {workers:7} {samples:13} {p50:8.2f} {p95:8.2f} "
                      f"{rate:9.2f} {bandwidth:>8}", flush=True)
    finally:
        stop.set()
        pool.shutdown()
        conn.close()
    for task in tasks:
        task.result()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 4, 16])
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--query-samples", type=int, default=800)
    parser.add_argument("--transfer-samples", type=int, default=64)
    parser.add_argument("--payload-mib", type=int, default=1)
    parser.add_argument("--conversions", action="store_true",
                        help="run CSV to XLSX jobs during all HTTP samples")
    args = parser.parse_args()
    if min(*args.concurrency, args.rounds, args.payload_mib) < 1:
        parser.error("concurrency, rounds and payload size must be positive")
    if min(args.query_samples, args.transfer_samples) < max(args.concurrency):
        parser.error("each round needs at least one request per client")

    with tempfile.TemporaryDirectory(prefix="filebox-http-bench-") as directory:
        scratch = Path(directory)
        data = scratch / "data"
        data.mkdir()
        executable = scratch / ("filebox.exe" if os.name == "nt" else "filebox")
        subprocess.run(["go", "build", "-o", str(executable), "./cmd/filebox"], cwd=ROOT, check=True)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        env = {name: value for name, value in os.environ.items() if not name.startswith("FILEBOX_")}
        env.update(
            FILEBOX_ADDR=f"127.0.0.1:{port}",
            FILEBOX_DATA_DIR=str(data),
            FILEBOX_RATE_LIMIT_RPS="0",
            FILEBOX_MAX_UPLOAD_BYTES=str(args.payload_mib * MIB),
            FILEBOX_ADMIN_NICKNAME="benchmark",
            FILEBOX_ADMIN_PASSWORD="local-benchmark-only",
        )
        with (scratch / "server.log").open("w+b") as log:
            process = subprocess.Popen([str(executable)], cwd=scratch, env=env,
                                       stdout=log, stderr=subprocess.STDOUT)
            try:
                wait_for_server(process, port)
                benchmark(port, args, env["FILEBOX_ADMIN_PASSWORD"], process.pid)
            except RuntimeError:
                log.seek(0)
                print(log.read().decode(errors="replace"))
                raise
            finally:
                process.terminate()
                process.wait(timeout=15)


if __name__ == "__main__":
    main()
