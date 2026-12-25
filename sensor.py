"""Lightweight host sensor that forwards captured flow features for central scoring.

Configure NIDS_SENSOR_SERVER, NIDS_SENSOR_TOKEN, and optionally
NIDS_SENSOR_INTERFACE, then run ``python sensor.py`` on each monitored host.
"""
import json
import os
import queue
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from capture import LivePacketCapture


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Forward host flow telemetry to a central NIDS server.")
    parser.add_argument("--server", default=os.getenv("NIDS_SENSOR_SERVER", ""))
    parser.add_argument("--token", default=os.getenv("NIDS_SENSOR_TOKEN", ""))
    parser.add_argument("--interface", default=os.getenv("NIDS_SENSOR_INTERFACE"))
    args = parser.parse_args()
    if not args.server or not args.token:
        parser.error("set --server/--token or NIDS_SENSOR_SERVER/NIDS_SENSOR_TOKEN")

    endpoint = args.server.rstrip("/") + "/api/v1/sensors/flows"
    reports = queue.Queue(maxsize=128)
    last_queued = {"flow": 0.0, "dns_query": 0.0}
    stop = threading.Event()
    opener = build_opener(_NoRedirectHandler())

    def enqueue(report):
        now = time.monotonic()
        kind = report.get("kind", "flow")
        if now - last_queued[kind] < 1:
            return
        last_queued[kind] = now
        try:
            reports.put_nowait(report)
        except queue.Full:
            pass

    def send_reports():
        while not stop.is_set() or not reports.empty():
            try:
                report = reports.get(timeout=0.25)
            except queue.Empty:
                continue
            body = json.dumps(report, separators=(",", ":")).encode("utf-8")
            request = Request(
                endpoint,
                data=body,
                headers={
                    "Authorization": f"Bearer {args.token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            try:
                with opener.open(request, timeout=5) as response:
                    response.read(1024)
            except (HTTPError, URLError, TimeoutError, OSError) as exc:
                print(f"Sensor report failed: {type(exc).__name__}")
            finally:
                reports.task_done()

    sender = threading.Thread(target=send_reports, daemon=True)
    sender.start()
    capture = LivePacketCapture(
        detector=None,
        on_alert=None,
        interface=args.interface,
        telemetry_callback=enqueue,
        dns_telemetry_callback=enqueue,
    )
    if not capture.start():
        stop.set()
        print(f"Capture unavailable: {capture.status}")
        return 1
    print(f"Host sensor active on {capture.interface}; reporting to {endpoint}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        capture.stop()
        stop.set()
        sender.join(timeout=6)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
