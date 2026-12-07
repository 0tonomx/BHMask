"""Explicit, authenticated verification against a user-selected BloodHound CE graph."""

import http.client
import json
import os
import time
from urllib.parse import urlsplit

from masking import Problem, need


class CE:
    def __init__(self, url):
        try:
            u = urlsplit(url)
            self.port = u.port
        except ValueError:
            raise Problem("Invalid CE URL or port.") from None
        need(
            u.hostname
            and not (
                u.username or u.password or u.query or u.fragment or u.path.strip("/")
            ),
            "Supply the CE origin only, e.g. http://127.0.0.1:8080.",
        )
        loopback = u.hostname in ("127.0.0.1", "localhost", "::1")
        need(
            u.scheme == "https" or (u.scheme == "http" and loopback),
            "Use HTTPS for a remote CE server, or HTTP on loopback.",
        )
        self.cls = (
            http.client.HTTPSConnection
            if u.scheme == "https"
            else http.client.HTTPConnection
        )
        self.host = u.hostname
        self.token = None

    def request(
        self, method, path, body=None, content_type="application/json", expected=(200,)
    ):
        headers = {"Accept": "application/json", "Content-Type": content_type}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if hasattr(body, "fileno"):
            headers["Content-Length"] = str(os.fstat(body.fileno()).st_size)
            headers["X-File-Upload-Name"] = "test.zip"
        elif isinstance(body, dict):
            body = json.dumps(body).encode()
        conn = self.cls(self.host, self.port, timeout=90)
        try:
            conn.request(method, path, body=body, headers=headers)
            res = conn.getresponse()
            raw = res.read(16 * 1024**2 + 1)
            if res.status not in expected:
                tip = {
                    401: "Check the CE credentials or session expiry.",
                    403: "The CE account needs upload and graph-read access.",
                    413: "The server rejected the ZIP size. Review the upload limit on this test server.",
                    404: "Check the server version and CE API endpoint.",
                }.get(res.status, "See the job or server log for details.")
                raise Problem(
                    f"CE returned HTTP {res.status} for {method} {path.split('?')[0]}. {tip}"
                )
            need(
                len(raw) <= 16 * 1024**2, "CE response exceeded the verification limit."
            )
            if not raw.strip():
                return None
            try:
                payload = json.loads(raw)
                return payload.get("data") if isinstance(payload, dict) else None
            except (ValueError, TypeError):
                raise Problem(
                    "CE returned an invalid JSON response. Check the server URL."
                ) from None
        except (OSError, http.client.HTTPException) as exc:
            raise Problem(
                f"CE connection failed ({type(exc).__name__}). Check the URL, TLS certificate and server log."
            ) from None
        finally:
            conn.close()

    def login(self, username, password):
        data = self.request(
            "POST",
            "/api/v2/login",
            dict(login_method="secret", username=username, secret=password),
        )
        need(
            isinstance(data, dict)
            and data.get("session_token")
            and not data.get("auth_expired"),
            "CE login needs an active session. Complete any password reset in CE.",
        )
        self.token = data["session_token"]

    def upload(self, stream, timeout, log):
        route = "/api/v2/file-upload"
        result = self.request("POST", route + "/start", expected=(201,))
        need(
            isinstance(result, dict) and type(result.get("id")) is int,
            "CE did not return a job ID.",
        )
        job = result["id"]
        log("INFO", f"CE import job {job} started.")
        try:
            self.request(
                "POST", f"{route}/{job}", stream, "application/zip", expected=(202,)
            )
            self.request("POST", f"{route}/{job}/end", expected=(200, 204))
            deadline = time.monotonic() + timeout
            while True:
                result = self.request("GET", f"{route}?id=eq:{job}&limit=1")
                need(
                    isinstance(result, list)
                    and len(result) == 1
                    and result[0].get("id") == job,
                    "Could not identify this CE job.",
                )
                status = result[0].get("status")
                if status == 2 and result[0].get("failed_files", 0) == 0:
                    tasks = self.request("GET", f"{route}/{job}/completed-tasks")
                    need(
                        isinstance(tasks, list)
                        and tasks
                        and all(
                            isinstance(t, dict) and not t.get("errors") for t in tasks
                        ),
                        "CE did not confirm error-free file tasks. Inspect the job in File Ingest.",
                    )
                    return job, len(tasks)
                need(
                    status in {0, 1, 6, 7},
                    f"CE job finished with status {status}. Inspect File Ingest → Job Details.",
                )
                need(
                    time.monotonic() < deadline,
                    "Timed out waiting for CE. The server may still be processing the job.",
                )
                time.sleep(min(2, max(0, deadline - time.monotonic())))
        except Problem as exc:
            raise Problem(f"Job {job}: {exc}") from None

    def verify_nodes(self, ids):
        ids = sorted(set(ids))
        for start in range(0, len(ids), 80):
            chunk = ids[start : start + 80]
            # JSON string quoting is valid for Cypher strings, including for v1 map IDs.
            query = (
                "MATCH (n:Base) WHERE n.objectid IN " + json.dumps(chunk) + " RETURN n"
            )
            graph = self.request(
                "POST",
                "/api/v2/graphs/cypher",
                {"query": query, "include_properties": True},
            )
            need(
                isinstance(graph, dict) and isinstance(graph.get("nodes"), dict),
                "CE graph read returned an unexpected response.",
            )
            found = {
                str(v.get("properties", {}).get("objectid", "")).upper()
                for v in graph["nodes"].values()
            }
            missing = set(chunk) - found
            need(
                not missing,
                f"{len(missing)} expected object IDs in a batch were absent from the CE graph.",
            )
        return len(ids)
