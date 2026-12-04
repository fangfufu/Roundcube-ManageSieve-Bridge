"""Stateful mock Roundcube server for unit, integration, and E2E tests."""

from __future__ import annotations

import asyncio
import html
import json
import secrets
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse

import httpx
from sievelib.parser import Parser as SieveParser


@dataclass(slots=True)
class _Session:
    username: str | None
    sessid: str
    sessauth: str
    token: str
    secure_prefix: str | None = None
    expired: bool = False


@dataclass(slots=True)
class MockRoundcubeServer:
    """In-memory stateful Roundcube + managesieve plugin simulator."""

    users: dict[str, str] = field(
        default_factory=lambda: {
            "alice@example.test": "alice-pass",
            "bob@example.test": "bob-pass",
        }
    )
    scripts: dict[str, dict[str, str]] = field(default_factory=dict)
    active_scripts: dict[str, str | None] = field(default_factory=dict)
    use_secure_urls: bool = False
    raw_sieve_editor: bool = True
    disabled_actions: list[str] = field(default_factory=list)
    no_set_list: bool = False
    filter_conn_error: bool = False
    required_host: str | None = None
    sessions: dict[str, _Session] = field(default_factory=dict)
    _server: asyncio.Server | None = None
    base_url: str = "https://roundcube.example.test"

    def __post_init__(self) -> None:
        for user in self.users:
            self.scripts.setdefault(user, {})
            self.active_scripts.setdefault(user, None)

    def expire_all_sessions(self) -> None:
        """Mark all authenticated sessions as expired (fault injection)."""
        for sess in self.sessions.values():
            if sess.username is not None:
                sess.expired = True

    def make_transport(self) -> httpx.AsyncBaseTransport:
        """Return an ``httpx.MockTransport`` backed by this mock server."""

        def handler(request: httpx.Request) -> httpx.Response:
            headers = list(request.headers.multi_items())
            status, resp_headers, body = self._handle_request(
                method=request.method,
                raw_target=str(request.url.raw_path.decode("ascii")),
                headers=headers,
                body=request.content,
            )
            return httpx.Response(
                status_code=status,
                headers=resp_headers,
                content=body,
            )

        return httpx.MockTransport(handler)

    async def start_http_server(self) -> str:
        """Start a real asyncio HTTP server on ``127.0.0.1:0``."""

        async def on_client(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            try:
                while True:
                    request_line = await reader.readline()
                    if not request_line:
                        break
                    parts = request_line.decode("latin-1").strip().split(" ")
                    if len(parts) < 2:
                        break
                    method, raw_target = parts[0], parts[1]
                    req_headers: list[tuple[str, str]] = []
                    content_length = 0
                    while True:
                        hline = await reader.readline()
                        if hline in (b"\r\n", b"\n", b""):
                            break
                        decoded = hline.decode("latin-1").rstrip("\r\n")
                        if ":" in decoded:
                            k, v = decoded.split(":", 1)
                            key_clean = k.strip()
                            val_clean = v.strip()
                            req_headers.append((key_clean, val_clean))
                            if key_clean.lower() == "content-length":
                                content_length = int(val_clean)
                    body = (
                        await reader.readexactly(content_length)
                        if content_length > 0
                        else b""
                    )
                    status, resp_headers, resp_body = self._handle_request(
                        method=method,
                        raw_target=raw_target,
                        headers=req_headers,
                        body=body,
                    )
                    reason = {
                        200: "OK",
                        302: "Found",
                        401: "Unauthorized",
                        403: "Forbidden",
                        404: "Not Found",
                    }.get(status, "OK")
                    head = [f"HTTP/1.1 {status} {reason}"]
                    has_len = False
                    for hk, hv in resp_headers:
                        if hk.lower() == "content-length":
                            has_len = True
                        head.append(f"{hk}: {hv}")
                    if not has_len:
                        head.append(f"Content-Length: {len(resp_body)}")
                    head.append("Connection: close")
                    writer.write(
                        ("\r\n".join(head) + "\r\n\r\n").encode("latin-1")
                        + resp_body
                    )
                    await writer.drain()
                    break
            finally:
                writer.close()
                await writer.wait_closed()

        self._server = await asyncio.start_server(on_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        port = sock.getsockname()[1]
        self.base_url = f"http://127.0.0.1:{port}"
        return self.base_url

    async def stop(self) -> None:
        """Stop the asyncio HTTP server if running."""
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _new_session(self, username: str | None = None) -> _Session:
        sessid = secrets.token_hex(16)
        sessauth = secrets.token_hex(16)
        token = secrets.token_hex(16)
        prefix = (
            secrets.token_hex(8)
            if (username and self.use_secure_urls)
            else None
        )
        sess = _Session(
            username=username,
            sessid=sessid,
            sessauth=sessauth,
            token=token,
            secure_prefix=prefix,
        )
        self.sessions[sessid] = sess
        return sess

    def _get_session_from_headers(
        self, headers: list[tuple[str, str]]
    ) -> _Session | None:
        cookie = SimpleCookie()
        for k, v in headers:
            if k.lower() == "cookie":
                cookie.load(v)
        morsel = cookie.get("roundcube_sessid")
        if morsel is None:
            return None
        return self.sessions.get(morsel.value)

    def _header_value(
        self, headers: list[tuple[str, str]], name: str
    ) -> str | None:
        target = name.lower()
        for k, v in headers:
            if k.lower() == target:
                return v
        return None

    def _handle_request(
        self,
        method: str,
        raw_target: str,
        headers: list[tuple[str, str]],
        body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        parsed = urlparse(raw_target)
        path = parsed.path or "/"
        query = {k: v[-1] for k, v in parse_qs(parsed.query).items()}
        form = (
            {
                k: v[-1]
                for k, v in parse_qs(
                    body.decode("utf-8"), keep_blank_values=True
                ).items()
            }
            if method == "POST" and body
            else {}
        )
        params = {**query, **form}
        task = params.get("_task", "")
        action = params.get("_action", "")
        is_remote = params.get("_remote") == "1"

        sess = self._get_session_from_headers(headers)

        # Login GET
        if method == "GET" and task in ("", "login") and action == "":
            if sess is None or sess.username is not None:
                sess = self._new_session(username=None)
            html_body = self._render_login_html(sess.token)
            return (
                200,
                [
                    ("Content-Type", "text/html; charset=utf-8"),
                    (
                        "Set-Cookie",
                        f"roundcube_sessid={sess.sessid}; Path=/; HttpOnly",
                    ),
                ],
                html_body.encode("utf-8"),
            )

        # Login POST
        if method == "POST" and task == "login" and action == "login":
            if sess is None or params.get("_token") != sess.token:
                new_sess = self._new_session(username=None)
                return (
                    200,
                    [
                        ("Content-Type", "text/html; charset=utf-8"),
                        (
                            "Set-Cookie",
                            f"roundcube_sessid={new_sess.sessid}; Path=/",
                        ),
                    ],
                    self._render_login_html(
                        new_sess.token, error="Invalid request"
                    ).encode("utf-8"),
                )
            user = params.get("_user", "")
            passwd = params.get("_pass", "")
            host = params.get("_host")
            host_ok = self.required_host is None or host == self.required_host
            if self.users.get(user) != passwd or not host_ok:
                return (
                    200,
                    [("Content-Type", "text/html; charset=utf-8")],
                    self._render_login_html(
                        sess.token, error="Login failed"
                    ).encode("utf-8"),
                )
            authed = self._new_session(username=user)
            prefix = f"/{authed.secure_prefix}" if authed.secure_prefix else ""
            target_url = params.get("_url") or "_task=mail"
            location = f"{prefix}/?{target_url}"
            return (
                302,
                [
                    ("Location", location),
                    (
                        "Set-Cookie",
                        f"roundcube_sessid={authed.sessid}; Path=/; HttpOnly",
                    ),
                    (
                        "Set-Cookie",
                        f"roundcube_sessauth={authed.sessauth}; "
                        "Path=/; HttpOnly",
                    ),
                ],
                b"",
            )

        # Authenticated session checks
        if sess is None or sess.username is None or sess.expired:
            if is_remote:
                payload = json.dumps(
                    {
                        "action": action,
                        "exec": "this.session_error();",
                    }
                ).encode("utf-8")
                return (
                    200,
                    [("Content-Type", "application/json; charset=utf-8")],
                    payload,
                )
            return (
                302,
                [("Location", "/?_task=login&_err=session")],
                b"",
            )

        if sess.secure_prefix and not path.startswith(f"/{sess.secure_prefix}"):
            return (
                404,
                [("Content-Type", "text/plain")],
                b"Secure URL token mismatch",
            )

        # Logout
        if task == "logout":
            sess.expired = True
            return (302, [("Location", "/?_task=login")], b"")

        # Keep-alive
        if task == "utils" and action == "keep-alive":
            return (
                200,
                [("Content-Type", "application/json; charset=utf-8")],
                json.dumps({"action": "keep-alive", "exec": ""}).encode(
                    "utf-8"
                ),
            )

        # CSRF check on mutating/tokened requests
        if method == "POST" or params.get("_act") == "setget":
            req_tok = self._header_value(
                headers, "X-Roundcube-Request"
            ) or params.get("_token")
            if req_tok != sess.token:
                return (
                    403,
                    [("Content-Type", "text/plain")],
                    b"Invalid Request",
                )

        user = sess.username

        # ManageSieve HTML index
        if (
            method == "GET"
            and task == "settings"
            and action == "plugin.managesieve"
        ):
            return (
                200,
                [("Content-Type", "text/html; charset=utf-8")],
                self._render_managesieve_html(user, sess.token).encode("utf-8"),
            )

        # ManageSieve GET actions (setget, seteditraw, filteredit probe)
        if (
            method == "GET"
            and task == "settings"
            and action == "plugin.managesieve-action"
        ):
            act = params.get("_act", "")
            if act == "setget":
                name = params.get("_set", "")
                if name not in self.scripts[user]:
                    return (
                        200,
                        [("Content-Type", "text/html; charset=utf-8")],
                        b"",
                    )
                content = self.scripts[user][name].encode("utf-8")
                return (
                    200,
                    [
                        ("Content-Type", "text/plain; charset=utf-8"),
                        (
                            "Content-Disposition",
                            f'attachment; filename="{name}.txt"',
                        ),
                    ],
                    content,
                )
            if params.get("_seteditraw") == "1":
                name = params.get("_set", "")
                script_body = self.scripts[user].get(name, "")
                escaped = html.escape(script_body.rstrip("\r\n"))
                page = (
                    "<html><body><form>"
                    f'<textarea id="rawfiltersettxt" name="rawsetcontent">'
                    f"{escaped}</textarea>"
                    "</form></body></html>"
                )
                return (
                    200,
                    [("Content-Type", "text/html; charset=utf-8")],
                    page.encode("utf-8"),
                )
            if params.get("_framed") == "1":
                return (
                    200,
                    [("Content-Type", "text/html; charset=utf-8")],
                    self._render_filteredit_html().encode("utf-8"),
                )

        # Save / Create / Copy set
        if (
            method == "POST"
            and task == "settings"
            and action == "plugin.managesieve-save"
        ):
            return self._handle_save(user, params)

        # Save raw script
        if (
            method == "POST"
            and task == "settings"
            and action == "plugin.managesieve-saveraw"
        ):
            return self._handle_saveraw(user, params)

        # Action POST (setact, deact, setdel)
        if (
            method == "POST"
            and task == "settings"
            and action == "plugin.managesieve-action"
        ):
            return self._handle_action_post(user, params)

        return (404, [("Content-Type", "text/plain")], b"Not Found")

    def _handle_save(
        self, user: str, params: dict[str, str]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if params.get("_newset") != "1":
            return self._json_error(
                "plugin.managesieve-save", "Unsupported save mode"
            )
        new_name = params.get("_name", "")
        source_mode = params.get("_from", "none")
        if not new_name or new_name in self.scripts[user]:
            return self._json_error(
                "plugin.managesieve-save", "Filter set already exists"
            )
        if source_mode == "none":
            self.scripts[user][new_name] = "/* empty script */\n"
        elif source_mode == "set":
            copy_src = params.get("_copy", "")
            if copy_src not in self.scripts[user]:
                return self._json_error(
                    "plugin.managesieve-save", "Source filter set not found"
                )
            self.scripts[user][new_name] = self.scripts[user][copy_src]
        else:
            return self._json_error(
                "plugin.managesieve-save", "Invalid _from mode"
            )
        exec_js = (
            'this.managesieve_updatelist("setadd",'
            f'{{"name":{json.dumps(new_name)}}});'
        )
        return self._json_ok("plugin.managesieve-save", exec_js)

    def _handle_saveraw(
        self, user: str, params: dict[str, str]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        target = params.get("_set", "")
        # Reproduce Roundcube rcube_sieve_engine.php lines 514-523 quirk!
        if target not in self.scripts[user]:
            return self._json_error(
                "plugin.managesieve-saveraw",
                "Unable to save filter.",
            )
        raw_content = params.get("rawsetcontent", "")
        if raw_content == "":
            self.scripts[user][target] = "/* empty script */"
            exec_js = (
                'this.managesieve_updatelist("refresh");'
                'this.display_message("Filters saved successfully.",'
                '"confirmation",0);'
            )
            return self._json_ok("plugin.managesieve-saveraw", exec_js)

        parser = SieveParser()
        if not parser.parse(raw_content):
            err_text = str(parser.error or "syntax error")
            line_num = "1"
            for tok in err_text.split():
                if tok.isdigit():
                    line_num = tok
                    break
            payload = {
                "action": "plugin.managesieve-saveraw",
                "env": {
                    "sieve_errors": [{"line": line_num, "msg": err_text}],
                },
                "exec": (
                    'this.display_message("Unable to save filter.","error",0);'
                ),
            }
            return (
                200,
                [("Content-Type", "application/json; charset=utf-8")],
                json.dumps(payload).encode("utf-8"),
            )

        self.scripts[user][target] = raw_content
        exec_js = (
            'this.managesieve_updatelist("refresh");'
            'this.display_message("Filters saved successfully.",'
            '"confirmation",0);'
        )
        return self._json_ok("plugin.managesieve-saveraw", exec_js)

    def _handle_action_post(
        self, user: str, params: dict[str, str]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        act = params.get("_act", "")
        target = params.get("_set", "")
        if act == "setact":
            if target not in self.scripts[user]:
                return self._json_error(
                    "plugin.managesieve-action", "Filter set not found"
                )
            self.active_scripts[user] = target
            exec_js = (
                'this.managesieve_updatelist("setact",'
                f'{{"name":{json.dumps(target)},"active":true}});'
            )
            return self._json_ok("plugin.managesieve-action", exec_js)
        if act == "deact":
            self.active_scripts[user] = None
            exec_js = (
                'this.managesieve_updatelist("setact",'
                f'{{"name":{json.dumps(target)},"active":false}});'
            )
            return self._json_ok("plugin.managesieve-action", exec_js)
        if act == "setdel":
            if target not in self.scripts[user]:
                return self._json_error(
                    "plugin.managesieve-action", "Filter set not found"
                )
            # Reproduce Roundcube quirk: silently deactivates active script!
            if self.active_scripts[user] == target:
                self.active_scripts[user] = None
            del self.scripts[user][target]
            exec_js = (
                'this.managesieve_updatelist("setdel",'
                f'{{"name":{json.dumps(target)}}});'
            )
            return self._json_ok("plugin.managesieve-action", exec_js)
        return self._json_error("plugin.managesieve-action", "Unknown action")

    def _json_ok(
        self, action: str, exec_js: str
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        return (
            200,
            [("Content-Type", "application/json; charset=utf-8")],
            json.dumps({"action": action, "exec": exec_js}).encode("utf-8"),
        )

    def _json_error(
        self, action: str, msg: str
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        exec_js = f'this.display_message({json.dumps(msg)},"error",0);'
        return (
            200,
            [("Content-Type", "application/json; charset=utf-8")],
            json.dumps({"action": action, "exec": exec_js}).encode("utf-8"),
        )

    def _render_login_html(self, token: str, error: str | None = None) -> str:
        host_field = (
            f'<input type="hidden" name="_host" '
            f'value="{html.escape(self.required_host)}">'
            if self.required_host
            else ""
        )
        err_js = (
            f'rcmail.display_message({json.dumps(error)},"warning");'
            if error
            else ""
        )
        return (
            "<!DOCTYPE html><html><body>"
            '<form name="form" method="post" action="./?_task=login">'
            f'<input type="hidden" name="_token" value="{html.escape(token)}">'
            '<input type="hidden" name="_task" value="login">'
            '<input type="hidden" name="_action" value="login">'
            f"{host_field}"
            '<input name="_user" type="text">'
            '<input name="_pass" type="password">'
            "</form>"
            f"<script>{err_js}</script>"
            "</body></html>"
        )

    def _render_managesieve_html(self, user: str, token: str) -> str:
        filtersets: dict[str, str] = {}
        rows: list[str] = []
        active = self.active_scripts.get(user)
        for idx, name in enumerate(self.scripts[user]):
            key = f"S{idx}"
            filtersets[key] = name
            cls = "" if name == active else ' class="disabled"'
            rows.append(
                f'<tr id="rcmrow{key}"{cls}>'
                f'<td class="name">{html.escape(name)}</td></tr>'
            )
        env_json = json.dumps(
            {
                "task": "settings",
                "request_token": token,
                "raw_sieve_editor": self.raw_sieve_editor,
                "managesieve_disabled_actions": self.disabled_actions,
                "managesieve_no_set_list": self.no_set_list,
                "filtersets": filtersets,
                "currentset": active,
                "filterconnerror": self.filter_conn_error,
            }
        )
        table_html = (
            ""
            if self.no_set_list
            else (
                '<table id="filtersetslist"><tbody>'
                f"{''.join(rows)}</tbody></table>"
            )
        )
        return (
            "<!DOCTYPE html><html><body>"
            f"{table_html}"
            f"<script>rcmail.set_env({env_json});</script>"
            "</body></html>"
        )

    def _render_filteredit_html(self) -> str:
        return (
            "<html><body><form>"
            '<select name="_action_type[0]">'
            '<option value="fileinto">Move to</option>'
            '<option value="reject">Reject</option>'
            '<option value="vacation">Vacation</option>'
            "</select></form></body></html>"
        )
