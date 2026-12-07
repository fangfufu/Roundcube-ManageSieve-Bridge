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

from roundcube_managesieve_bridge.sieve import (
    RoundcubeRule,
    compile_sieve_to_rules,
    serialise_rules_to_sieve,
)
from roundcube_managesieve_bridge.sieve.ir import (
    AddheaderAction,
    AddressTest,
    BodyTest,
    DateTest,
    DeleteheaderAction,
    DuplicateTest,
    ExistsTest,
    FileintoAction,
    FlagAction,
    HeaderTest,
    NotifyAction,
    RedirectAction,
    RejectAction,
    RuleAction,
    RuleTest,
    SetAction,
    SimpleAction,
    SizeTest,
    SpamtestTest,
    StringTest,
    VacationAction,
)
from roundcube_managesieve_bridge.sieve.utf7_imap import (
    decode_utf7_imap,
    encode_utf7_imap,
)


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
    max_sets: int | None = None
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
        form_multi = (
            parse_qs(body.decode("utf-8"), keep_blank_values=True)
            if method == "POST" and body
            else {}
        )
        form = {k: v[-1] for k, v in form_multi.items()}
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
                set_name = params.get("_set", "")
                fid_raw = params.get("_fid", "")
                if set_name and fid_raw.isdigit():
                    return (
                        200,
                        [("Content-Type", "text/html; charset=utf-8")],
                        self._render_rule_form_html(
                            user, set_name, int(fid_raw)
                        ).encode("utf-8"),
                    )
                return (
                    200,
                    [("Content-Type", "text/html; charset=utf-8")],
                    self._render_filteredit_html().encode("utf-8"),
                )

        # Save / Create / Copy set / Save filter rule
        if (
            method == "POST"
            and task == "settings"
            and action == "plugin.managesieve-save"
        ):
            return self._handle_save(user, params, form_multi)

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

    def _parse_user_rules(
        self, user: str, set_name: str
    ) -> list[RoundcubeRule]:
        body = self.scripts[user].get(set_name, "")
        if not body.strip() or body.strip() == "/* empty script */":
            return []
        return compile_sieve_to_rules(body)

    def _save_user_rules(
        self, user: str, set_name: str, rules: list[RoundcubeRule]
    ) -> None:
        self.scripts[user][set_name] = (
            serialise_rules_to_sieve(rules) or "/* empty script */\n"
        )

    def _handle_save(
        self,
        user: str,
        params: dict[str, str],
        form_multi: dict[str, list[str]],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if params.get("_newset") != "1":
            return self._handle_rule_save(user, params, form_multi)
        new_name = params.get("_name", "")
        source_mode = params.get("_from", "none")
        if (
            self.max_sets is not None
            and len(self.scripts[user]) >= self.max_sets
        ):
            return self._json_error(
                "plugin.managesieve-save", "Maximum number of sets reached"
            )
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
        if act == "list":
            target = params.get("_set") or self.active_scripts.get(user) or ""
            rules = (
                self._parse_user_rules(user, target)
                if target in self.scripts[user]
                else []
            )
            listing = [
                {
                    "id": idx,
                    "name": r.name or f"#{idx + 1}",
                    "class": "" if r.enabled else "disabled",
                }
                for idx, r in enumerate(rules)
            ]
            exec_js = (
                'this.managesieve_updatelist("list",'
                f"{json.dumps({'list': listing})});"
            )
            return self._json_ok("plugin.managesieve-action", exec_js)
        if act == "delete":
            target = params.get("_set") or self.active_scripts.get(user) or ""
            fid_raw = params.get("_fid", "")
            if target not in self.scripts[user] or not fid_raw.isdigit():
                return self._json_error(
                    "plugin.managesieve-action", "Filter not found"
                )
            fid = int(fid_raw)
            rules = self._parse_user_rules(user, target)
            if not (0 <= fid < len(rules)):
                return self._json_error(
                    "plugin.managesieve-action", "Filter not found"
                )
            del rules[fid]
            self._save_user_rules(user, target, rules)
            exec_js = (
                'this.managesieve_updatelist("del",'
                f'{{"id":{json.dumps(str(fid))}}});'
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
            '<option value="fileinto_copy">Copy to</option>'
            '<option value="redirect">Redirect</option>'
            '<option value="redirect_copy">Send copy</option>'
            '<option value="reject">Reject</option>'
            '<option value="ereject">Ereject</option>'
            '<option value="vacation">Vacation</option>'
            '<option value="setflag">Set flags</option>'
            '<option value="addheader">Add header</option>'
            '<option value="set">Set variable</option>'
            '<option value="notify">Notify</option>'
            "</select>"
            '<select name="_header[0]">'
            '<option value="envelope">Envelope</option>'
            '<option value="body">Body</option>'
            '<option value="date">Date</option>'
            '<option value="message">Duplicate</option>'
            '<option value="spamtest">Spamtest</option>'
            "</select>"
            '<select name="_rule_op[0]">'
            '<option value="regex">regex</option>'
            '<option value="count-gt">count-gt</option>'
            '<option value="user">user</option>'
            '<option value="i;ascii-numeric">i;ascii-numeric</option>'
            "</select>"
            '<div id="rule_mime0"></div>'
            '<div id="rule_index_div0"></div>'
            '<div id="action_notifyfrom0"></div>'
            '<select name="_action_interval_type[0]">'
            '<option value="days">days</option>'
            '<option value="seconds">seconds</option>'
            "</select>"
            "</form></body></html>"
        )

    def _handle_rule_save(
        self,
        user: str,
        params: dict[str, str],
        form_multi: dict[str, list[str]],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        set_name = params.get("_set") or self.active_scripts.get(user) or ""
        if set_name not in self.scripts[user]:
            return self._json_error(
                "plugin.managesieve-save", "Filter set not found"
            )
        rule_name = params.get("_name", "").strip()
        if not rule_name:
            return self._json_error(
                "plugin.managesieve-save", "Filter name cannot be empty"
            )
        fid_raw = params.get("_fid", "")
        fid = int(fid_raw) if fid_raw.isdigit() else None
        rules = self._parse_user_rules(user, set_name)
        for idx, existing in enumerate(rules):
            if existing.name == rule_name and idx != fid:
                return self._json_error(
                    "plugin.managesieve-save",
                    f"Filter {rule_name!r} already exists",
                )

        enabled = params.get("_enabled") == "1"
        join_raw = params.get("_join", "anyof")
        join = join_raw if join_raw in ("allof", "anyof", "any") else "anyof"
        tests: list[RuleTest] = []
        if join != "any":
            t_idx = 0
            while f"_header[{t_idx}]" in params:
                tests.append(self._decode_post_test(t_idx, params, form_multi))
                t_idx += 1

        actions: list[RuleAction] = []
        a_idx = 0
        while f"_action_type[{a_idx}]" in params:
            actions.append(self._decode_post_action(a_idx, params, form_multi))
            a_idx += 1

        new_rule = RoundcubeRule(
            name=rule_name,
            enabled=enabled,
            join=join,  # type: ignore[arg-type]
            tests=tuple(tests),
            actions=tuple(actions),
        )
        if fid is not None and 0 <= fid < len(rules):
            rules[fid] = new_rule
            out_fid = fid
            cmd = "update"
        else:
            rules.append(new_rule)
            out_fid = len(rules) - 1
            cmd = "add"
        self._save_user_rules(user, set_name, rules)
        update_payload = json.dumps(
            {"name": rule_name, "id": out_fid, "disabled": not enabled}
        )
        exec_js = f'parent.managesieve_updatelist("{cmd}",{update_payload});'
        return self._json_ok("plugin.managesieve-save", exec_js)

    def _decode_post_test(
        self,
        idx: int,
        params: dict[str, str],
        form_multi: dict[str, list[str]],
    ) -> RuleTest:
        hdr_sel = params.get(f"_header[{idx}]", "")
        op_raw = params.get(f"_rule_op[{idx}]", "is")
        not_flag = op_raw.startswith("not")
        match_type = op_raw[3:] if not_flag else op_raw
        comp = params.get(f"_rule_comp[{idx}]", "")
        targets = tuple(form_multi.get(f"_rule_target[{idx}][]", []))

        if hdr_sel == "size":
            dir_raw = params.get(f"_rule_size_op[{idx}]", "over")
            unit_raw = params.get(f"_rule_size_item[{idx}]", "")
            val = int(params.get(f"_rule_size_target[{idx}]", "0") or "0")
            return SizeTest(
                direction="under" if dir_raw == "under" else "over",
                size_value=val,
                unit=unit_raw if unit_raw in ("", "K", "M", "G") else "",  # type: ignore[arg-type]
            )
        if hdr_sel == "spamtest":
            return SpamtestTest(
                op=params.get(f"_rule_spamtest_op[{idx}]", ""),
                target=params.get(f"_rule_spamtest_target[{idx}]", "0"),
            )
        if hdr_sel == "message":
            msg_op = params.get(f"_rule_message[{idx}]", "duplicate")
            return DuplicateTest(
                not_flag=msg_op.startswith("not"),
                handle=params.get(f"_rule_duplicate_handle[{idx}]", ""),
                header=params.get(f"_rule_duplicate_header[{idx}]", ""),
                uniqueid=params.get(f"_rule_duplicate_uniqueid[{idx}]", ""),
                seconds=params.get(f"_rule_duplicate_seconds[{idx}]", ""),
                last=f"_rule_duplicate_last[{idx}]" in params,
            )
        if hdr_sel == "body":
            tr = params.get(f"_rule_trans[{idx}]", "text")
            ct = params.get(f"_rule_trans_type[{idx}]", "")
            return BodyTest(
                patterns=targets,
                transform=tr if tr in ("text", "raw", "content") else "text",  # type: ignore[arg-type]
                content_types=(
                    tuple(c.strip() for c in ct.split(",") if c.strip())
                    if ct
                    else ()
                ),
                match_type=match_type,
                comparator=comp,
                not_flag=not_flag,
            )
        if hdr_sel in ("date", "currentdate"):
            idx_s = params.get(f"_rule_index[{idx}]", "")
            return DateTest(
                is_currentdate=(hdr_sel == "currentdate"),
                header=params.get(f"_rule_date_header[{idx}]", "Date"),
                part=params.get(f"_rule_date_part[{idx}]", "date"),
                patterns=targets,
                match_type=match_type,
                comparator=comp,
                not_flag=not_flag,
                index=int(idx_s) if idx_s.isdigit() else None,
                index_last=f"_rule_index_last[{idx}]" in params,
            )
        if hdr_sel == "string":
            return StringTest(
                sources=tuple(form_multi.get(f"_custom_var[{idx}][]", [])),
                patterns=targets,
                match_type=match_type,
                comparator=comp,
                not_flag=not_flag,
            )
        headers = (
            tuple(form_multi.get(f"_custom_header[{idx}][]", []))
            if hdr_sel == "..."
            else (hdr_sel,)
        )
        m_part = params.get(f"_rule_mime_part[{idx}]", "")
        m_type = params.get(f"_rule_mime_type[{idx}]", "")
        m_param = tuple(form_multi.get(f"_rule_mime_param[{idx}][]", []))
        if match_type == "exists":
            return ExistsTest(
                headers=headers,
                not_flag=not_flag,
                mime_part=m_part,
                mime_type=m_type,
                mime_param=m_param,
            )
        mod = params.get(f"_rule_mod[{idx}]", "")
        idx_s = params.get(f"_rule_index[{idx}]", "")
        if mod in ("address", "envelope"):
            return AddressTest(
                kind=mod,  # type: ignore[arg-type]
                headers=headers,
                patterns=targets,
                address_part=params.get(f"_rule_mod_type[{idx}]", "all"),
                match_type=match_type,
                comparator=comp,
                not_flag=not_flag,
                index=int(idx_s) if idx_s.isdigit() else None,
                index_last=f"_rule_index_last[{idx}]" in params,
            )
        return HeaderTest(
            headers=headers,
            patterns=targets,
            match_type=match_type,
            comparator=comp,
            not_flag=not_flag,
            index=int(idx_s) if idx_s.isdigit() else None,
            index_last=f"_rule_index_last[{idx}]" in params,
            mime_part=m_part,
            mime_type=m_type,
            mime_param=m_param,
        )

    def _decode_post_action(
        self,
        idx: int,
        params: dict[str, str],
        form_multi: dict[str, list[str]],
    ) -> RuleAction:
        atype = params.get(f"_action_type[{idx}]", "keep")
        if atype in ("fileinto", "fileinto_copy"):
            raw_mb = params.get(f"_action_mailbox[{idx}]", "INBOX")
            return FileintoAction(
                mailbox=decode_utf7_imap(raw_mb),
                copy=(atype == "fileinto_copy"),
            )
        if atype in ("redirect", "redirect_copy"):
            tgt = params.get(f"_action_target[{idx}]", "")
            dom = params.get(f"_action_target_domain[{idx}]", "")
            return RedirectAction(
                address=f"{tgt}@{dom}" if dom else tgt,
                copy=(atype == "redirect_copy"),
            )
        if atype in ("reject", "ereject"):
            return RejectAction(
                reason=params.get(f"_action_target_area[{idx}]", ""),
                is_ereject=(atype == "ereject"),
            )
        if atype in ("keep", "discard", "stop"):
            return SimpleAction(kind=atype)  # type: ignore[arg-type]
        if atype in ("setflag", "addflag", "removeflag"):
            return FlagAction(
                kind=atype,  # type: ignore[arg-type]
                flags=tuple(form_multi.get(f"_action_flags[{idx}][]", [])),
            )
        if atype == "addheader":
            return AddheaderAction(
                name=params.get(f"_action_addheader_name[{idx}]", ""),
                value=params.get(f"_action_addheader_value[{idx}]", ""),
                last=params.get(f"_action_addheader_pos[{idx}]", "") == "last",
            )
        if atype == "deleteheader":
            return DeleteheaderAction(
                name=params.get(f"_action_delheader_name[{idx}]", ""),
                patterns=tuple(
                    form_multi.get(f"_action_delheader_value[{idx}][]", [])
                ),
                match_type=params.get(f"_action_delheader_op[{idx}]", "is"),
                comparator=params.get(f"_action_delheader_comp[{idx}]", ""),
                index=params.get(f"_action_delheader_index[{idx}]", ""),
                last=params.get(f"_action_delheader_pos[{idx}]", "") == "last",
            )
        if atype == "vacation":
            itype = params.get(f"_action_interval_type[{idx}]", "days")
            return VacationAction(
                reason=params.get(f"_action_reason[{idx}]", ""),
                subject=params.get(f"_action_subject[{idx}]", ""),
                from_addr=params.get(f"_action_from[{idx}]", ""),
                addresses=tuple(
                    form_multi.get(f"_action_addresses[{idx}][]", [])
                ),
                interval=params.get(f"_action_interval[{idx}]", ""),
                interval_type="seconds" if itype == "seconds" else "days",
            )
        if atype == "set":
            return SetAction(
                name=params.get(f"_action_varname[{idx}]", ""),
                value=params.get(f"_action_varvalue[{idx}]", ""),
                modifiers=tuple(
                    form_multi.get(f"_action_varmods[{idx}][]", [])
                ),
            )
        if atype == "notify":
            return NotifyAction(
                method=params.get(f"_action_notifymethod[{idx}]", "mailto"),
                target=params.get(f"_action_notifytarget[{idx}]", ""),
                message=params.get(f"_action_notifymessage[{idx}]", ""),
                from_addr=params.get(f"_action_notifyfrom[{idx}]", ""),
                importance=params.get(f"_action_notifyimportance[{idx}]", "2"),
                options=tuple(
                    form_multi.get(f"_action_notifyoption[{idx}][]", [])
                ),
            )
        return SimpleAction(kind="keep")

    def _render_rule_form_html(self, user: str, set_name: str, fid: int) -> str:
        rules = self._parse_user_rules(user, set_name)
        rule = rules[fid]
        checked = ' checked="checked"' if rule.enabled else ""
        join_opts = "".join(
            f'<option value="{v}"'
            f"{' selected="selected"' if rule.join == v else ''}>{v}</option>"
            for v in ("allof", "anyof", "any")
        )
        tests_html = ""
        if rule.join != "any":
            for i, t in enumerate(rule.tests):
                if isinstance(t, HeaderTest):
                    hdrs = "\n".join(html.escape(h) for h in t.headers)
                    pats = "\n".join(html.escape(p) for p in t.patterns)
                    op = ("not" if t.not_flag else "") + t.match_type
                    tests_html += (
                        f'<select name="_header[{i}]">'
                        '<option value="..." selected="selected">...</option>'
                        "</select>"
                        f'<textarea data-type="list" '
                        f'name="_custom_header[{i}]">{hdrs}</textarea>'
                        f'<select name="_rule_op[{i}]">'
                        f'<option value="{html.escape(op)}" '
                        f'selected="selected">{html.escape(op)}</option>'
                        "</select>"
                        f'<textarea data-type="list" '
                        f'name="_rule_target[{i}]">{pats}</textarea>'
                    )
        actions_html = ""
        for i, a in enumerate(rule.actions):
            if isinstance(a, FileintoAction):
                at = "fileinto_copy" if a.copy else "fileinto"
                actions_html += (
                    f'<select name="_action_type[{i}]">'
                    f'<option value="{at}" selected="selected">{at}</option>'
                    "</select>"
                    f'<input type="text" name="_action_mailbox[{i}]" '
                    f'value="{html.escape(encode_utf7_imap(a.mailbox))}" />'
                )
            elif isinstance(a, SimpleAction):
                actions_html += (
                    f'<select name="_action_type[{i}]">'
                    f'<option value="{a.kind}" '
                    f'selected="selected">{a.kind}</option>'
                    "</select>"
                )
        return (
            "<html><body><form name='filterform'>"
            f'<input type="text" name="_name" '
            f'value="{html.escape(rule.name)}" />'
            f'<input type="checkbox" name="_enabled" value="1"{checked} />'
            f'<select name="_join">{join_opts}</select>'
            f"{tests_html}{actions_html}"
            "</form></body></html>"
        )
