"""Async HTTP adapter for Roundcube's managesieve plugin."""

from __future__ import annotations

import logging
import secrets
import ssl
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Protocol, TypeVar
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

import httpx

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.roundcube.errors import (
    RawEditorDisabledError,
    RoundcubeAuthError,
    RoundcubeError,
    RoundcubeSessionExpiredError,
    RoundcubeUpstreamSieveError,
    ScriptActiveError,
    ScriptAlreadyExistsError,
    ScriptNotFoundError,
    SieveSyntaxError,
)
from roundcube_managesieve_bridge.roundcube.models import (
    FormCapabilities,
    JsonActionResponse,
    RoundcubeEnv,
    RuleSummary,
    ScriptSet,
    SieveDiagnostic,
)
from roundcube_managesieve_bridge.roundcube.parser import (
    is_login_form_page,
    parse_filter_sets,
    parse_form_capabilities,
    parse_json_response,
    parse_login_page,
    parse_raw_script_textarea,
    parse_rule_list_from_exec,
)
from roundcube_managesieve_bridge.security import (
    SecretCredentials,
    is_loopback_host,
)
from roundcube_managesieve_bridge.sieve import (
    ROUNDCUBE_FORM_EXTENSIONS,
    LoweringContext,
    RoundcubeRule,
    SieveCompileError,
    compile_sieve_to_rules,
    encode_rule_form,
    parse_filter_form_html,
    serialise_rules_to_sieve,
)

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")


class UpstreamBackend(Protocol):
    """Protocol implemented by the Roundcube adapter for session tests."""

    @property
    def env(self) -> RoundcubeEnv: ...

    async def authenticate(self, credentials: SecretCredentials) -> None: ...

    async def list_scripts(self) -> list[ScriptSet]: ...

    async def get_script(self, name: str) -> str: ...

    async def put_script(self, name: str, body: str) -> None: ...

    async def check_script(self, body: str) -> None: ...

    async def set_active(self, name: str) -> None: ...

    async def delete_script(self, name: str) -> None: ...

    async def rename_script(self, old_name: str, new_name: str) -> None: ...

    async def have_space(self, name: str, size: int) -> None: ...

    async def keep_alive(self) -> None: ...

    async def probe_extensions(self) -> set[str]: ...

    async def logout(self) -> None: ...

    async def close(self) -> None: ...


def _normalise_base_url(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/" if "/" in path else "/"
    return urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


class RoundcubeClient:
    """Per-session async Roundcube HTTP/HTML/JSON client."""

    def __init__(
        self,
        config: BridgeConfig,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._base_url = _normalise_base_url(config.roundcube_url)
        self._active_base_url = self._base_url
        self._env = RoundcubeEnv()
        self._form_caps: FormCapabilities | None = None
        self._credentials: SecretCredentials | None = None

        verify: ssl.SSLContext | bool = True
        if config.upstream_ca_bundle is not None:
            verify = ssl.create_default_context(
                cafile=str(config.upstream_ca_bundle)
            )

        parsed_base = urlparse(self._base_url)
        use_env_proxy = not is_loopback_host(parsed_base.hostname or "")

        self._http = httpx.AsyncClient(
            follow_redirects=False,
            timeout=config.request_timeout,
            verify=verify,
            headers={"User-Agent": "Roundcube-ManageSieve-Bridge/0.1"},
            transport=transport,
            trust_env=use_env_proxy,
        )

    @property
    def env(self) -> RoundcubeEnv:
        """Return the latest parsed ``RoundcubeEnv``."""
        return self._env

    async def close(self) -> None:
        """Close the underlying ``httpx.AsyncClient``."""
        await self._http.aclose()

    async def authenticate(self, credentials: SecretCredentials) -> None:
        """Authenticate against Roundcube and capture initial session state."""
        self._credentials = credentials
        self._http.cookies.clear()
        self._active_base_url = self._base_url
        self._form_caps = None

        try:
            login_resp = await self._http.get(
                self._active_base_url,
                params={"_task": "login"},
            )
            login_resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise RoundcubeError(
                f"Failed to reach Roundcube login page: {exc}"
            ) from exc

        login_data = parse_login_page(login_resp.text)
        form_data: dict[str, str] = {
            "_token": login_data.token,
            "_task": "login",
            "_action": "login",
            "_timezone": "_default_",
            "_url": "_task=settings&_action=plugin.managesieve",
            "_user": credentials.username,
            "_pass": credentials.password_text(),
        }
        if self._config.roundcube_host:
            form_data["_host"] = self._config.roundcube_host
        elif login_data.host:
            form_data["_host"] = login_data.host

        try:
            post_resp = await self._http.post(
                self._active_base_url,
                params={"_task": "login"},
                data=form_data,
            )
        except httpx.HTTPError as exc:
            raise RoundcubeError(
                f"Failed to submit Roundcube login: {exc}"
            ) from exc

        if post_resp.status_code not in (302, 303):
            raise RoundcubeAuthError("Authentication failed")

        location = post_resp.headers.get("Location", "")
        resolved = urljoin(self._active_base_url, location)
        if "_task=login" in resolved:
            raise RoundcubeAuthError("Authentication failed")

        self._active_base_url = _normalise_base_url(resolved)

        # Follow redirect (or load managesieve directly) to capture token & env
        try:
            ms_resp = await self._http.get(
                self._active_base_url,
                params={
                    "_task": "settings",
                    "_action": "plugin.managesieve",
                },
            )
        except httpx.HTTPError as exc:
            raise RoundcubeError(
                f"Failed to load Roundcube managesieve page: {exc}"
            ) from exc

        if ms_resp.status_code in (302, 303, 401, 403) or is_login_form_page(
            ms_resp.text
        ):
            raise RoundcubeAuthError("Authentication failed")

        env, _ = parse_filter_sets(ms_resp.text)
        self._env = env
        if env.filter_conn_error:
            raise RoundcubeUpstreamSieveError(
                "Roundcube failed to reach mail server Sieve backend"
            )

    async def _with_relogin(self, operation: Callable[[], Awaitable[_T]]) -> _T:
        try:
            return await operation()
        except RoundcubeSessionExpiredError:
            if self._credentials is None:
                raise
            _LOGGER.info(
                "Roundcube session expired; attempting transparent re-login."
            )
            try:
                await self.authenticate(self._credentials)
            except RoundcubeError as exc:
                raise RoundcubeSessionExpiredError(
                    "Upstream Roundcube session expired"
                ) from exc
            return await operation()

    async def _get_html(self, params: dict[str, str]) -> httpx.Response:
        try:
            resp = await self._http.get(self._active_base_url, params=params)
        except httpx.HTTPError as exc:
            raise RoundcubeError(f"Roundcube GET failed: {exc}") from exc

        if resp.status_code in (401, 403):
            raise RoundcubeSessionExpiredError("Session unauthorised")
        if resp.status_code in (302, 303):
            loc = resp.headers.get("Location", "")
            if "_task=login" in loc or "_err=session" in loc:
                raise RoundcubeSessionExpiredError(
                    "Session redirected to login"
                )
            raise RoundcubeError(f"Unexpected redirect to {loc!r}")
        if resp.status_code >= 400:
            raise RoundcubeError(f"Roundcube returned HTTP {resp.status_code}")
        if is_login_form_page(resp.text):
            raise RoundcubeSessionExpiredError("Session returned login form")
        return resp

    async def _post_json(
        self,
        action: str,
        data: Mapping[str, str] | Sequence[tuple[str, str]],
        task: str = "settings",
    ) -> JsonActionResponse:
        token = self._env.request_token or ""
        base_items = (
            list(data.items()) if isinstance(data, Mapping) else list(data)
        )
        payload: list[tuple[str, str]] = [
            *base_items,
            ("_task", task),
            ("_action", action),
            ("_remote", "1"),
            ("_token", token),
        ]
        try:
            resp = await self._http.post(
                self._active_base_url,
                params={"_task": task, "_action": action},
                content=urlencode(payload),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-Roundcube-Request": token,
                },
            )
        except httpx.HTTPError as exc:
            raise RoundcubeError(f"Roundcube POST failed: {exc}") from exc

        if resp.status_code in (401, 403):
            raise RoundcubeSessionExpiredError("Session or CSRF rejected")
        if resp.status_code in (302, 303):
            loc = resp.headers.get("Location", "")
            if "_task=login" in loc or "_err=session" in loc:
                raise RoundcubeSessionExpiredError(
                    "Session redirected to login"
                )
            raise RoundcubeError(f"Unexpected redirect to {loc!r}")
        if resp.status_code >= 400:
            raise RoundcubeError(f"Roundcube returned HTTP {resp.status_code}")

        parsed = parse_json_response(resp.content)
        if parsed.is_session_expired:
            raise RoundcubeSessionExpiredError("Roundcube session_error")
        if parsed.env.request_token:
            self._env.request_token = parsed.env.request_token
        return parsed

    async def _list_scripts_once(self) -> list[ScriptSet]:
        resp = await self._get_html(
            {"_task": "settings", "_action": "plugin.managesieve"}
        )
        env, sets = parse_filter_sets(resp.text)
        self._env = env
        if env.filter_conn_error:
            raise RoundcubeUpstreamSieveError(
                "Roundcube failed to reach mail server Sieve backend"
            )
        return sets

    async def list_scripts(self) -> list[ScriptSet]:
        """Return all Sieve script sets and their active status."""
        return await self._with_relogin(self._list_scripts_once)

    async def get_script(self, name: str) -> str:
        """Download and return the raw text of script *name*."""

        async def _op() -> str:
            sets = await self._list_scripts_once()
            if not any(s.name == name for s in sets):
                raise ScriptNotFoundError(f"Script {name!r} does not exist")

            if "download_set" not in self._env.disabled_actions:
                resp = await self._get_html(
                    {
                        "_task": "settings",
                        "_action": "plugin.managesieve-action",
                        "_act": "setget",
                        "_set": name,
                        "_token": self._env.request_token or "",
                    }
                )
                disp = resp.headers.get("Content-Disposition", "")
                if "attachment" not in disp.lower():
                    raise ScriptNotFoundError(f"Script {name!r} does not exist")
                return resp.text

            if self._env.raw_sieve_editor:
                resp = await self._get_html(
                    {
                        "_task": "settings",
                        "_action": "plugin.managesieve-action",
                        "_framed": "1",
                        "_nav": "hide",
                        "_seteditraw": "1",
                        "_set": name,
                    }
                )
                return parse_raw_script_textarea(resp.text)

            if self._config.raw_editor_fallback == "rules":
                return await self._get_script_via_rules(name)

            raise RawEditorDisabledError(
                "Roundcube raw Sieve editor and download are disabled"
            )

        return await self._with_relogin(_op)

    async def _create_empty_set(self, name: str) -> None:
        res = await self._post_json(
            "plugin.managesieve-save",
            {"_newset": "1", "_name": name, "_from": "none"},
        )
        if 'managesieve_updatelist("setadd"' not in res.exec_js:
            msg = (
                res.display_messages[0][0]
                if res.display_messages
                else "Unable to create filter set"
            )
            raise RoundcubeError(msg)

    async def _save_raw(self, name: str, body: str) -> None:
        normalised_lf = body.replace("\r\n", "\n")
        res = await self._post_json(
            "plugin.managesieve-saveraw",
            {"_set": name, "rawsetcontent": normalised_lf},
        )
        if res.env.sieve_errors:
            fallback = (
                res.display_messages[0][0]
                if res.display_messages
                else "Sieve syntax error"
            )
            raise SieveSyntaxError(res.env.sieve_errors, fallback)

        has_error_msg = any(
            lvl in ("error", "warning") for _, lvl in res.display_messages
        )
        if has_error_msg or (
            'managesieve_updatelist("refresh"' not in res.exec_js
            and "confirmation" not in res.exec_js
        ):
            err_text = (
                res.display_messages[0][0]
                if res.display_messages
                else "Unable to save filter"
            )
            raise SieveSyntaxError([], err_text)

    async def _delete_raw(self, name: str) -> None:
        res = await self._post_json(
            "plugin.managesieve-action",
            {"_act": "setdel", "_set": name},
        )
        if 'managesieve_updatelist("setdel"' not in res.exec_js:
            msg = (
                res.display_messages[0][0]
                if res.display_messages
                else "Unable to delete filter set"
            )
            raise RoundcubeError(msg)

    async def _set_active_raw(self, name: str) -> None:
        res = await self._post_json(
            "plugin.managesieve-action",
            {"_act": "setact", "_set": name},
        )
        if (
            'managesieve_updatelist("setact"' not in res.exec_js
            or '"active":true' not in res.exec_js
        ):
            msg = (
                res.display_messages[0][0]
                if res.display_messages
                else "Unable to activate filter set"
            )
            raise RoundcubeError(msg)

    async def _ensure_form_caps(self) -> FormCapabilities:
        if self._form_caps is not None:
            return self._form_caps
        resp = await self._get_html(
            {
                "_task": "settings",
                "_action": "plugin.managesieve-action",
                "_framed": "1",
                "_nav": "hide",
            }
        )
        self._form_caps = parse_form_capabilities(resp.text)
        return self._form_caps

    async def _compile_for_roundcube(self, body: str) -> list[RoundcubeRule]:
        caps = await self._ensure_form_caps()
        exts = set(caps.extensions & ROUNDCUBE_FORM_EXTENSIONS)
        exts.update({"comparator-i;octet", "comparator-i;ascii-casemap"})
        if "imap4flags" in exts:
            exts.add("imapflags")
        if "enotify" in exts:
            exts.add("notify")
        ctx = LoweringContext(
            supported_extensions=frozenset(exts),
            disabled_actions=self._env.disabled_actions,
            redirect_domains=caps.redirect_domains,
            notify_methods=caps.notify_methods,
        )
        try:
            return compile_sieve_to_rules(body, ctx)
        except SieveCompileError as exc:
            diag = SieveDiagnostic(line=exc.line, message=exc.message)
            raise SieveSyntaxError([diag], str(exc)) from exc

    async def _list_rules(self, name: str) -> list[RuleSummary]:
        res = await self._post_json(
            "plugin.managesieve-action",
            {"_act": "list", "_set": name},
        )
        return parse_rule_list_from_exec(res.exec_js)

    async def _fetch_rule_form(
        self, name: str, fid: int, default_name: str
    ) -> RoundcubeRule:
        resp = await self._get_html(
            {
                "_task": "settings",
                "_action": "plugin.managesieve-action",
                "_framed": "1",
                "_nav": "hide",
                "_set": name,
                "_fid": str(fid),
            }
        )
        return parse_filter_form_html(resp.text, default_name=default_name)

    async def _get_script_via_rules(self, name: str) -> str:
        summaries = await self._list_rules(name)
        if not summaries:
            return ""
        rules = [
            await self._fetch_rule_form(name, item.fid, item.name)
            for item in summaries
        ]
        return serialise_rules_to_sieve(rules)

    async def _save_rule(
        self,
        name: str,
        rule: RoundcubeRule,
        *,
        fid: int | None = None,
    ) -> None:
        caps = await self._ensure_form_caps()
        pairs = encode_rule_form(
            name,
            rule,
            fid=fid,
            redirect_domains=caps.redirect_domains,
        )
        res = await self._post_json("plugin.managesieve-save", pairs)
        has_error = any(
            lvl in ("error", "warning") for _, lvl in res.display_messages
        )
        ok_exec = (
            'managesieve_updatelist("add"' in res.exec_js
            or 'managesieve_updatelist("update"' in res.exec_js
        )
        if has_error or not ok_exec:
            msg = (
                res.display_messages[0][0]
                if res.display_messages
                else f"Unable to save rule {rule.name!r}"
            )
            raise RoundcubeError(msg)

    async def _delete_rule(self, name: str, fid: int) -> None:
        res = await self._post_json(
            "plugin.managesieve-action",
            {"_act": "delete", "_set": name, "_fid": str(fid)},
        )
        if 'managesieve_updatelist("del"' not in res.exec_js:
            msg = (
                res.display_messages[0][0]
                if res.display_messages
                else f"Unable to delete rule {fid}"
            )
            raise RoundcubeError(msg)

    async def _copy_set(self, source: str, target: str) -> None:
        res = await self._post_json(
            "plugin.managesieve-save",
            {
                "_newset": "1",
                "_name": target,
                "_from": "set",
                "_copy": source,
            },
        )
        if 'managesieve_updatelist("setadd"' not in res.exec_js:
            msg = (
                res.display_messages[0][0]
                if res.display_messages
                else "Unable to copy filter set"
            )
            raise RoundcubeError(msg)

    async def _populate_set_rules(
        self, name: str, rules: list[RoundcubeRule]
    ) -> None:
        for rule in rules:
            await self._save_rule(name, rule, fid=None)

    async def _sync_rules_in_place(
        self, name: str, rules: list[RoundcubeRule]
    ) -> None:
        existing = await self._list_rules(name)
        for fid in range(len(existing) - 1, len(rules) - 1, -1):
            await self._delete_rule(name, fid)

        overlap = min(len(existing), len(rules))
        current_names = [item.name for item in existing[:overlap]]
        for idx in range(overlap):
            desired = rules[idx]
            # Avoid Roundcube 'ruleexist' error if desired.name is currently
            # held by a later slot that has not been updated yet.
            for later in range(idx + 1, overlap):
                if current_names[later] == desired.name:
                    temp_rule_name = f"__rcb_ren_{secrets.token_hex(4)}"
                    later_rule = await self._fetch_rule_form(
                        name, later, current_names[later]
                    )
                    renamed = RoundcubeRule(
                        name=temp_rule_name,
                        enabled=later_rule.enabled,
                        join=later_rule.join,
                        tests=later_rule.tests,
                        actions=later_rule.actions,
                    )
                    await self._save_rule(name, renamed, fid=later)
                    current_names[later] = temp_rule_name
            await self._save_rule(name, desired, fid=idx)
            current_names[idx] = desired.name

        for idx in range(overlap, len(rules)):
            await self._save_rule(name, rules[idx], fid=None)

    async def _put_script_via_rules(
        self,
        name: str,
        body: str,
        sets: list[ScriptSet],
    ) -> None:
        rules = await self._compile_for_roundcube(body)
        existing_set = next((s for s in sets if s.name == name), None)

        if existing_set is None:
            if "new_set" in self._env.disabled_actions:
                raise RoundcubeError(
                    "Unable to create new script: new_set is disabled in "
                    "Roundcube"
                )
            await self._create_empty_set(name)
            try:
                await self._populate_set_rules(name, rules)
            except Exception:
                try:
                    await self._delete_raw(name)
                except Exception:
                    _LOGGER.debug(
                        "Rollback delete failed for %r", name, exc_info=True
                    )
                raise
            return

        can_stage = (
            not self._env.no_set_list
            and "new_set" not in self._env.disabled_actions
            and "delete_set" not in self._env.disabled_actions
            and (
                not existing_set.active
                or "enable_disable_set" not in self._env.disabled_actions
            )
        )
        if not can_stage:
            await self._sync_rules_in_place(name, rules)
            return

        temp_name = f"__rcbridge_tmp_{secrets.token_hex(6)}"
        try:
            await self._create_empty_set(temp_name)
        except RoundcubeError:
            _LOGGER.debug(
                "Staging set creation failed; falling back to in-place sync",
                exc_info=True,
            )
            await self._sync_rules_in_place(name, rules)
            return

        try:
            await self._populate_set_rules(temp_name, rules)
            if existing_set.active:
                await self._set_active_raw(temp_name)
                await self._delete_raw(name)
                await self._copy_set(temp_name, name)
                await self._set_active_raw(name)
                await self._delete_raw(temp_name)
            else:
                await self._delete_raw(name)
                await self._copy_set(temp_name, name)
                await self._delete_raw(temp_name)
        except Exception:
            try:
                sets_now = await self._list_scripts_once()
                if any(s.name == temp_name for s in sets_now) and any(
                    s.name == name for s in sets_now
                ):
                    await self._delete_raw(temp_name)
            except Exception:
                _LOGGER.debug(
                    "Cleanup delete failed for %r", temp_name, exc_info=True
                )
            raise

    async def put_script(self, name: str, body: str) -> None:
        """Upload or overwrite Sieve script *name* atomically."""
        if len(name) == 0 or len(name) > 128:
            raise RoundcubeError("Script name length invalid")
        if len(body.encode("utf-8")) > self._config.max_script_size:
            raise RoundcubeError("Script exceeds maximum size")

        async def _op() -> None:
            sets = await self._list_scripts_once()
            if not self._env.raw_sieve_editor:
                if self._config.raw_editor_fallback == "rules":
                    await self._put_script_via_rules(name, body, sets)
                    return
                raise RawEditorDisabledError(
                    "Roundcube raw Sieve editor is disabled on server"
                )
            already_exists = any(s.name == name for s in sets)
            if not already_exists:
                await self._create_empty_set(name)
            try:
                await self._save_raw(name, body)
            except Exception:
                if not already_exists:
                    try:
                        await self._delete_raw(name)
                    except Exception:
                        _LOGGER.debug(
                            "Rollback delete failed for %r", name, exc_info=True
                        )
                raise

        await self._with_relogin(_op)

    async def check_script(self, body: str) -> None:
        """Validate Sieve script syntax via temporary Roundcube set."""
        if len(body.encode("utf-8")) > self._config.max_script_size:
            raise RoundcubeError("Script exceeds maximum size")

        async def _op() -> None:
            await self._list_scripts_once()
            if not self._env.raw_sieve_editor:
                if self._config.raw_editor_fallback != "rules":
                    raise RawEditorDisabledError(
                        "Roundcube raw Sieve editor is disabled on server"
                    )
                rules = await self._compile_for_roundcube(body)
                if (
                    "new_set" in self._env.disabled_actions
                    or "delete_set" in self._env.disabled_actions
                ):
                    return
                temp_name = f"__rcbridge_chk_{secrets.token_hex(6)}"
                await self._create_empty_set(temp_name)
                try:
                    await self._populate_set_rules(temp_name, rules)
                finally:
                    try:
                        await self._delete_raw(temp_name)
                    except Exception:
                        _LOGGER.debug(
                            "Cleanup delete failed for %r",
                            temp_name,
                            exc_info=True,
                        )
                return
            if (
                "new_set" in self._env.disabled_actions
                or "delete_set" in self._env.disabled_actions
            ):
                raise RoundcubeError(
                    "CHECKSCRIPT unavailable: set creation/deletion disabled "
                    "in Roundcube"
                )
            temp_name = f"__rcbridge_chk_{secrets.token_hex(6)}"
            await self._create_empty_set(temp_name)
            try:
                await self._save_raw(temp_name, body)
            finally:
                try:
                    await self._delete_raw(temp_name)
                except Exception:
                    _LOGGER.debug(
                        "Cleanup delete failed for %r",
                        temp_name,
                        exc_info=True,
                    )

        await self._with_relogin(_op)

    async def set_active(self, name: str) -> None:
        """Activate *name*, or deactivate all scripts when *name* is ``''``."""

        async def _op() -> None:
            sets = await self._list_scripts_once()
            if name == "":
                active = next((s for s in sets if s.active), None)
                if active is None:
                    return
                res = await self._post_json(
                    "plugin.managesieve-action",
                    {"_act": "deact", "_set": active.name},
                )
                if 'managesieve_updatelist("setact"' not in res.exec_js:
                    raise RoundcubeError("Unable to deactivate filter set")
                return

            if not any(s.name == name for s in sets):
                raise ScriptNotFoundError(f"Script {name!r} does not exist")
            await self._set_active_raw(name)

        await self._with_relogin(_op)

    async def delete_script(self, name: str) -> None:
        """Delete inactive script *name*, enforcing RFC 5804 active guard."""

        async def _op() -> None:
            sets = await self._list_scripts_once()
            target = next((s for s in sets if s.name == name), None)
            if target is None:
                raise ScriptNotFoundError(f"Script {name!r} does not exist")
            if target.active:
                raise ScriptActiveError("Active script cannot be deleted")
            await self._delete_raw(name)

        await self._with_relogin(_op)

    async def rename_script(self, old_name: str, new_name: str) -> None:
        """Rename *old_name* to *new_name* via server-side copy + delete."""
        if len(new_name) == 0 or len(new_name) > 128:
            raise RoundcubeError("Target script name length invalid")

        async def _op() -> None:
            sets = await self._list_scripts_once()
            old_set = next((s for s in sets if s.name == old_name), None)
            if old_set is None:
                raise ScriptNotFoundError(
                    f"Old script {old_name!r} does not exist"
                )
            if any(s.name == new_name for s in sets):
                raise ScriptAlreadyExistsError(
                    "Target script name already exists"
                )

            res = await self._post_json(
                "plugin.managesieve-save",
                {
                    "_newset": "1",
                    "_name": new_name,
                    "_from": "set",
                    "_copy": old_name,
                },
            )
            if 'managesieve_updatelist("setadd"' not in res.exec_js:
                raise RoundcubeError("Unable to copy filter set")

            if old_set.active:
                try:
                    await self._set_active_raw(new_name)
                except Exception:
                    try:
                        await self._delete_raw(new_name)
                    except Exception:
                        _LOGGER.debug(
                            "Rollback delete failed for %r",
                            new_name,
                            exc_info=True,
                        )
                    raise

            await self._delete_raw(old_name)

        await self._with_relogin(_op)

    async def have_space(self, name: str, size: int) -> None:
        """Validate script name and size quota against bridge limits."""
        if len(name) == 0 or len(name) > 128:
            raise RoundcubeError("Script name length invalid")
        if size < 0 or size > self._config.max_script_size:
            raise RoundcubeError("Script exceeds maximum allowed size")
        await self.keep_alive()

    async def keep_alive(self) -> None:
        """Send a lightweight keep-alive ping to Roundcube."""

        async def _op() -> None:
            await self._post_json("keep-alive", {}, task="utils")

        await self._with_relogin(_op)

    async def probe_extensions(self) -> set[str]:
        """Inspect Roundcube's filter editor HTML for Sieve extensions."""

        async def _op() -> set[str]:
            self._form_caps = None
            caps = await self._ensure_form_caps()
            return set(caps.extensions)

        return await self._with_relogin(_op)

    async def logout(self) -> None:
        """Best-effort Roundcube logout and HTTP client teardown."""
        try:
            if self._env.request_token:
                await self._http.get(
                    self._active_base_url,
                    params={
                        "_task": "logout",
                        "_token": self._env.request_token,
                    },
                    timeout=5.0,
                )
        except httpx.HTTPError:
            pass
        finally:
            await self.close()
