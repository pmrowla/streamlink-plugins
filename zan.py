# -*- coding: utf-8 -*-
"""zan-live.com streamlink plugin.

Requires valid Z-aN account and event tickets.
"""

import logging
import re
import threading
import time
import urllib.parse

from streamlink.plugin import (
    Plugin,
    PluginError,
    pluginargument,
    pluginmatcher,
)
from streamlink.plugin.api import useragents, validate
from streamlink.stream.hls import HLSStream

log = logging.getLogger(__name__)

REFRESH_INTERVAL = 300.0


@pluginmatcher(
    re.compile(
        r"https://(www\.)?zan-live\.com/([^/]+/)?live/play/(?P<ticket_id>[^/]+)/(?P<live_id>[^/]+)"
    )
)
@pluginargument(
    "email",
    metavar="EMAIL",
    requires=["password"],
    help="The email associated with your Z-aN account.",
    required=True,
)
@pluginargument(
    "password",
    sensitive=True,
    metavar="PASSWORD",
    help="Account password to use with --zan-email.",
)
class Zan(Plugin):

    _BASE_URL = "https://www.zan-live.com"
    _LOGIN_URL = f"{_BASE_URL}/auth/login"
    _PLAY_URL = f"{_BASE_URL}/live/play/{{ticket_id}}/{{live_id}}"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.session.http.headers.update(
            {
                "Origin": self._BASE_URL,
                "Referer": self._BASE_URL,
                "User-Agent": useragents.CHROME,
            }
        )
        self._authed = False
        self._variant_map: dict[str, str] = {}
        self._refreshed_at = time.time()
        self._lock = threading.Lock()
        self._last_login_at = 0.0
        self._install_refresh_hook()

    def _install_refresh_hook(self):
        """Keep HLS URLs valid: the play page hands out a short-lived CDN session."""

        http = self.session.http
        original_request = http.request
        plugin = self

        def request(method, url, *args, **kwargs):
            name = url.split("?")[0].rsplit("/", 1)[-1]
            if name.endswith(".m3u8"):
                if time.time() - plugin._refreshed_at > REFRESH_INTERVAL:
                    try:
                        with plugin._lock:
                            plugin._refresh()
                    except Exception as exc:
                        log.warning("Z-aN URL refresh failed: %s", exc)
                mapped = plugin._variant_map.get(name)
                if mapped:
                    url = mapped
            try:
                response = original_request(method, url, *args, **kwargs)
            except Exception as exc:
                response = getattr(exc, "response", None)
                if (
                    response is None
                    or getattr(response, "status_code", None) != 403
                    or "zan-live.com" not in (urllib.parse.urlparse(url).hostname or "")
                ):
                    raise
            if getattr(response, "status_code", None) != 403:
                return response
            if "zan-live.com" not in (urllib.parse.urlparse(url).hostname or ""):
                return response
            try:
                with plugin._lock:
                    plugin._refresh()
                replacement = plugin._variant_map.get(name) or url
                response.close()
                log.info("Z-aN 403 on %s, retrying with a refreshed URL", name)
                return original_request(method, replacement, *args, **kwargs)
            except Exception as exc:
                log.warning("Z-aN URL refresh failed: %s", exc)
                raise

        http.request = request

    def _login(self, force: bool = False):
        if self._authed:
            return
        now = time.time()
        if not force and now - self._last_login_at < 60:
            raise PluginError("Z-aN login throttled; keeping the current session")
        self._last_login_at = now
        csrf = ""
        for input_tag in self.session.http.get(
            self._LOGIN_URL,
            schema=validate.Schema(
                validate.parse_html(),
                validate.xml_findall(".//input[@name='_csrf']")
            )
        ):
            csrf = input_tag.get("value", "")
        email = self.options.get("email")
        password = self.options.get("password")
        data = {
            "mailAddress": email,
            "password": password,
            "isPersistentLogin": "1",
            "__submit__": "Log In",
            "_csrf": csrf,
        }
        self.session.http.post(self._LOGIN_URL, data=data)
        if not self.session.http.cookies.get("Z-aN_sid"):
            raise PluginError("Z-aN login failed")
        log.info(f"Logged into Z-aN as {email}")
        self._authed = True

    def _read_live_url(self) -> str:
        url = self._PLAY_URL.format(
            ticket_id=self.match.group("ticket_id"),
            live_id=self.match.group("live_id"),
        )
        live_url = ""
        for meta_tag in self.session.http.get(
            url,
            schema=validate.Schema(
                validate.parse_html(),
                validate.xml_findall(".//meta[@name='live-url']"),
            ),
        ):
            live_url = meta_tag.get("content", "")
        return live_url

    def _refresh(self):
        """Re-read the play page; only log in again when the session was dropped."""

        live_url = ""
        try:
            live_url = self._read_live_url()
        except Exception as exc:
            log.info("Z-aN play page refresh failed, logging in again: %s", exc)
        if not live_url:
            self._authed = False
            self._login()
            live_url = self._read_live_url()
        mapping: dict[str, str] = {}
        if live_url:
            mapping["index.m3u8"] = live_url
            text = self.session.http.get(live_url).text
            base = live_url.rsplit("/", 1)[0] + "/"
            for match in re.finditer(r"#EXT-X-STREAM-INF:[^\n]*\n([^\n#]+)", text):
                uri = match.group(1).strip()
                name = uri.split("?")[0].rsplit("/", 1)[-1]
                mapping[name] = urllib.parse.urljoin(base, uri)
        self._variant_map = mapping
        self._refreshed_at = time.time()
        log.info("Refreshed Z-aN stream URLs (%d variants)", len(mapping))

    def get_title(self):
        return self.title

    def _get_streams(self):
        last_error = None
        for attempt in range(3):
            try:
                self._login(force=True)
                break
            except Exception as exc:
                last_error = exc
                log.warning("Z-aN login failed (attempt %d), retrying: %s", attempt + 1, exc)
                time.sleep(5)
        else:
            raise PluginError("Z-an login failed") from last_error
        live_url = self._read_live_url()
        playlist = {}
        if live_url:
            log.debug(f"Got live-url {live_url}")
            playlist.update(
                HLSStream.parse_variant_playlist(
                    self.session,
                    live_url,
                )
            )
        return playlist


__plugin__ = Zan
