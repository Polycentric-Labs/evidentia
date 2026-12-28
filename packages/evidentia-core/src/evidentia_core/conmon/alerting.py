"""CONMON daemon alerting (v0.9.3 P1.2).

Plug-point for the v0.9.3 P1.1 daemon's ``on_due_soon`` /
``on_overdue`` callback hooks. Defines:

- :class:`AlertChannel` Protocol — what a sender (SMTP, webhook,
  custom) must implement.
- :class:`AlertDeduper` — file-backed dedup state so the same
  (cadence_slug, state) doesn't spam a channel on every poll.
- :func:`make_alert_handler` — wires a list of channels + a
  deduper into a single :class:`CycleHandler` suitable for
  :func:`evidentia_core.conmon.daemon.run_daemon`.

- :func:`resolve_secret` — secret-handling helper enforcing the
  file > env > error precedence per the v0.9.3 cycle-open sign-off.
  Never accepts secrets as positional arguments; callers MUST go
  through this resolver.

Reference implementations of :class:`AlertChannel` for SMTP and
generic HTTP webhook live in ``evidentia_integrations.alerting.*``.
Operators implementing their own channel just need a callable
matching the Protocol signature.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

from evidentia_core.audit import EventAction, EventOutcome, get_logger
from evidentia_core.conmon.calendar import DEPRECATED_SLUG_ALIASES, resolve_slug_alias
from evidentia_core.conmon.daemon import CycleHandler, CycleObservation
from evidentia_core.schema_version import NewerFormatError, refuse_newer_format
from evidentia_core.security.atomic_write import atomic_write_text

_log = get_logger("evidentia_core.conmon.alerting")

DEFAULT_SUPPRESSION_HOURS = 24
"""Suppression window per slug, state and channel. Within this window,
repeat detections of the same cycle in the same state will be suppressed.
24 hours matches the cadence at which an operator workday
naturally surfaces missed alerts — finer windows risk spam, longer
windows risk silent transitions."""


# ── secret resolution ─────────────────────────────────────────────


def resolve_secret(
    file_arg: Path | None,
    env_var: str,
    purpose: str,
) -> str:
    """Resolve a secret per the file > env > error precedence.

    Secrets MUST come from a file or env var, never a CLI
    positional/option value. This helper enforces the contract
    centrally so every channel uses the same path.

    Resolution precedence:

    1. ``file_arg`` (if provided): read + strip; the file's
       permissions are the operator's responsibility (typically
       chmod 600 + ACL on the deploy host).
    2. ``env_var`` (if set + non-empty): used directly.
    3. Raises :class:`ValueError` with a clear message naming
       both options.

    Args:
        file_arg: Optional path passed via ``--*-file`` CLI flag.
        env_var: Environment variable name to fall back to.
        purpose: Human-readable description for error messages
            (e.g., ``"SMTP password"`` or ``"webhook HMAC secret"``).

    Returns:
        The secret value (whitespace-stripped).

    Raises:
        ValueError: If neither source resolves to a non-empty value.
        OSError: If the file path is provided but unreadable.
    """
    if file_arg is not None:
        # File path operator-controlled; trust it.
        value = file_arg.read_text(encoding="utf-8").strip()
        if not value:
            raise ValueError(f"{purpose}: file {file_arg} is empty")
        return value

    env_value = os.environ.get(env_var, "").strip()
    if env_value:
        return env_value

    raise ValueError(
        f"{purpose}: provide via --*-file flag or {env_var} env var; CLI value flags are not accepted for secrets"
    )


# ── alert channel protocol ────────────────────────────────────────


class AlertChannel(Protocol):
    """Concrete sender interface. SMTP + webhook implementations
    live in evidentia_integrations.alerting.*."""

    name: str
    """Channel identifier for audit events and for the dedup state
    ('smtp', 'webhook', operator-custom). Give each channel of a
    handler its own name: channels that share one count as notified
    only when all of them delivered."""

    def dispatch(self, obs: CycleObservation) -> None:
        """Send one alert. Raise when it was not delivered: the
        failure is logged, the other channels still get theirs, and
        the next poll tries this channel again."""


# ── deduplication ─────────────────────────────────────────────────


@dataclass(frozen=True)
class AlertDedupEntry:
    """One alert that went out."""

    slug: str
    state: str
    channel: str | None
    """``None`` in an entry of an earlier version, which did not record
    the channel. Such an entry stands for every channel."""
    last_dispatched: datetime


@dataclass(frozen=True)
class AlertDedupListing:
    """What a dedup file holds, newest alert first."""

    entries: list[AlertDedupEntry]
    unreadable_records: int = 0
    """Entries that were left out because their key or time makes no sense."""
    file_unreadable: bool = False
    """The file as a whole is damaged or cannot be opened."""


def _read_state_file(file: Path) -> dict[object, object]:
    """Return the entries as they are in the file.

    Raises:
        NewerFormatError: A later version of Evidentia wrote the file.
        OSError: The file cannot be opened.
        ValueError: The file is damaged.
    """
    raw = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{file} does not hold a JSON object")
    refuse_newer_format(raw, str(file))
    raw.pop("schema_version", None)
    return raw


def _parse_state(raw: dict[object, object]) -> tuple[dict[str, datetime], int]:
    """Return the entries under the current slugs, and how many could not be read."""
    out: dict[str, datetime] = {}
    former: dict[str, datetime] = {}
    unreadable = 0
    for key, sent_text in raw.items():
        try:
            if not isinstance(key, str) or not isinstance(sent_text, str):
                raise ValueError("an entry has a text and a time")
            sent = datetime.fromisoformat(sent_text)
        except ValueError:
            unreadable += 1
            continue
        slug, _, rest = key.partition("|")
        if slug in DEPRECATED_SLUG_ALIASES:
            former[f"{DEPRECATED_SLUG_ALIASES[slug]}|{rest}"] = sent
        else:
            out[key] = sent
    # An entry under the current slug wins over one from before the rename.
    return former | out, unreadable


@dataclass
class AlertDeduper:
    """File-backed suppression window per slug, state and channel.

    State file format (JSON, atomic-write via temp + rename):

        {
          "nist-800-53-rev5-ca7|overdue|smtp": "2026-05-16T03:00:00+00:00",
          ...
        }

    An entry without a channel comes from an earlier version or from a
    caller that named none. It stands for every channel.

    Operators can inspect the state file directly; the daemon
    re-reads it each call so external edits propagate.

    Concurrency (v0.9.4 P1.1 closes F-V93-Q3 HIGH): by default
    (``use_lock=False``) ``mark_dispatched`` does a non-atomic
    read-modify-write on the state file. Pass ``use_lock=True`` to
    serialize concurrent dispatchers via
    :class:`evidentia_core.security.FileLock` on a sidecar
    ``<state_file>.lock`` file. ``should_suppress`` is a read-only
    check and remains unlocked (eventual consistency is acceptable
    for "should I bother dispatching?" decisions).
    """

    state_file: Path
    suppression: timedelta
    # v0.9.4 Step 5.A F-V94-Q7 closure: mark concurrency-control
    # fields kw_only=True so legacy positional callers
    # (state_file, suppression) can never accidentally bind values
    # to use_lock / lock_timeout_seconds. Python 3.10+ dataclass
    # kw_only field support.
    use_lock: bool = field(default=False, kw_only=True)
    lock_timeout_seconds: float = field(default=5.0, kw_only=True)
    # v0.9.5 F-V93-Q4 closure: cache the parsed state dict + the
    # underlying file's mtime_ns. On the hot path
    # (should_suppress + mark_dispatched fire ~once per cycle, per
    # cadence, per channel; a 7-cadence/3-channel daemon = 21
    # _load_state calls per poll), re-reading + re-parsing the
    # JSON every call is wasteful. The cache returns the prior
    # dict iff the file's mtime hasn't changed. The cache is
    # invalidated on file-not-found OR on mtime advance. NOT
    # frozen at first load — a subprocess editing the state file
    # advances mtime + we re-read.
    _cache_mtime_ns: int | None = field(default=None, init=False, repr=False)
    _cache_state: dict[str, datetime] | None = field(default=None, init=False, repr=False)
    # Set while a later version of Evidentia wrote the state file. The file
    # is left alone then, and the cache holds the alerts of this process.
    _newer_file: NewerFormatError | None = field(default=None, init=False, repr=False)

    @classmethod
    def from_hours(
        cls,
        state_file: Path,
        hours: float,
        *,
        use_lock: bool = False,
        lock_timeout_seconds: float = 5.0,
    ) -> AlertDeduper:
        if hours < 0:
            raise ValueError(f"suppression hours must be >= 0; got {hours}")
        return cls(
            state_file=state_file,
            suppression=timedelta(hours=hours),
            use_lock=use_lock,
            lock_timeout_seconds=lock_timeout_seconds,
        )

    def _load_state(self) -> dict[str, datetime]:
        if not self.state_file.is_file():
            # File missing: invalidate any cached state + return empty.
            self._cache_mtime_ns = None
            self._cache_state = None
            self._newer_file = None
            return {}
        # v0.9.5 F-V93-Q4: cache hit when mtime unchanged.
        try:
            mtime_ns = self.state_file.stat().st_mtime_ns
        except OSError:
            mtime_ns = None
        if mtime_ns is not None and self._cache_mtime_ns == mtime_ns and self._cache_state is not None:
            # Cache valid: return a copy so callers mutating the dict
            # don't corrupt the cache.
            return dict(self._cache_state)
        try:
            raw = _read_state_file(self.state_file)
            self._newer_file = None
        except NewerFormatError as refusal:
            if self._newer_file is None:
                _log.warning(
                    action=EventAction.CONMON_ALERT_SUPPRESSED,
                    outcome=EventOutcome.FAILURE,
                    message=(
                        f"{refusal} The file was left as it is. Until then alerts "
                        f"are sent without it, and only this process remembers them."
                    ),
                )
            self._newer_file = refusal
            self._cache_mtime_ns = mtime_ns
            self._cache_state = self._cache_state or {}
            return dict(self._cache_state)
        except (OSError, ValueError) as exc:
            # v0.9.3 F-V93-Q10 closure: corrupted dedup state
            # shouldn't block alerting (fail-open). v0.9.4 Step 5.A
            # F-V94-Q5 closure: gate the backup-rename + audit-event
            # on whether the backup file already exists, so concurrent
            # dispatchers racing past a transient corruption don't
            # both fire conflicting audit events (the second racer
            # quietly observes the first racer's backup).
            backup_ts = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
            backup_path = self.state_file.with_suffix(f"{self.state_file.suffix}.corrupt-{backup_ts}")
            # Best-effort rename; if a concurrent dispatcher already
            # backed up this corruption window, our rename will fail
            # (file gone) and we skip the audit event.
            renamed = False
            try:
                self.state_file.rename(backup_path)
                renamed = True
            except OSError:
                # Either backup_path exists (race lost) or the source
                # was already moved by a concurrent caller. Either
                # way: corruption already observed + handled.
                pass
            if renamed:
                _log.warning(
                    action=EventAction.CONMON_ALERT_SUPPRESSED,
                    outcome=EventOutcome.FAILURE,
                    message=(
                        f"alert dedup state {self.state_file} corrupted "
                        f"({exc.__class__.__name__}); reset (backup: "
                        f"{backup_path.name}). Suppression history "
                        f"lost; next poll may re-alert on already-"
                        f"handled cycles."
                    ),
                )
            return {}
        out, _ = _parse_state(raw)
        # v0.9.5 F-V93-Q4: prime the cache. Subsequent calls return
        # this dict as long as the mtime is unchanged.
        if mtime_ns is not None:
            self._cache_mtime_ns = mtime_ns
            self._cache_state = dict(out)
        return out

    def _save_state(self, state: dict[str, datetime]) -> None:
        if self._newer_file is not None:
            self._cache_state = dict(state)
            return
        # v0.9.5 P1.5: delegates atomic-write + .tmp cleanup to the
        # shared helper (see daemon.write_daemon_status for the same
        # migration). Functionally identical to the v0.9.4 inline
        # pattern.
        serializable = {k: v.isoformat() for k, v in state.items()}
        atomic_write_text(
            self.state_file,
            json.dumps(serializable, indent=2, sort_keys=True),
        )
        # v0.9.5 F-V93-Q4: refresh cache from the just-written state.
        # We could let the next _load_state re-stat + re-parse, but
        # priming directly avoids a redundant disk read after every
        # mark_dispatched.
        try:
            self._cache_mtime_ns = self.state_file.stat().st_mtime_ns
            self._cache_state = dict(state)
        except OSError:
            # If we can't stat the file we just wrote, drop the cache
            # to force a fresh read next time.
            self._cache_mtime_ns = None
            self._cache_state = None

    @staticmethod
    def _key(obs: CycleObservation, channel: str | None = None) -> str:
        key = f"{obs.cadence.slug}|{obs.state.value}"
        return key if channel is None else f"{key}|{channel}"

    def list_entries(self, slug_filter: str | None = None) -> list[tuple[str, str, datetime]]:
        """Return the entries of :meth:`read_entries` as
        ``(slug, state, last_dispatched)`` tuples. An alert that went
        out on two channels is in the list twice.
        """
        return [(entry.slug, entry.state, entry.last_dispatched) for entry in self.read_entries(slug_filter).entries]

    def read_entries(self, slug_filter: str | None = None) -> AlertDedupListing:
        """Return what the dedup file holds, sorted by ``last_dispatched``
        descending (newest first).

        Pure read: the file stays as it is, a damaged one as well. The
        daemon sets a damaged file aside when it next needs it.

        Args:
            slug_filter: Optional cadence-slug filter. Returns only
                entries whose slug matches exactly. A former slug
                stands for the current one, as in the file. None
                returns all.

        Returns:
            The entries. The list is empty if the dedup file doesn't
            exist or has no entries.

        Raises:
            NewerFormatError: If a later version of Evidentia wrote the file.
        """
        if not self.state_file.is_file():
            return AlertDedupListing([])
        try:
            raw = _read_state_file(self.state_file)
        except NewerFormatError:
            raise
        except (OSError, ValueError):
            return AlertDedupListing([], file_unreadable=True)
        state, unreadable = _parse_state(raw)
        if slug_filter is not None:
            slug_filter = resolve_slug_alias(slug_filter)
        entries: list[AlertDedupEntry] = []
        for key, ts in state.items():
            slug, *rest = key.split("|", 2)
            if not rest:
                unreadable += 1
                continue
            if slug_filter is not None and slug != slug_filter:
                continue
            # Tolerate naive datetimes in stored state (legacy).
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
            entries.append(AlertDedupEntry(slug, rest[0], rest[1] if len(rest) > 1 else None, ts))
        entries.sort(key=lambda entry: entry.last_dispatched, reverse=True)
        return AlertDedupListing(entries, unreadable)

    def should_suppress(
        self, obs: CycleObservation, now: datetime | None = None, *, channel: str | None = None
    ) -> bool:
        """Return True if ``channel`` got an alert for this (slug, state)
        within the suppression window. Without a channel, an alert on any
        of them counts. Does NOT mark.
        """
        check_now = now if now is not None else datetime.now(tz=UTC)
        anyone = self._key(obs)
        asked = self._key(obs, channel)
        for key, last in self._load_state().items():
            if key not in (anyone, asked) and not (channel is None and key.startswith(f"{anyone}|")):
                continue
            if self._is_recent(last, check_now):
                return True
        return False

    def _is_recent(self, last: datetime, now: datetime) -> bool:
        # Tolerate naive datetimes in stored state (legacy format).
        if last.tzinfo is None:
            last = last.replace(tzinfo=UTC)
        return (now - last) < self.suppression

    def mark_dispatched(
        self, obs: CycleObservation, now: datetime | None = None, *, channel: str | None = None
    ) -> None:
        """Record that ``channel`` got an alert for this (slug, state).
        Without a channel, the entry stands for every channel.
        Caller invokes this AFTER a successful channel.dispatch().

        Concurrency (v0.9.4 P1.1 closes F-V93-Q3 HIGH):

        By default (``use_lock=False`` on the AlertDeduper instance)
        this method does a non-atomic read-modify-write on the dedup
        state file. Concurrent dispatchers may clobber each other's
        mark entries (last-writer-wins). The expected deployment
        model is one daemon process per state file — matches the
        precedent set by ``poam_store`` (v0.9.0) and ``vendor_store``
        (v0.7.9).

        When the operator constructs ``AlertDeduper(..., use_lock=
        True)`` (typically via the CLI ``--state-lock`` flag), the
        read-modify-write is wrapped in a
        :class:`evidentia_core.security.FileLock` on a sidecar
        ``<state_file>.lock`` file. Concurrent dispatchers serialize
        cleanly.
        """

        def _do_mark() -> None:
            state = self._load_state()
            sent = now if now is not None else datetime.now(tz=UTC)
            state[self._key(obs, channel)] = sent
            # An entry for every channel has done its work once its window is over.
            for_all = self._key(obs)
            if channel is not None and for_all in state and not self._is_recent(state[for_all], sent):
                del state[for_all]
            self._save_state(state)

        if self.use_lock:
            from evidentia_core.security import FileLock

            lock_path = self.state_file.with_suffix(self.state_file.suffix + ".lock")
            with FileLock(lock_path, timeout_seconds=self.lock_timeout_seconds):
                _do_mark()
        else:
            _do_mark()


# ── handler factory ───────────────────────────────────────────────


def make_alert_handler(
    channels: list[AlertChannel],
    deduper: AlertDeduper | None = None,
) -> CycleHandler:
    """Build a :class:`CycleHandler` that dispatches to each channel
    after the dedup check.

    The returned callable matches the signature expected by
    :func:`evidentia_core.conmon.daemon.run_daemon`'s ``on_due_soon``
    + ``on_overdue`` parameters. Per-channel failures are logged but
    do not stop sibling dispatches — one broken webhook shouldn't
    silence the SMTP channel. A channel whose dispatch failed is tried
    again at the next poll; the ones that delivered are not.

    Args:
        channels: Ordered list of alert channels. Empty list returns
            a no-op handler (useful for testing the daemon without
            wiring alerting).
        deduper: Optional dedup state. ``None`` disables dedup
            (every cycle observation dispatches every poll — only
            sensible for testing).

    Returns:
        A callable suitable for ``on_due_soon`` / ``on_overdue``.
    """

    def _handler(obs: CycleObservation) -> None:
        due: list[AlertChannel] = []
        for channel in channels:
            if deduper is None or not deduper.should_suppress(obs, channel=channel.name):
                due.append(channel)
                continue
            _log.info(
                action=EventAction.CONMON_ALERT_SUPPRESSED,
                outcome=EventOutcome.SUCCESS,
                message=(
                    f"alert on channel {channel.name!r} for {obs.cadence.slug!r} state="
                    f"{obs.state.value!r} suppressed within "
                    f"{deduper.suppression.total_seconds() / 3600:.1f}h "
                    f"window"
                ),
                evidentia={
                    "cadence_slug": obs.cadence.slug,
                    "state": obs.state.value,
                    "channel": channel.name,
                    "suppression_window_hours": (deduper.suppression.total_seconds() / 3600),
                },
            )

        failed: set[str] = set()
        for channel in due:
            try:
                channel.dispatch(obs)
            except Exception as exc:
                _log.warning(
                    action=EventAction.CONMON_ALERT_DISPATCHED,
                    outcome=EventOutcome.FAILURE,
                    message=(f"alert dispatch failed on channel {channel.name!r} for {obs.cadence.slug!r}: {exc}"),
                    evidentia={
                        "cadence_slug": obs.cadence.slug,
                        "state": obs.state.value,
                        "channel": channel.name,
                    },
                )
                failed.add(channel.name)
                continue
            _log.info(
                action=EventAction.CONMON_ALERT_DISPATCHED,
                outcome=EventOutcome.SUCCESS,
                message=(
                    f"alert dispatched on channel {channel.name!r} for {obs.cadence.slug!r} state={obs.state.value!r}"
                ),
                evidentia={
                    "cadence_slug": obs.cadence.slug,
                    "state": obs.state.value,
                    "channel": channel.name,
                },
            )

        # Only a channel that delivered is marked; the next poll
        # retries the others. Operators relying on dedup for noise
        # reduction get noise back as a feature signal that their
        # alerting infrastructure is broken.
        if deduper is not None:
            for name in dict.fromkeys(channel.name for channel in due):
                if name not in failed:
                    deduper.mark_dispatched(obs, channel=name)

    return _handler
