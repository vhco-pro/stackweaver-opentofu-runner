# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
"""Stackweaver's stdout callback: one JSON object per line for every play, task, host result and
the recap, which the Stackweaver API stores as the job's events.

The executor writes this file into each job and points ANSIBLE_CALLBACK_PLUGINS at it, so a job
in any image, an execution environment without ansible.posix included, reports the same events.
The line format is the one the API ingests: ``_event`` names the callback, ``_timestamp`` is UTC,
a result line carries the task and ``hosts[<name>]`` with the module result.

What the play published for the run with ``set_stats`` is no event. It goes into the file that
STACKWEAVER_ARTIFACTS_FILE names, for the executor to report with the job's completion. A line of its
own, ``stackweaver_artifacts``, tells the executor whether that worked; the executor keeps it. So it
does with ``stackweaver_sshpass_missing``, which says that a task failed because sshpass is missing.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = """
    name: stackweaver_jsonl
    short_description: Job events as JSON lines for Stackweaver
    description:
        - Writes every play, task, host result and the recap to stdout as one JSON object per line.
    type: stdout
    requirements:
      - Set as the stdout callback
"""

import copy
import datetime
import errno
import itertools
import json
import multiprocessing
import os
import pwd
import sys

from ansible.errors import AnsibleError
from ansible.module_utils.common.text.converters import to_text
from ansible.parsing.ajson import AnsibleJSONEncoder
from ansible.plugins.callback import CallbackBase
from ansible.plugins.loader import connection_loader

# Strategies that run a task on every host before the next task starts: a task's start is one
# event for all hosts. Under any other strategy each host starts a task on its own.
_LOCKSTEP = frozenset(("linear", "debug"))

# What a play publishes beside its values so that they are not logged, as AWX recognises it.
_NO_LOG_MARKER = "_ansible_no_log"

# How much of a publication the executor reads, MaxArtifactsFileBytes in core/runnercontract.
_MAX_PUBLISHED = 8 * 64 * 1024


def _is_host_name(name):
    """Whether a host can have the name: at most 253 characters, no line break and no brace."""
    return len(name) <= 253 and not any(c in "\r\n{}" for c in name)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _published_unlogged(result):
    """Whether result is of a set_stats task, or a loop of it, that published the marker."""
    published = result.get("ansible_stats")
    if isinstance(published, dict) and _NO_LOG_MARKER in (published.get("data") or {}):
        return True
    items = result.get("results")
    return isinstance(items, list) and any(isinstance(item, dict) and _published_unlogged(item) for item in items)


class _TooLarge(Exception):
    pass


class _BoundedEncoder(AnsibleJSONEncoder):
    """Raises _TooLarge once the encoding is over _MAX_PUBLISHED bytes."""

    def iterencode(self, o, _one_shot=False):
        size = 0
        for chunk in super(_BoundedEncoder, self).iterencode(o, _one_shot=False):
            size += len(chunk.encode("utf-8"))
            if size > _MAX_PUBLISHED:
                raise _TooLarge()
            yield chunk


def _over(value, limit):
    """Whether value takes more than limit bytes as JSON, by its characters and its number of values alone.

    It stops there, so that _BoundedEncoder is given no text or list that is far over the limit, which it
    would encode in one piece."""
    waiting = [iter((value,))]
    while waiting:
        for item in waiting[-1]:
            limit -= len(item) if isinstance(item, str) else 1
            if limit < 0:
                return True
            if isinstance(item, dict):
                waiting.append(itertools.chain.from_iterable(item.items()))
                break
            if isinstance(item, (list, tuple, set)):
                waiting.append(iter(item))
                break
        else:
            waiting.pop()
    return False


# Whether the operator requires host key checking, which the executor states either way (env.go).
_HOST_KEYS_REQUIRED = os.environ.get("STACKWEAVER_HOST_KEY_POLICY") == "required"

_NETCOMMON = "ansible_collections.ansible.netcommon.plugins.connection."
_CHECKED = tuple(_NETCOMMON + name for name in ("network_cli", "libssh", "netconf"))


def _refuse(connection, reason):
    raise AnsibleError(
        "Stackweaver did not connect to %s: this installation requires host key checking, and %s"
        % (connection._play_context.remote_addr, reason)
    )


def _turned_off_by(connection):
    """What turns host key checking off for this connection, or None when it is on."""
    connections = [connection]
    if getattr(connection, "ssh_type", None) == "libssh":
        connections.append(connection.ssh_type_conn)  # it has a variable of its own
    for each in connections:
        value, origin = each.get_option_and_origin("host_key_checking")
        if not value:
            kind, _, name = to_text(origin).partition("var: ")
            return "the variable " + name if not kind and name else "a setting of the connection"
    return None


def _other_known_hosts(libssh_file):
    """The known hosts file the libssh connection in this file reads by default, None for the job's own.

    Unless a connection names the file, libssh reads the one in the home directory of the password
    database, which is not the job's home in every image, and the machine's own."""
    with open(libssh_file, encoding="utf-8") as f:
        if "knownhosts" in f.read():
            return None
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return None  # libssh takes HOME then
    if os.path.realpath(home) == os.path.realpath(os.path.expanduser("~")):
        return None
    return os.path.join(home, ".ssh", "known_hosts")


def _check_host_key_settings(connection, options, display):
    """Raises when a network connection is about to connect without checking the device's host key.

    options are those it connects with. An ansible.netcommon the image did not correct can drop the
    settings on the way to paramiko. Its libssh connection checks the key, so that one goes on, with a
    warning when its default is not the file of the job's own, whether that other file exists or not."""
    off = _turned_off_by(connection)
    if off is not None:
        _refuse(connection, "%s turns it off for this device. Remove it, and give the job the device's key." % off)
    plugin_file = sys.modules[type(connection).__module__].__file__
    directory = os.path.dirname(plugin_file)
    if os.path.basename(plugin_file) == "netconf.py":
        return
    collection = os.path.dirname(os.path.dirname(directory))
    remove = (
        "remove ansible.netcommon from the repository's requirements and collections directories, so that "
        "the job uses the one in Stackweaver's job image."
    )
    if not options.get("host_key_checking") or options.get("host_key_auto_add"):
        _refuse(
            connection,
            "the ansible.netcommon collection in %s does not pass it on to the library that connects. %s"
            % (collection, remove[0].upper() + remove[1:]),
        )
    if getattr(connection, "ssh_type", "libssh") != "libssh":
        return
    known_hosts = _other_known_hosts(os.path.join(directory, "libssh.py"))
    if known_hosts is not None:
        display.warning(
            "The libssh connection of the ansible.netcommon collection in %s by default looks for known host keys in "
            "%s, not in the job's ~/.ssh/known_hosts. If it refuses a device whose key the job has, %s"
            % (collection, known_hosts, remove)
        )


def _require_host_keys(display):
    """Puts the check above in front of every network_cli, libssh and netconf connection of the play.

    A task's worker loads its connection plugin through this loader. The persistent ones then hand
    their options, by get_options, to the process that connects."""
    load = connection_loader.get_with_context

    def get_with_context(name, *args, **kwargs):
        result = load(name, *args, **kwargs)
        connection = result.object
        if type(connection).__module__ not in _CHECKED:
            return result
        get_options, connect = connection.get_options, connection._connect

        def checked_options(*args, **kwargs):
            options = get_options(*args, **kwargs)
            _check_host_key_settings(connection, options, display)
            return options

        def checked_connect(*args, **kwargs):
            _check_host_key_settings(connection, get_options(), display)
            return connect(*args, **kwargs)

        connection.get_options, connection._connect = checked_options, checked_connect
        return result

    connection_loader.get_with_context = get_with_context


# What Ansible's ssh connection raises when it needs sshpass and does not find it: from ansible-core
# 2.19 on, before that, and before 2.13.
_NEEDS_SSHPASS = frozenset((
    "to use the password_mechanism=sshpass, you must install the sshpass program",
    "to use the 'ssh' connection type with passwords or pkcs11_provider, you must install the sshpass program",
    "to use the 'ssh' connection type with passwords, you must install the sshpass program",
))


class _MissingSSHPass(object):
    """The tasks whose ssh connection reported that sshpass is missing.

    A result cannot tell that error from a module's or a playbook author's own words, so it is taken
    where the connection raises it, in the task's worker process. A pipe carries the task and its host to
    the callback; no program that a task starts inherits it."""

    def __init__(self):
        self._read, self._write = os.pipe()
        os.set_blocking(self._read, False)
        os.set_blocking(self._write, False)
        self._unread = b""
        self._tasks = set()
        load = connection_loader.get_with_context

        def get_with_context(name, *args, **kwargs):
            result = load(name, *args, **kwargs)
            if type(result.object).__module__ == "ansible.plugins.connection.ssh":
                for method in ("exec_command", "put_file", "fetch_file"):
                    setattr(result.object, method, self._watched(getattr(result.object, method), kwargs.get("task_uuid")))
            return result

        connection_loader.get_with_context = get_with_context

    def _watched(self, method, task):
        def watched(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except AnsibleError as error:
                if type(error) is AnsibleError and error.message in _NEEDS_SSHPASS:
                    self._tell(task)
                raise

        return watched

    def _tell(self, task):
        host = getattr(multiprocessing.current_process(), "_host", None)  # the worker's, by its inventory name
        if task is None or host is None:
            return
        try:
            os.write(self._write, json.dumps([host.get_name(), to_text(task)]).encode("utf-8") + b"\n")
        except OSError:  # a full pipe costs the job a hint, not the task its own error
            pass

    def stopped(self, host, task):
        """Whether it was reported for this task on this host."""
        try:
            while True:
                self._unread += os.read(self._read, 65536)
        except BlockingIOError:
            pass
        *lines, self._unread = self._unread.split(b"\n")
        self._tasks.update(tuple(json.loads(line)) for line in lines)
        return (host.get_name(), to_text(task._uuid)) in self._tasks


def _synchronize_needs_sshpass(task, result):
    """Whether ansible.posix.synchronize failed because the job's machine has no sshpass.

    The module starts sshpass alone to find out. Ansible's run_command then ends the module with that
    command and the number of the error, before the module can give its own message. rsync's own failure
    has the whole command. A task delegated to another host starts sshpass there."""
    if getattr(task, "resolved_action", None) != "ansible.posix.synchronize":
        return False
    if task.delegate_to not in (None, "localhost", "127.0.0.1", "::1"):
        return False
    items = result.get("results")
    return any(
        isinstance(each, dict) and each.get("cmd") == "sshpass" and each.get("rc") == errno.ENOENT
        for each in [result] + (items if isinstance(items, list) else [])
    )


def _may_be_rescued(task):
    """Whether the task is in a block with a rescue section, whose failure need not fail the job."""
    parent = getattr(task, "_parent", None)
    while parent is not None:
        if getattr(parent, "rescue", None):
            return True
        parent = getattr(parent, "_parent", None)
    return False


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "stackweaver_jsonl"

    def __init__(self, display=None):
        super(CallbackModule, self).__init__(display)
        self._play = None
        self._task = None
        self._per_host = {}
        self._invalid_hosts = {}
        self._lockstep = True
        # Taken out of the environment: what a play that this one starts publishes is not the job's.
        self._artifacts_file = os.environ.pop("STACKWEAVER_ARTIFACTS_FILE", None)
        # The same for how this play's inventory is read, which was done before the callback was loaded.
        for setting in ("ANSIBLE_INVENTORY_ENABLED", "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED"):
            os.environ.pop(setting, None)
        self._sshpass_told = False
        self._missing_sshpass = _MissingSSHPass()
        if _HOST_KEYS_REQUIRED:
            _require_host_keys(self._display)

    def _host_name(self, name):
        """name, or for one no host can have a label of its own, so that the recap still counts each host."""
        if _is_host_name(name):
            return name
        return self._invalid_hosts.setdefault(name, "(invalid host name %d)" % (len(self._invalid_hosts) + 1))

    def _emit(self, event, doc):
        doc["_event"] = event
        doc["_timestamp"] = _now()
        self._display.display(json.dumps(doc, cls=AnsibleJSONEncoder, separators=(",", ":"), sort_keys=True))

    @staticmethod
    def _describe(obj):
        return {
            "name": obj.get_name(),
            "id": to_text(obj._uuid),
            "path": to_text(obj.get_path()),
            "duration": {"start": _now()},
        }

    def v2_playbook_on_play_start(self, play):
        self._lockstep = play.strategy in _LOCKSTEP
        self._play = {"play": self._describe(play), "tasks": []}
        self._emit("v2_playbook_on_play_start", self._play)

    def _task_started(self, event, task):
        doc = {"task": self._describe(task), "hosts": {}}
        self._task = doc
        self._emit(event, doc)
        return doc

    def v2_playbook_on_task_start(self, task, is_conditional):
        if self._lockstep:
            self._task_started("v2_playbook_on_task_start", task)

    def v2_playbook_on_handler_task_start(self, task):
        if self._lockstep:
            self._task_started("v2_playbook_on_handler_task_start", task)

    def v2_runner_on_start(self, host, task):
        if not self._lockstep:
            self._per_host[(host.get_name(), task._uuid)] = self._task_started("v2_runner_on_start", task)

    def _result(self, event, result, flags):
        host, task = result._host, result._task
        key = (host.get_name(), task._uuid)
        started = self._per_host.pop(key, None) or self._task or {"task": self._describe(task), "hosts": {}}
        end = _now()
        started["task"]["duration"]["end"] = end
        if self._play is not None:
            self._play["play"]["duration"]["end"] = end
        doc = copy.deepcopy(started)
        outcome = dict(result._result)
        if _published_unlogged(outcome):
            outcome = {key: outcome[key] for key in ("changed", "failed", "skipped") if key in outcome}
        if not _is_host_name(host.get_name()):  # only how the task ended
            outcome = {key: outcome[key] for key in ("changed", "failed", "skipped", "unreachable") if key in outcome}
        outcome.update(flags)
        outcome["action"] = task.action
        doc["hosts"] = {self._host_name(host.get_name()): outcome}
        self._emit(event, doc)

    def v2_runner_on_ok(self, result):
        self._result("v2_runner_on_ok", result, {})

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self._result("v2_runner_on_failed", result, {"failed": True})
        if not ignore_errors:
            self._tell_missing_sshpass(result)

    def _tell_missing_sshpass(self, result):
        host, task = result._host, result._task
        if self._sshpass_told or _may_be_rescued(task):
            return
        if self._missing_sshpass.stopped(host, task) or _synchronize_needs_sshpass(task, result._result):
            self._sshpass_told = True
            self._display.display(json.dumps({"_event": "stackweaver_sshpass_missing"}))

    def v2_runner_on_skipped(self, result):
        self._result("v2_runner_on_skipped", result, {"skipped": True})

    def v2_runner_on_unreachable(self, result):
        self._result("v2_runner_on_unreachable", result, {})

    def v2_playbook_on_stats(self, stats):
        summary = {}
        for name in sorted(stats.processed.keys()):
            summary[self._host_name(name)] = stats.summarize(name)
        self._publish(stats)
        self._emit("v2_playbook_on_stats", {"stats": summary, "custom_stats": {}, "global_custom_stats": {}})

    def _publish(self, stats):
        published = stats.custom.get("_run")
        if not self._artifacts_file or not published:
            return
        try:
            if _over(published, _MAX_PUBLISHED):
                raise _TooLarge()
            encoded = json.dumps(published, cls=_BoundedEncoder, separators=(",", ":")).encode("utf-8")
            with open(self._artifacts_file, "wb") as out:
                out.write(encoded)
            result = "stored"
        except _TooLarge:
            result = "too-large"
        except Exception:  # whatever a play published must not cost it the recap
            result = "failed"
        self._display.display(json.dumps({"_event": "stackweaver_artifacts", "result": result}))
