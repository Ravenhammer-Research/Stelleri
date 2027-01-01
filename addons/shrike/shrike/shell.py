"""The shrike shell: mode handling, command dispatch and config sessions.

One unified grammar: shrike borrows the best spellings from Cisco
IOS, Junos, VyOS and vtysh and invents its own where none of them fit.
There are no per-vendor dialects to select and no command is hidden
behind one: the `set`/`delete` path forms, the hierarchical mode
forms and the `show ...` aliases all parse in the same session and
record the same candidate operations (see config.py for the
candidate-operation catalogue).

Layout: session.py (candidate operations), tables.py (leaf tables),
validate.py (record-time validation), config.py / interfaces.py /
wireless.py / netgraph.py / vnet.py / lifecycle.py /
keystore.py / show.py /
commit.py (Shell mixins by area), registry*.py (the command tree).
This module keeps the Shell core and re-exports the names other
code imports from shrike.shell.
"""

from __future__ import annotations

import os
import shlex
from . import modes, output
from . import commands as command_module
from .client import ClientError, StelleriClient
from .commit import CommitMixin
from .config import ConfigMixin
from .interfaces import InterfacesMixin
from .keystore import KeystoreMixin
from .lifecycle import LifecycleMixin
from .netgraph import NetgraphMixin
# Re-exported for existing importers (tests, main):
from .registry import build_commands, build_value_sources
from .schema import SchemaVocabulary
from .session import ConfigOperation, ConfigSession, display_value, masked_entry_value
from .show import ShowMixin
from .tables import KEY_BINDINGS, network_instance_label
from .validate import validate_operation
from .vnet import VnetMixin
from .wireless import WirelessMixin


class Shell(ConfigMixin, InterfacesMixin, WirelessMixin,
            NetgraphMixin, VnetMixin, LifecycleMixin, KeystoreMixin,
            ShowMixin,
            CommitMixin):
    def __init__(self, client: StelleriClient | None = None):
        self.client = client or StelleriClient()
        self.mode = "enable" if os.geteuid() == 0 else "exec"
        self.context: dict[str, str] = {}
        self.session = ConfigSession()
        self.running = True
        self.confirmed_pending = False
        self.commands = build_commands()
        self.value_sources = build_value_sources(self)
        self._schema_vocabulary: SchemaVocabulary | None = None
        self._schema_vocabulary_failed = False

    def schema_vocabulary(self) -> SchemaVocabulary | None:
        """The server-enumerated YANG vocabulary, fetched lazily over
        NETCONF (yang-library + get-schema) and cached for the
        session. None when the server cannot be enumerated; the
        friendly grammar keeps working without it."""
        if self._schema_vocabulary is not None:
            return self._schema_vocabulary
        if self._schema_vocabulary_failed:
            return None
        try:
            self._schema_vocabulary = SchemaVocabulary(
                self.client.schema_tree())
        except (ClientError, AttributeError):
            self._schema_vocabulary_failed = True
            return None
        return self._schema_vocabulary

    def prompt_text(self) -> str:
        return modes.prompt(self.mode)

    # -- execution -------------------------------------------------------
    def execute(self, line: str) -> None:
        line = line.strip()
        if not line or line.startswith("#"):
            return
        try:
            tokens = shlex.split(line)
        except ValueError as error:
            output.print_error(f"parse error: {error}")
            return
        if not tokens:
            return
        if tokens[0] == "help":
            self.show_help(tokens[1:])
            return
        if any(token.endswith("?") for token in tokens):
            # Cisco-style help request: '?' alone lists commands,
            # 'show ?' lists the show commands. The '?' may be glued
            # to the last word ('show?').
            words = []
            for token in tokens:
                if token == "?":
                    break
                words.append(token.rstrip("?"))
                if token.endswith("?"):
                    break
            self.show_help(words)
            return
        match = command_module.parse(tokens, self.commands, self.mode)
        if match is not None:
            try:
                match.command.handler(self, match.params)
            except ClientError as error:
                output.print_error(str(error))
            return
        if command_module.is_incomplete(tokens, self.commands, self.mode):
            # Bare 'description' in config-if mode is a value error, not
            # a help request and certainly not a delete (see
            # test_bare_description_is_not_a_delete).
            if self.mode == "config-if" and "interface" in self.context \
                    and tokens == ["description"]:
                self.configure_line(tokens)
                return
            self.show_help(tokens)
            return
        if tokens[0] in ("!",):
            return
        if modes.is_config(self.mode):
            self.configure_line(tokens)
            return
        output.print_error(f"unknown command: {' '.join(tokens)}")

    # -- mode / settings handlers -----------------------------------------
    def do_enable(self, params: dict[str, str]) -> None:
        if self.mode == "exec":
            self.mode = "enable"

    def do_exit(self, params: dict[str, str]) -> None:
        if self.mode in ("enable", "exec"):
            self.running = False
            return
        self.mode = modes.parent(self.mode)
        self.context.pop("interface", None)
        if self.mode != "config-router":
            self.context.pop("protocol", None)
            self.context.pop("network-instance", None)

    def do_disconnect(self, params: dict[str, str]) -> None:
        self.client.disconnect()
        output.print_line(f"disconnected from {self.client.name}")

    def do_end(self, params: dict[str, str]) -> None:
        self.mode = "enable"
        self.context.clear()

    def do_configure(self, params: dict[str, str]) -> None:
        self.mode = "config"

    def do_interface(self, params: dict[str, str]) -> None:
        self.context["interface"] = params["interface"]
        self.mode = "config-if"

    def do_router(self, params: dict[str, str]) -> None:
        self.context["protocol"] = params.get("protocol") or "static1"
        self.mode = "config-router"
        output.print_line(
            f"configuring static routing (protocol {self.context['protocol']}); "
            "'route <prefix> <next-hop>', 'network-instance <name>', 'no route <prefix>'")

    def do_settings(self, params: dict[str, str]) -> None:
        output.print_line(f"mode: {self.mode}")
        output.print_line(f"instance: {self.client.name}")

    def do_settings_advertise(self, params: dict[str, str]) -> None:
        self.client.advertise_instance(params["name"])
        output.print_line(f"advertising this instance as {params['name']} through LLDP")

    def do_show_version(self, params: dict[str, str]) -> None:
        from . import __version__

        output.print_line(f"Shrike {__version__}")
        output.print_line(f"Mode: {self.mode}")
        output.print_line(f"Instance: {self.client.name}")

    def do_show_licenses(self, params: dict[str, str]) -> None:
        from . import licenses

        for line in licenses.banner_lines():
            output.print_line(line)

    def do_lock(self, params: dict[str, str]) -> None:
        self.client.lock(params["datastore"])
        output.print_line(f"locked {params['datastore']}")

    def do_unlock(self, params: dict[str, str]) -> None:
        self.client.unlock(params["datastore"])
        output.print_line(f"unlocked {params['datastore']}")

    def do_validate(self, params: dict[str, str]) -> None:
        self.client.validate(params.get("datastore", "candidate"))
        output.print_line(f"{params.get('datastore', 'candidate')} validates")

    def do_copy_config(self, params: dict[str, str]) -> None:
        self.client.copy_config(params["source"], params["target"])
        output.print_line(f"copied {params['source']} to {params['target']}")

    def do_delete_config(self, params: dict[str, str]) -> None:
        self.client.delete_config(params.get("datastore", "startup"))
        output.print_line(f"deleted {params.get('datastore', 'startup')} configuration")

    def do_kill_session(self, params: dict[str, str]) -> None:
        if not params["session"].isdigit():
            output.print_error(f"session-id must be a number, not '{params['session']}'")
            return
        self.client.kill_session(int(params["session"]))
        output.print_line(f"killed session {params['session']}")

    def do_close_session(self, params: dict[str, str]) -> None:
        self.client.close_session()
        output.print_line("session closed (next command reconnects)")

    def do_cancel_commit(self, params: dict[str, str]) -> None:
        self.client.cancel_commit(params.get("persist_id"))
        self.confirmed_pending = False
        output.print_line("confirmed commit cancelled")

    def do_set_datetime(self, params: dict[str, str]) -> None:
        self.client.set_current_datetime(params["datetime"])
        output.print_line(f"system time set to {params['datetime']}")

    def do_system_power(self, params: dict[str, str]) -> None:
        if params["action"] == "restart":
            self.client.system_restart()
        else:
            self.client.system_shutdown()
        output.print_line(f"system {params['action']} requested")

    def do_subscription(self, params: dict[str, str]) -> None:
        action = params["action"]
        if action == "establish-stream":
            kwargs = {"stream": params.get("target", "NETCONF")}
            if params.get("subtree"):
                kwargs["stream_subtree_filter"] = [
                    (params["subtree"], params.get("value"))]
            elif params.get("xpath"):
                kwargs["stream_xpath_filter"] = params["xpath"]
            established = self.client.establish_subscription(**kwargs)
            output.print_line(f"subscription {established['id']} established")
        elif action in ("establish-periodic", "establish-on-change"):
            kwargs = {"datastore": params.get("target", "operational"),
                      "trigger": "periodic" if action.endswith("periodic")
                      else "on-change"}
            if params.get("subtree"):
                kwargs["datastore_subtree_filter"] = [
                    (params["subtree"], params.get("value"))]
            elif params.get("xpath"):
                kwargs["datastore_xpath_filter"] = params["xpath"]
            if params.get("period"):
                kwargs["period_centiseconds"] = int(params["period"])
            established = self.client.establish_subscription(**kwargs)
            output.print_line(f"subscription {established['id']} established")
        elif action in ("delete", "kill", "resync"):
            if not params["id"].isdigit():
                output.print_error(f"subscription id must be a number, not '{params['id']}'")
                return
            method = {"delete": self.client.delete_subscription,
                      "kill": self.client.kill_subscription,
                      "resync": self.client.resync_subscription}[action]
            method(int(params["id"]))
            output.print_line(f"subscription {params['id']} {action} done")
        elif action == "modify-stream-subtree":
            if not params["id"].isdigit():
                output.print_error(f"subscription id must be a number, not '{params['id']}'")
                return
            self.client.modify_subscription(
                int(params["id"]), stream="NETCONF",
                stream_subtree_filter=[(params["subtree"], params.get("value"))])
            output.print_line(f"subscription {params['id']} modified")
        elif action == "modify-periodic":
            self.client.modify_subscription(
                int(params["id"]), datastore=params.get("target", "operational"),
                trigger="periodic",
                period_centiseconds=int(params["period"]) if params.get("period") else None)
            output.print_line(f"subscription {params['id']} modified")
        else:
            output.print_error(f"unknown subscription action: {action}")

    def do_edit_data(self, params: dict[str, str]) -> None:
        """Immediate NMDA edit-data: yang edit-data <datastore> <path> <value>."""
        datastore = params["datastore"]
        if datastore not in ("candidate", "operational"):
            output.print_error(
                f"edit-data datastore must be candidate or operational, not '{datastore}'")
            return
        self.client.edit_data(datastore, [(params["path"], params["value"])])
        output.print_line(f"edit-data {datastore} {params['path']} done")

    def do_help(self, params: dict[str, str]) -> None:
        self.show_help([])

    def show_help(self, words: list[str]) -> None:
        available = command_module.commands_for(self.commands, self.mode)
        if words:
            selected = []
            for command in available:
                prefix = command.words[: len(words)]
                if len(prefix) != len(words):
                    continue
                if all(word.literal == token for word, token in zip(prefix, words)):
                    selected.append(command)
            if not selected:
                output.print_line(f"no help for '{' '.join(words)}'")
                return
            with_examples = any(command.example for command in selected)
            rows = [
                [
                    " ".join(word.literal or f"<{word.param}>" for word in command.words),
                    *([command.example] if with_examples else []),
                    command.help,
                ]
                for command in selected
            ]
            output.print_table(f"Help: {' '.join(words)}",
                ["command", *(["example"] if with_examples else []), "description"], rows)
            return
        rows = []
        seen: set[str] = set()
        for command in available:
            first = command.words[0].literal or f"<{command.words[0].param}>"
            if first in seen:
                continue
            seen.add(first)
            nested = sum(
                1 for other in available
                if other.words[0].literal == command.words[0].literal
            ) > 1
            description = (
                f"{first} commands ([bold]help {first}[/bold])" if nested else command.help
            )
            rows.append([first, description])
        output.print_table("Commands", ["command", "description"], rows)
        output.print_table("Keyboard", ["key", "action"], KEY_BINDINGS)
