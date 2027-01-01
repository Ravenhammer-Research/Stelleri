"""Schema-driven vocabulary tests (fake enumerated tree, no server)."""

import unittest

from shrike.schema import SchemaVocabulary
from shrike.shell import Shell


def node(path, kind, config=True, type="", values=None, keys=None,
         **extra):
    module, name = path.rsplit("/", 1)[-1].split(":", 1)
    result = {"path": path, "name": name, "module": module, "kind": kind,
              "config": config, "type": type, "values": values or [],
              "keys": keys or []}
    result.update(extra)
    return result


NODES = [
    node("/ietf-interfaces:interfaces", "container"),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface", "list",
         keys=["name"]),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface/ietf-interfaces:name",
         "leaf", type="string"),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface/ietf-interfaces:description",
         "leaf", type="string"),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface/ietf-interfaces:enabled",
         "leaf", type="boolean", values=["false", "true"]),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface/ietf-interfaces:type",
         "leaf", type="identityref",
         values=["iana-if-type:ethernetCsmacd", "iana-if-type:softwareLoopback"]),
    node("/ietf-interfaces:interfaces/ietf-interfaces:interface/ietf-interfaces:oper-status",
         "leaf", config=False, type="enumeration", values=["up", "down"]),
    node("/ietf-network-instance:network-instances", "container"),
    node("/ietf-network-instance:network-instances"
         "/ietf-network-instance:network-instance", "list", keys=["name"]),
    node("/ietf-network-instance:network-instances"
         "/ietf-network-instance:network-instance/stelleri-fib:fib",
         "leaf", type="uint32", augment=True, defaults=["0"],
         ranges=["0..255"]),
    node("/ietf-system:system", "container"),
    node("/ietf-system:system/ietf-system:hostname", "leaf", type="string"),
    node("/ietf-netconf:lock", "rpc", config=False),
    node("/ietf-netconf:lock/ietf-netconf:target", "container", config=False),
    node("/ietf-netconf:lock/ietf-netconf:target/ietf-netconf-nmda:datastore",
         "leaf", config=False, type="datastore-ref",
         values=["ietf-datastores:candidate", "ietf-datastores:conventional",
                 "ietf-datastores:dynamic", "ietf-datastores:operational",
                 "ietf-datastores:running", "ietf-datastores:startup"]),
]


class SchemaVocabularyTest(unittest.TestCase):
    def setUp(self):
        self.vocab = SchemaVocabulary(NODES)

    def test_top_level_completion_is_qualified_config_only(self):
        texts = [text for text, _ in
                 self.vocab.completion_candidates(["set", ""])]
        self.assertEqual(texts, ["ietf-interfaces:interfaces",
                                 "ietf-network-instance:network-instances",
                                 "ietf-system:system"])

    def test_child_completion_after_list_key(self):
        texts = [text for text, _ in self.vocab.completion_candidates(
            ["set", "ietf-interfaces:interfaces", "interface", "em9", "desc"])]
        self.assertEqual(texts, ["description"])

    def test_state_nodes_do_not_complete(self):
        texts = [text for text, _ in self.vocab.completion_candidates(
            ["set", "ietf-interfaces:interfaces", "interface", "em9", ""])]
        self.assertNotIn("oper-status", texts)

    def test_leaf_value_completion_from_schema_values(self):
        texts = [text for text, _ in self.vocab.completion_candidates(
            ["set", "ietf-interfaces:interfaces", "interface", "em9",
             "enabled", "t"])]
        self.assertEqual(texts, ["true"])

    def test_translate_leaf_with_list_key(self):
        self.assertEqual(
            self.vocab.translate(
                ["ietf-interfaces:interfaces", "interface", "em9",
                 "description", "uplink", "port"], False),
            ("/ietf-interfaces:interfaces/interface[name='em9']/description",
             "uplink port"))

    def test_translate_delete_and_container(self):
        self.assertEqual(
            self.vocab.translate(
                ["ietf-interfaces:interfaces", "interface", "em9"], True),
            ("/ietf-interfaces:interfaces/interface[name='em9']", None))
        self.assertEqual(
            self.vocab.translate(["ietf-system:system"], False),
            ("/ietf-system:system", ""))

    def test_translate_rejects_unknown_and_bad_value(self):
        self.assertIsNone(self.vocab.translate(
            ["ietf-interfaces:interfaces", "interface", "em9", "nope", "x"],
            False))
        self.assertIsNone(self.vocab.translate(
            ["ietf-interfaces:interfaces", "interface", "em9", "enabled",
             "maybe"], False))

    def test_completion_help_carries_default_and_range(self):
        candidates = self.vocab.completion_candidates(
            ["set", "ietf-network-instance:network-instances",
             "network-instance", "default", "stelleri-fib:f"])
        self.assertEqual(
            candidates,
            [("stelleri-fib:fib", "leaf uint32 default 0 range 0..255")])

    def test_schema_derived_value_sets(self):
        self.assertEqual(self.vocab.boolean_values(), ["false", "true"])
        self.assertEqual(self.vocab.datastore_values(),
                         ["candidate", "operational", "running", "startup"])


class FakeClient:
    name = "fake"

    def schema_tree(self):
        return NODES


class ShellSchemaTest(unittest.TestCase):
    def test_generic_set_records_yang_operation(self):
        shell = Shell(client=FakeClient())
        shell.mode = "config"
        shell.execute(
            "set ietf-interfaces:interfaces interface em9 description uplink")
        self.assertEqual(len(shell.session.operations), 1)
        operation = shell.session.operations[0]
        self.assertEqual(
            operation.path,
            ("yang",
             "/ietf-interfaces:interfaces/interface[name='em9']/description"))
        self.assertEqual(operation.value, "uplink")


if __name__ == "__main__":
    unittest.main()
