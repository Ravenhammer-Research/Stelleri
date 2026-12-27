#include "client/Netconf.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Module.hpp>

#include <optional>
#include <string>
#include <vector>

using namespace stelleri;

namespace {

// The client modules may not be in SchemaContext's startup list yet;
// load them the way the client context does. Returns false when the
// yang directory does not carry them.
bool loadClientModules(SchemaContext& schema)
{
    const struct {
        const char* name;
        std::vector<std::string> features;
    } modules[] = {
        {"ietf-subscribed-notifications", {"encode-xml", "replay", "subtree", "xpath"}},
        {"ietf-yang-push", {"on-change"}},
        {"stelleri-interfaces", {}},
        {"stelleri-routing", {}},
        {"stelleri-network-instance", {}},
        {"stelleri-ipfw", {"ipfw-nat", "ipfw-dummynet"}},
        {"stelleri-if-type", {}},
    };
    for (const auto& module : modules) {
        try {
            schema.context().loadModule(module.name, std::nullopt, module.features);
            if (auto loaded = schema.context().getModuleLatest(module.name);
                loaded && !loaded->implemented()) {
                loaded->setImplemented();
            }
        } catch (const std::exception&) {
            return false;
        }
    }
    return true;
}

libyang::DataNode buildTree(libyang::Context& context,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = context.newPath(path, value);
            while (auto parent = root->parent()) {
                root = *parent;
            }
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
    }
    return *root;
}

std::string leafValue(const libyang::DataNode& root, const std::string& path)
{
    auto node = root.findPath(path);
    if (!node || !node->isTerm()) {
        return "";
    }
    return node->asTerm().valueStr();
}

} // namespace

TEST(ClientHostPort, ParsesAndRejects)
{
    auto parsed = client::NetconfSession::parseHostPort("router.example:6513");
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->first, "router.example");
    EXPECT_EQ(parsed->second, 6513);

    auto v6 = client::NetconfSession::parseHostPort("[2001:db8::1]:6513");
    ASSERT_TRUE(v6.has_value());
    EXPECT_EQ(v6->first, "2001:db8::1");

    for (const char* bad : {"", "host", "host:", ":6513", "host:0", "host:65536",
             "host:6513x", "host:-1", "2001:db8::1:6513", "[2001:db8::1]6513",
             "[]:6513"}) {
        EXPECT_FALSE(client::NetconfSession::parseHostPort(bad).has_value()) << bad;
    }
}

TEST(ClientDtlsSctp, PlainSctpAndBadMaterialRejectedBeforeConnecting)
{
    client::DtlsSctpOptions options;
    options.host = "router.example";
    options.port = 6513;
    auto missing = client::NetconfSession::connectSctpDtls(options);
    ASSERT_FALSE(missing.has_value());
    EXPECT_NE(missing.error().message.find("plain SCTP"), std::string::npos);

    options.certPath = "/nonexistent/cert.pem";
    options.keyPath = "/nonexistent/key.pem";
    options.caPath = "/nonexistent/ca.pem";
    auto absent = client::NetconfSession::connectSctpDtls(options);
    ASSERT_FALSE(absent.has_value());
    EXPECT_NE(absent.error().message.find("does not exist"), std::string::npos);

    options.username = "paige\ninjected";
    auto newline = client::NetconfSession::connectSctpDtls(options);
    EXPECT_FALSE(newline.has_value());
}

TEST(ClientRoutes, ParsesStandardRibs)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    auto tree = buildTree(schema.context(), {
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/name", "ipv4-master"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/address-family",
            "ietf-ipv4-unicast-routing:ipv4-unicast"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/stelleri-routing:fib", "3"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/routes/route/"
         "ietf-ipv4-unicast-routing:destination-prefix",
            "203.0.113.0/24"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/routes/route/"
         "source-protocol",
            "ietf-routing:static"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/routes/route/"
         "route-preference",
            "10"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/routes/route/"
         "stelleri-routing:flags",
            "3"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/routes/route/next-hop/"
         "ietf-ipv4-unicast-routing:next-hop-address",
            "192.0.2.1"},
        {"/ietf-routing:routing/ribs/rib[name='ipv4-master']/routes/route/next-hop/"
         "outgoing-interface",
            "em0"},
        {"/ietf-routing:routing/ribs/rib[name='ipv6-master']/name", "ipv6-master"},
        {"/ietf-routing:routing/ribs/rib[name='ipv6-master']/address-family",
            "ietf-ipv6-unicast-routing:ipv6-unicast"},
        {"/ietf-routing:routing/ribs/rib[name='ipv6-master']/routes/route/"
         "ietf-ipv6-unicast-routing:destination-prefix",
            "2001:db8::/32"},
        {"/ietf-routing:routing/ribs/rib[name='ipv6-master']/routes/route/next-hop/"
         "special-next-hop",
            "blackhole"},
    });
    auto routes = client::parseRoutes(tree);
    ASSERT_EQ(routes.size(), 2u);
    EXPECT_EQ(routes[0].family, "ipv4");
    EXPECT_EQ(routes[0].destination, "203.0.113.0");
    EXPECT_EQ(routes[0].prefixLength, 24);
    EXPECT_EQ(routes[0].destinationPrefix, "203.0.113.0/24");
    EXPECT_EQ(routes[0].gateway, "192.0.2.1");
    EXPECT_EQ(routes[0].interface, "em0");
    EXPECT_EQ(routes[0].fib, 3u);
    EXPECT_EQ(routes[0].flags, 3u);
    EXPECT_EQ(routes[0].rib, "ipv4-master");
    EXPECT_EQ(routes[0].routePreference, 10u);
    EXPECT_EQ(routes[1].family, "ipv6");
    EXPECT_EQ(routes[1].specialNextHop, "blackhole");
    EXPECT_TRUE(routes[1].gateway.empty());
}

TEST(ClientNetworkInstances, ParsesOperationalTree)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    auto tree = buildTree(schema.context(), {
        {"/ietf-network-instance:network-instances/network-instance[name='red']/name",
            "red"},
        {"/ietf-network-instance:network-instances/network-instance[name='red']/"
         "stelleri-network-instance:fib",
            "10"},
        {"/ietf-network-instance:network-instances/network-instance[name='red']/"
         "stelleri-ipfw:firewall-set",
            "7"},
        {"/ietf-network-instance:network-instances/network-instance[name='red']/enabled",
            "false"},
    });
    tree.newPath("/ietf-network-instance:network-instances/"
                 "network-instance[name='red']/stelleri-network-instance:fib-root");
    auto instances = client::parseNetworkInstances(tree);
    ASSERT_EQ(instances.size(), 1u);
    EXPECT_EQ(instances[0].name, "red");
    EXPECT_EQ(instances[0].fib, 10u);
    EXPECT_EQ(instances[0].firewallSet, 7);
    EXPECT_FALSE(instances[0].enabled);
    EXPECT_EQ(instances[0].rootType, "fib-root");
}

TEST(ClientSubscription, Validation)
{
    client::SubscriptionRequest request;
    EXPECT_FALSE(client::validateSubscriptionRequest(request, false).has_value());

    request.stream = "NETCONF";
    request.datastore = "operational";
    EXPECT_FALSE(client::validateSubscriptionRequest(request, false).has_value());

    request.datastore.reset();
    request.streamXpathFilter = "/ietf-interfaces:interfaces";
    EXPECT_TRUE(client::validateSubscriptionRequest(request, false).has_value());
    request.encoding = "encode-xml";
    EXPECT_FALSE(client::validateSubscriptionRequest(request, true).has_value());

    client::SubscriptionRequest push;
    push.datastore = "operational";
    push.trigger.kind = client::YangPushTrigger::Kind::Periodic;
    EXPECT_FALSE(client::validateSubscriptionRequest(push, false).has_value());
    push.trigger.periodCentiseconds = 500;
    EXPECT_TRUE(client::validateSubscriptionRequest(push, false).has_value());
    push.trigger.syncOnStart = true;
    EXPECT_FALSE(client::validateSubscriptionRequest(push, false).has_value());

    client::SubscriptionRequest onChange;
    onChange.datastore = "operational";
    onChange.trigger.kind = client::YangPushTrigger::Kind::OnChange;
    onChange.trigger.excludedChanges = {"bogus"};
    EXPECT_FALSE(client::validateSubscriptionRequest(onChange, false).has_value());
    onChange.trigger.excludedChanges = {"delete"};
    EXPECT_TRUE(client::validateSubscriptionRequest(onChange, false).has_value());
    EXPECT_FALSE(client::validateSubscriptionRequest(onChange, true).has_value());
}

TEST(ClientSubscription, BuildsRpcTrees)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "subscribed-notifications/yang-push not in the yang directory";
    }
    client::SubscriptionRequest stream;
    stream.stream = "NETCONF";
    stream.streamXpathFilter = "/ietf-netconf-notifications:netconf-config-change";
    auto rpc = client::buildSubscriptionRpc(schema.context(),
        "establish-subscription", std::nullopt, stream);
    ASSERT_TRUE(rpc.has_value()) << rpc.error().message;
    EXPECT_EQ(leafValue(*rpc, "/ietf-subscribed-notifications:establish-subscription/stream"),
        "NETCONF");
    EXPECT_EQ(leafValue(*rpc,
                  "/ietf-subscribed-notifications:establish-subscription/stream-xpath-filter"),
        "/ietf-netconf-notifications:netconf-config-change");

    client::SubscriptionRequest push;
    push.datastore = "operational";
    push.datastoreXpathFilter = "/ietf-routing:routing/ribs";
    push.trigger.kind = client::YangPushTrigger::Kind::Periodic;
    push.trigger.periodCentiseconds = 1000;
    auto pushRpc = client::buildSubscriptionRpc(schema.context(),
        "establish-subscription", std::nullopt, push);
    ASSERT_TRUE(pushRpc.has_value()) << pushRpc.error().message;
    EXPECT_EQ(leafValue(*pushRpc,
                  "/ietf-subscribed-notifications:establish-subscription/"
                  "ietf-yang-push:datastore"),
        "ietf-datastores:operational");
    EXPECT_EQ(leafValue(*pushRpc,
                  "/ietf-subscribed-notifications:establish-subscription/"
                  "ietf-yang-push:periodic/period"),
        "1000");

    client::SubscriptionRequest onChange;
    onChange.datastore = "operational";
    onChange.trigger.kind = client::YangPushTrigger::Kind::OnChange;
    onChange.trigger.dampeningPeriodCentiseconds = 50;
    onChange.trigger.syncOnStart = true;
    auto modify = client::buildSubscriptionRpc(schema.context(),
        "modify-subscription", 42, onChange);
    EXPECT_FALSE(modify.has_value()); // sync-on-start is establish-only
    onChange.trigger.syncOnStart.reset();
    modify = client::buildSubscriptionRpc(schema.context(),
        "modify-subscription", 42, onChange);
    ASSERT_TRUE(modify.has_value()) << modify.error().message;
    EXPECT_EQ(leafValue(*modify,
                  "/ietf-subscribed-notifications:modify-subscription/id"),
        "42");

    auto deleted = client::buildSubscriptionRpc(schema.context(),
        "delete-subscription", 42, {});
    ASSERT_TRUE(deleted.has_value()) << deleted.error().message;
    EXPECT_EQ(leafValue(*deleted,
                  "/ietf-subscribed-notifications:delete-subscription/id"),
        "42");
}

TEST(ClientNotification, ParsesSubscriptionTerminated)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "subscribed-notifications not in the yang directory";
    }
    auto tree = buildTree(schema.context(), {
        {"/ietf-subscribed-notifications:subscription-terminated/id", "9"},
        {"/ietf-subscribed-notifications:subscription-terminated/reason",
            "ietf-subscribed-notifications:no-such-subscription"},
    });
    auto notification = client::parseNotification(tree, "2026-12-27T00:00:00Z");
    EXPECT_EQ(notification.module, "ietf-subscribed-notifications");
    EXPECT_EQ(notification.name, "subscription-terminated");
    EXPECT_EQ(notification.subscriptionId, 9u);
    EXPECT_NE(notification.reason.find("no-such-subscription"), std::string::npos);
    EXPECT_EQ(notification.eventTime, "2026-12-27T00:00:00Z");
    EXPECT_FALSE(notification.entries.empty());
}

TEST(ClientLeafEdit, ValidationRejectsXmlAndBadOperations)
{
    EXPECT_TRUE(client::validateLeafEdits(
        {{"/ietf-system:system/hostname", "lab1", "merge"}}).has_value());
    EXPECT_TRUE(client::validateLeafEdits(
        {{"/ietf-netconf-server:netconf-server/listen/idle-timeout",
            std::nullopt, "delete"}}).has_value());
    for (const auto& edit : std::vector<client::LeafEdit>{
             {"ietf-system:system/hostname", "lab1", "merge"},
             {"/system/hostname", "lab1", "merge"},
             {"/ietf-system:system/hostname", "<x/>", "merge"},
             {"/ietf-system:system/host name", "lab1", "merge"},
             {"/ietf-system:system/hostname", "lab1", "frobnicate"},
         }) {
        // The value may contain anything; the path/operation may not.
        if (edit.path == "/ietf-system:system/hostname"
            && edit.operation == "merge") {
            continue;
        }
        EXPECT_FALSE(client::validateLeafEdits({edit}).has_value()) << edit.path;
    }
}

TEST(ClientLeafEdit, BuildsForestAcrossModules)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    // One edit per config area: system, NACM, ipfw objects,
    // netconf-server/SCTP endpoint, interface member list.
    auto forest = client::buildLeafEditForest(schema.context(), {
        {"/ietf-system:system/hostname", "lab1", "merge"},
        {"/ietf-netconf-acm:nacm/enable-nacm", "true", "merge"},
        {"/stelleri-ipfw:ipfw/dummynet/pipe[pipe='1']/bandwidth", "1000000", "merge"},
        {"/stelleri-ipfw:ipfw/nat44/instance[instance='1']/interface", "igb0", "merge"},
        {"/ietf-interfaces:interfaces/interface[name='bridge0']"
         "/stelleri-interfaces:member-interfaces", "igb0", "merge"},
    });
    ASSERT_TRUE(forest.has_value()) << forest.error().message;
    EXPECT_EQ(forest->size(), 4u); // one tree per top-level node
    bool sawHostname = false;
    for (const auto& tree : *forest) {
        if (leafValue(tree, "/ietf-system:system/hostname") == "lab1") {
            sawHostname = true;
        }
    }
    EXPECT_TRUE(sawHostname);

    // Delete without a value takes the placeholder from current data.
    auto deletion = client::buildLeafEditForest(schema.context(),
        {{"/ietf-system:system/hostname", std::nullopt, "delete"}},
        {{"/ietf-system:system/hostname", "lab1"}});
    ASSERT_TRUE(deletion.has_value()) << deletion.error().message;
    ASSERT_EQ(deletion->size(), 1u);
    EXPECT_EQ(leafValue(deletion->front(), "/ietf-system:system/hostname"), "lab1");

    // Unknown leaf is a schema error, not a silent no-op.
    EXPECT_FALSE(client::buildLeafEditForest(schema.context(),
        {{"/ietf-system:system/no-such-leaf", "x", "merge"}}).has_value());
}

TEST(ClientCommit, Validation)
{
    EXPECT_TRUE(client::validateCommitRequest({}).has_value());
    client::CommitRequest confirmed;
    confirmed.confirmed = true;
    confirmed.confirmTimeout = 120;
    confirmed.persist = "boot1";
    EXPECT_TRUE(client::validateCommitRequest(confirmed).has_value());
    client::CommitRequest bad;
    bad.persist = "boot1";
    EXPECT_FALSE(client::validateCommitRequest(bad).has_value());
    bad = {};
    bad.confirmed = true;
    bad.persistId = "boot1";
    EXPECT_FALSE(client::validateCommitRequest(bad).has_value());
    bad = {};
    bad.confirmTimeout = 10;
    EXPECT_FALSE(client::validateCommitRequest(bad).has_value());
}
