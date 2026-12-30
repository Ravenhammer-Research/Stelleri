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
        // routes/route is a keyless list: an absolute newPath() for
        // each leaf would create a separate route entry. Group
        // consecutive leaves of one route onto the same entry.
        constexpr std::string_view kRouteMarker = "/routes/route/";
        const auto marker = path.find(kRouteMarker);
        if (root && marker != std::string::npos) {
            const std::string routeParent = path.substr(0, marker);
            const std::string suffix = path.substr(marker + kRouteMarker.size());
            auto routesNode = root->findPath(routeParent + "/routes");
            if (routesNode) {
                std::optional<libyang::DataNode> lastRoute;
                std::optional<libyang::DataNode> routeWithDest;
                for (auto child : routesNode->immediateChildren()) {
                    if (child.schema().name() == "route") {
                        lastRoute = child;
                        if (child.findPath(suffix.substr(0, suffix.find('/')))) {
                            routeWithDest = child;
                        }
                    }
                }
                // A destination-prefix leaf starts a new route entry;
                // other leaves belong to the entry that has none yet,
                // or to the most recent entry.
                std::optional<libyang::DataNode> route;
                if (suffix.find("destination-prefix") != std::string::npos
                    || !lastRoute) {
                    route = routesNode->newPath("route");
                } else {
                    route = routeWithDest ? routeWithDest : lastRoute;
                }
                route->newPath(suffix, value, libyang::CreationOptions::Update);
                continue;
            }
        }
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

TEST(ClientEditBatch, BuildsOneForestAcrossDomains)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    client::EditBatch batch;
    client::InterfaceEdit interface;
    interface.name = "igb0";
    interface.description = "uplink";
    interface.enabled = true;
    batch.interfaces.push_back(interface);
    client::AddressEdit address;
    address.interface = "igb0";
    address.family = "ipv4";
    address.ip = "192.0.2.1";
    address.prefixLength = 24;
    batch.addresses.push_back(address);
    client::StaticRouteEdit route;
    route.family = "ipv4";
    route.destinationPrefix = "203.0.113.0/24";
    route.gateway = "192.0.2.254";
    batch.staticRoutes.push_back(route);
    client::SystemEdit system;
    system.hostname = "lab1";
    system.timezoneName = "America/Los_Angeles";
    client::SystemEdit::NtpServer ntp;
    ntp.name = "192.0.2.10";
    ntp.address = "192.0.2.10";
    ntp.prefer = true;
    system.ntpServers.push_back(ntp);
    batch.system.push_back(system);
    client::AclEdit acl;
    acl.name = "edge";
    acl.type = "ipv4-acl-type";
    acl.ipfwSet = 10;
    batch.acls.push_back(acl);
    // A generic leaf edit in a domain the batch already touches must
    // merge into that domain's tree, not add a second top-level tree.
    batch.leaves.push_back({"/ietf-system:system/contact", "ops@example", "merge"});
    batch.leaves.push_back({"/ietf-system:system/location", std::nullopt, "delete"});

    client::Interface known;
    known.name = "igb0";
    known.type = "iana-if-type:ethernetCsmacd";
    auto forest = client::buildEditBatchForest(schema.context(), batch, {known},
        {{"/ietf-system:system/location", "lab"}});
    ASSERT_TRUE(forest.has_value()) << forest.error().message;
    // interfaces, routing, system, acls: one tree per top-level node.
    EXPECT_EQ(forest->size(), 4u);
    const auto valueAt = [&forest](const std::string& path) {
        for (const auto& tree : *forest) {
            if (auto value = leafValue(tree, path); !value.empty()) {
                return value;
            }
        }
        return std::string{};
    };
    EXPECT_EQ(valueAt("/ietf-interfaces:interfaces/interface[name='igb0']/description"),
        "uplink");
    EXPECT_EQ(valueAt("/ietf-interfaces:interfaces/interface[name='igb0']"
                      "/ietf-ip:ipv4/address[ip='192.0.2.1']/prefix-length"),
        "24");
    EXPECT_EQ(valueAt("/ietf-system:system/hostname"), "lab1");
    EXPECT_EQ(valueAt("/ietf-system:system/clock/timezone-name"), "America/Los_Angeles");
    EXPECT_EQ(valueAt("/ietf-system:system/contact"), "ops@example");
    EXPECT_EQ(valueAt("/ietf-access-control-list:acls/acl[name='edge']"
                      "/stelleri-ipfw:ipfw-set"),
        "10");
    // The leaf delete carries ietf-netconf operation metadata.
    bool sawDelete = false;
    for (const auto& tree : *forest) {
        auto location = tree.findPath("/ietf-system:system/location");
        if (!location) {
            continue;
        }
        for (auto meta : location->meta()) {
            if (meta.name() == "operation" && meta.valueStr() == "delete") {
                sawDelete = true;
            }
        }
    }
    EXPECT_TRUE(sawDelete);

    // A bad domain edit fails the whole forest build (nothing sent).
    client::EditBatch bad;
    client::SystemEdit badSystem;
    badSystem.timezoneName = "UTC";
    badSystem.timezoneUtcOffset = 0;
    bad.system.push_back(badSystem);
    EXPECT_FALSE(client::buildEditBatchForest(schema.context(), bad).has_value());
    EXPECT_TRUE(client::EditBatch{}.empty());
}

TEST(ClientSubscription, SubtreeFilterValidationAndRpc)
{
    client::SubscriptionRequest stream;
    stream.stream = "NETCONF";
    stream.streamSubtreeFilter = {
        {"/ietf-interfaces:interfaces/interface[name='igb0']/enabled", std::nullopt},
        {"/ietf-system:system/hostname", "lab1"},
    };
    EXPECT_TRUE(client::validateSubscriptionRequest(stream, false).has_value());
    EXPECT_TRUE(client::validateSubscriptionRequest(stream, true).has_value());

    auto both = stream;
    both.streamXpathFilter = "/ietf-interfaces:interfaces";
    EXPECT_FALSE(client::validateSubscriptionRequest(both, false).has_value());
    auto wrongTarget = stream;
    wrongTarget.stream.reset();
    wrongTarget.datastore = "operational";
    EXPECT_FALSE(client::validateSubscriptionRequest(wrongTarget, false).has_value());
    auto badPath = stream;
    badPath.streamSubtreeFilter = {{"interfaces/interface", std::nullopt}};
    EXPECT_FALSE(client::validateSubscriptionRequest(badPath, false).has_value());
    auto emptyValue = stream;
    emptyValue.streamSubtreeFilter = {{"/ietf-system:system/hostname", ""}};
    EXPECT_FALSE(client::validateSubscriptionRequest(emptyValue, false).has_value());

    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "subscribed-notifications/yang-push not in the yang directory";
    }
    const auto childNamed = [](const libyang::DataNode& parent, const std::string& name) {
        for (auto child : parent.immediateChildren()) {
            if (child.schema().name() == name) {
                return std::optional<libyang::DataNode>(child);
            }
        }
        return std::optional<libyang::DataNode>{};
    };
    auto rpc = client::buildSubscriptionRpc(schema.context(),
        "establish-subscription", std::nullopt, stream);
    ASSERT_TRUE(rpc.has_value()) << rpc.error().message;
    auto filter = childNamed(*rpc, "stream-subtree-filter");
    ASSERT_TRUE(filter.has_value());
    // The anydata carries the filter forest as data nodes: the
    // content-match hostname leaf and the interface selection chain.
    // (libyang-cpp child iteration does not descend into anydata, so
    // verify through the serialized form.)
    const auto printed = filter->printStr(libyang::DataFormat::XML,
        libyang::PrintFlags::WithDefaultsExplicit).value_or("");
    EXPECT_NE(printed.find("lab1"), std::string::npos) << printed;
    EXPECT_NE(printed.find("igb0"), std::string::npos) << printed;
    EXPECT_NE(printed.find("enabled"), std::string::npos) << printed;

    client::SubscriptionRequest push;
    push.datastore = "operational";
    push.datastoreSubtreeFilter = {
        {"/ietf-interfaces:interfaces/interface[name='igb0']", std::nullopt},
    };
    push.trigger.kind = client::YangPushTrigger::Kind::Periodic;
    push.trigger.periodCentiseconds = 1000;
    auto pushRpc = client::buildSubscriptionRpc(schema.context(),
        "establish-subscription", std::nullopt, push);
    ASSERT_TRUE(pushRpc.has_value()) << pushRpc.error().message;
    EXPECT_TRUE(childNamed(*pushRpc, "datastore-subtree-filter").has_value());

    // Modify carries a subtree filter too.
    auto modify = client::buildSubscriptionRpc(schema.context(),
        "modify-subscription", 42, stream);
    ASSERT_TRUE(modify.has_value()) << modify.error().message;
    EXPECT_TRUE(childNamed(*modify, "stream-subtree-filter").has_value());
}

TEST(ClientSystem, ParsesConfigAndState)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    auto tree = buildTree(schema.context(), {
        {"/ietf-system:system/hostname", "lab1"},
        {"/ietf-system:system/contact", "ops@example"},
        {"/ietf-system:system/clock/timezone-name", "America/Los_Angeles"},
        {"/ietf-system:system/ntp/enabled", "true"},
        {"/ietf-system:system/ntp/server[name='ntp1']/udp/address", "192.0.2.10"},
        {"/ietf-system:system/ntp/server[name='ntp1']/association-type", "server"},
        {"/ietf-system:system/ntp/server[name='ntp1']/prefer", "true"},
        {"/ietf-system:system/dns-resolver/search", "example.org"},
        {"/ietf-system:system/dns-resolver/server[name='dns1']/udp-and-tcp/address",
            "192.0.2.53"},
        {"/ietf-system:system/dns-resolver/options/timeout", "3"},
        {"/ietf-system:system/dns-resolver/options/attempts", "4"},
    });
    auto config = client::parseSystemConfig(tree);
    EXPECT_EQ(config.hostname, "lab1");
    EXPECT_EQ(config.contact, "ops@example");
    EXPECT_EQ(config.timezoneName, "America/Los_Angeles");
    ASSERT_TRUE(config.ntpEnabled.has_value());
    EXPECT_TRUE(*config.ntpEnabled);
    ASSERT_EQ(config.ntpServers.size(), 1u);
    EXPECT_EQ(config.ntpServers[0].name, "ntp1");
    EXPECT_EQ(config.ntpServers[0].address, "192.0.2.10");
    EXPECT_EQ(config.ntpServers[0].associationType, "server");
    ASSERT_TRUE(config.ntpServers[0].prefer.has_value());
    EXPECT_TRUE(*config.ntpServers[0].prefer);
    ASSERT_EQ(config.dnsSearch.size(), 1u);
    EXPECT_EQ(config.dnsSearch[0], "example.org");
    ASSERT_EQ(config.dnsServers.size(), 1u);
    EXPECT_EQ(config.dnsServers[0].address, "192.0.2.53");
    EXPECT_EQ(config.dnsTimeout, 3u);
    EXPECT_EQ(config.dnsAttempts, 4u);
    EXPECT_FALSE(config.entries.empty());

    auto stateTree = buildTree(schema.context(), {
        {"/ietf-system:system-state/platform/os-name", "FreeBSD"},
        {"/ietf-system:system-state/platform/os-release", "16.0-CURRENT"},
        {"/ietf-system:system-state/platform/machine", "amd64"},
        {"/ietf-system:system-state/clock/current-datetime", "2026-12-27T00:00:00Z"},
        {"/ietf-system:system-state/clock/boot-datetime", "2026-12-26T00:00:00Z"},
    });
    auto state = client::parseSystemState(stateTree);
    EXPECT_TRUE(state.available);
    EXPECT_EQ(state.osName, "FreeBSD");
    EXPECT_EQ(state.osRelease, "16.0-CURRENT");
    EXPECT_EQ(state.machine, "amd64");
    EXPECT_EQ(state.currentDatetime, "2026-12-27T00:00:00Z");
    EXPECT_EQ(state.bootDatetime, "2026-12-26T00:00:00Z");
    EXPECT_FALSE(client::parseSystemState(tree).available);
}


TEST(ClientInterfaceCloneTypes, EveryDriverMapsToATypeIdentity)
{
    const auto types = client::interfaceCloneTypes();
    EXPECT_EQ(types.size(), 24U);
    EXPECT_EQ(client::cloneTypeIdentity("vlan"), "iana-if-type:l2vlan");
    EXPECT_EQ(client::cloneTypeIdentity("bridge"), "iana-if-type:bridge");
    EXPECT_EQ(client::cloneTypeIdentity("lagg"), "iana-if-type:ieee8023adLag");
    EXPECT_EQ(client::cloneTypeIdentity("lo"), "iana-if-type:softwareLoopback");
    EXPECT_EQ(client::cloneTypeIdentity("epair"), "stelleri-if-type:epair");
    EXPECT_EQ(client::cloneTypeIdentity("tap"), "stelleri-if-type:tap");
    EXPECT_EQ(client::cloneTypeIdentity("tun"), "stelleri-if-type:tun");
    EXPECT_EQ(client::cloneTypeIdentity("gif"), "stelleri-if-type:gif");
    for (const char* driver :
        {"gre", "vxlan", "geneve", "wg", "ovpn", "me", "disc", "enc",
            "pflog", "pfsync", "faith"}) {
        EXPECT_EQ(client::cloneTypeIdentity(driver),
            std::string("stelleri-if-type:") + driver)
            << driver;
    }
    EXPECT_EQ(client::cloneTypeIdentity("stf"), "iana-if-type:sixToFour");
    for (const char* driver : {"carp", "ppp", "sppp"}) {
        EXPECT_EQ(client::cloneTypeIdentity(driver), "iana-if-type:other")
            << driver;
    }
    EXPECT_EQ(client::cloneTypeIdentity("wlan"), "iana-if-type:ieee80211");
    EXPECT_EQ(client::cloneTypeIdentity("bogus"), std::nullopt);
}

TEST(ClientInterfaceCloneTypes, ForestCarriesCloneTypeAndIdentity)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    client::EditBatch batch;
    client::InterfaceEdit carp;
    carp.name = "carp0";
    carp.cloneType = "carp";
    batch.interfaces.push_back(carp);
    client::InterfaceEdit loopback;
    loopback.name = "lo1";
    loopback.cloneType = "lo";
    batch.interfaces.push_back(loopback);
    auto forest = client::buildEditBatchForest(schema.context(), batch);
    ASSERT_TRUE(forest.has_value()) << forest.error().message;
    ASSERT_EQ(forest->size(), 1U);
    const auto carpType = leafValue((*forest)[0],
        "/ietf-interfaces:interfaces/interface[name='carp0']/type");
    EXPECT_NE(carpType.find("other"), std::string::npos) << carpType;
    EXPECT_EQ(leafValue((*forest)[0],
                  "/ietf-interfaces:interfaces/interface[name='carp0']"
                  "/stelleri-interfaces:clone-type"),
        "carp");
    const auto loType = leafValue((*forest)[0],
        "/ietf-interfaces:interfaces/interface[name='lo1']/type");
    EXPECT_NE(loType.find("softwareLoopback"), std::string::npos) << loType;

    client::EditBatch bad;
    client::InterfaceEdit unknown;
    unknown.name = "bogus0";
    unknown.cloneType = "bogus";
    bad.interfaces.push_back(unknown);
    EXPECT_FALSE(
        client::buildEditBatchForest(schema.context(), bad).has_value());
}

TEST(ClientKeystore, ParsesMasked)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    auto tree = buildTree(schema.context(), {
        {"/ietf-keystore:keystore/symmetric-keys/symmetric-key[name='wifi']"
         "/key-format",
            "ietf-crypto-types:octet-string-key-format"},
        {"/ietf-keystore:keystore/symmetric-keys/symmetric-key[name='wifi']"
         "/cleartext-symmetric-key",
            "c2VjcmV0"},
        {"/ietf-keystore:keystore/asymmetric-keys/asymmetric-key[name='host']"
         "/public-key-format",
            "ietf-crypto-types:subject-public-key-info-format"},
        {"/ietf-keystore:keystore/asymmetric-keys/asymmetric-key[name='host']"
         "/public-key",
            "cHVi"},
        {"/ietf-keystore:keystore/asymmetric-keys/asymmetric-key[name='host']"
         "/private-key-format",
            "ietf-crypto-types:one-asymmetric-key-format"},
        {"/ietf-keystore:keystore/asymmetric-keys/asymmetric-key[name='host']"
         "/cleartext-private-key",
            "cHJpdg=="},
        {"/ietf-keystore:keystore/asymmetric-keys/asymmetric-key[name='host']"
         "/certificates/certificate[name='ee']/cert-data",
            "Y2VydA=="},
    });
    auto store = client::parseKeystore(tree);
    ASSERT_EQ(store.symmetricKeys.size(), 1U);
    EXPECT_EQ(store.symmetricKeys[0].name, "wifi");
    EXPECT_EQ(store.symmetricKeys[0].keyType, "cleartext");
    EXPECT_NE(store.symmetricKeys[0].keyFormat.find("octet-string"),
        std::string::npos);
    ASSERT_EQ(store.asymmetricKeys.size(), 1U);
    EXPECT_EQ(store.asymmetricKeys[0].name, "host");
    EXPECT_TRUE(store.asymmetricKeys[0].hasPublicKey);
    EXPECT_EQ(store.asymmetricKeys[0].privateKeyType, "cleartext");
    ASSERT_EQ(store.asymmetricKeys[0].certificates.size(), 1U);
    EXPECT_EQ(store.asymmetricKeys[0].certificates[0], "ee");
    // No secret material in the parsed structs (by construction:
    // there is no field that could hold it).
}

TEST(ClientTruststore, ParsesMasked)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    auto tree = buildTree(schema.context(), {
        {"/ietf-truststore:truststore/certificate-bags"
         "/certificate-bag[name='ca']/description",
            "client CA"},
        {"/ietf-truststore:truststore/certificate-bags"
         "/certificate-bag[name='ca']/certificate[name='root']/cert-data",
            "Y2VydA=="},
    });
    auto store = client::parseTruststore(tree);
    ASSERT_EQ(store.certificates.size(), 1U);
    EXPECT_EQ(store.certificates[0].bag, "ca");
    EXPECT_EQ(store.certificates[0].bagDescription, "client CA");
    EXPECT_EQ(store.certificates[0].name, "root");
    EXPECT_TRUE(store.certificates[0].hasCertData);
}

TEST(ClientAclEth, ParsesEthAndMixed)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    auto tree = buildTree(schema.context(), {
        {"/ietf-access-control-list:acls/acl[name='l2']/type",
            "ietf-access-control-list:eth-acl-type"},
        {"/ietf-access-control-list:acls/acl[name='l2']/aces/ace[name='arp']"
         "/matches/eth/source-mac-address",
            "02:00:00:00:00:01"},
        {"/ietf-access-control-list:acls/acl[name='l2']/aces/ace[name='arp']"
         "/matches/eth/source-mac-address-mask",
            "ff:ff:ff:00:00:00"},
        {"/ietf-access-control-list:acls/acl[name='l2']/aces/ace[name='arp']"
         "/matches/eth/ethertype",
            "arp"},
        {"/ietf-access-control-list:acls/acl[name='l2']/aces/ace[name='arp']"
         "/actions/forwarding",
            "ietf-access-control-list:accept"},
        {"/ietf-access-control-list:acls/acl[name='mix']/type",
            "ietf-access-control-list:mixed-eth-ipv4-acl-type"},
        {"/ietf-access-control-list:acls/acl[name='mix']/aces/ace[name='web']"
         "/matches/eth/destination-mac-address",
            "02:00:00:00:00:02"},
        {"/ietf-access-control-list:acls/acl[name='mix']/aces/ace[name='web']"
         "/matches/ipv4/destination-ipv4-network",
            "192.0.2.2/32"},
        {"/ietf-access-control-list:acls/acl[name='mix']/aces/ace[name='web']"
         "/actions/forwarding",
            "ietf-access-control-list:accept"},
    });
    auto acls = client::parseAcls(tree);
    ASSERT_EQ(acls.size(), 2U);
    ASSERT_EQ(acls[0].aceDetails.size(), 1U);
    EXPECT_EQ(acls[0].aceDetails[0].family, "eth");
    EXPECT_EQ(acls[0].aceDetails[0].ethSourceMac, "02:00:00:00:00:01");
    EXPECT_EQ(acls[0].aceDetails[0].ethSourceMacMask, "ff:ff:ff:00:00:00");
    EXPECT_EQ(acls[0].aceDetails[0].ethertype, "arp");
    EXPECT_NE(acls[0].aceSummaries[0].find("eth 02:00:00:00:00:01/"),
        std::string::npos);
    ASSERT_EQ(acls[1].aceDetails.size(), 1U);
    EXPECT_EQ(acls[1].aceDetails[0].family, "ipv4");
    EXPECT_EQ(acls[1].aceDetails[0].ethDestinationMac, "02:00:00:00:00:02");
    EXPECT_EQ(acls[1].aceDetails[0].destinationNetwork, "192.0.2.2/32");
}

TEST(ClientKeystoreTruststoreEth, BatchBuildsOneForest)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    client::EditBatch batch;
    client::SymmetricKeyEdit symmetric;
    symmetric.name = "wifi";
    symmetric.keyFormat = "octet-string-key-format";
    symmetric.cleartextKey = "c2VjcmV0";
    batch.symmetricKeys.push_back(symmetric);
    client::AsymmetricKeyEdit asymmetric;
    asymmetric.name = "host";
    asymmetric.publicKeyFormat = "subject-public-key-info-format";
    asymmetric.publicKey = "cHVi";
    asymmetric.privateKeyFormat = "one-asymmetric-key-format";
    asymmetric.cleartextPrivateKey = "cHJpdg==";
    asymmetric.certificates.push_back({"ee", "Y2VydA==", false});
    batch.asymmetricKeys.push_back(asymmetric);
    client::TruststoreCertificateEdit cert;
    cert.bag = "ca";
    cert.bagDescription = "client CA";
    cert.name = "root";
    cert.certData = "Y2VydA==";
    batch.truststoreCertificates.push_back(cert);
    client::AclEdit acl;
    acl.name = "mix";
    acl.type = "mixed-eth-ipv4-acl-type";
    acl.ipfwSet = 20;
    client::AceEdit ace;
    ace.name = "web";
    ace.family = "ipv4";
    ace.destinationNetwork = "192.0.2.2/32";
    ace.ethDestinationMac = "02:00:00:00:00:02";
    ace.ethertype = "ipv4";
    ace.forwarding = "accept";
    acl.aces.push_back(ace);
    client::AceEdit ethOnly;
    ethOnly.name = "arp";
    ethOnly.family = "eth";
    ethOnly.ethSourceMac = "02:00:00:00:00:01";
    ethOnly.ethertype = "arp";
    ethOnly.forwarding = "drop";
    acl.aces.push_back(ethOnly);
    batch.acls.push_back(acl);

    auto forest = client::buildEditBatchForest(schema.context(), batch);
    ASSERT_TRUE(forest.has_value()) << forest.error().message;
    // keystore, truststore, acls: one tree per top-level node.
    EXPECT_EQ(forest->size(), 3U);
    const auto valueAt = [&forest](const std::string& path) {
        for (const auto& tree : *forest) {
            if (auto value = leafValue(tree, path); !value.empty()) {
                return value;
            }
        }
        return std::string{};
    };
    EXPECT_EQ(valueAt("/ietf-keystore:keystore/symmetric-keys"
                      "/symmetric-key[name='wifi']/cleartext-symmetric-key"),
        "c2VjcmV0");
    EXPECT_EQ(valueAt("/ietf-keystore:keystore/asymmetric-keys"
                      "/asymmetric-key[name='host']/certificates"
                      "/certificate[name='ee']/cert-data"),
        "Y2VydA==");
    EXPECT_EQ(valueAt("/ietf-truststore:truststore/certificate-bags"
                      "/certificate-bag[name='ca']/certificate[name='root']"
                      "/cert-data"),
        "Y2VydA==");
    EXPECT_EQ(valueAt("/ietf-access-control-list:acls/acl[name='mix']"
                      "/aces/ace[name='web']/matches/eth"
                      "/destination-mac-address"),
        "02:00:00:00:00:02");
    EXPECT_EQ(valueAt("/ietf-access-control-list:acls/acl[name='mix']"
                      "/aces/ace[name='arp']/matches/eth/ethertype"),
        "arp");

    // Deletes build too.
    client::EditBatch deletes;
    client::SymmetricKeyEdit removeSymmetric;
    removeSymmetric.name = "wifi";
    removeSymmetric.remove = true;
    deletes.symmetricKeys.push_back(removeSymmetric);
    client::TruststoreCertificateEdit removeBag;
    removeBag.bag = "ca";
    removeBag.removeBag = true;
    deletes.truststoreCertificates.push_back(removeBag);
    EXPECT_TRUE(
        client::buildEditBatchForest(schema.context(), deletes).has_value());
}

TEST(ClientKeystoreTruststoreEth, ValidationRejects)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    const auto rejects = [&schema](const client::EditBatch& batch) {
        return !client::buildEditBatchForest(schema.context(), batch)
                    .has_value();
    };
    {
        client::EditBatch batch;
        client::SymmetricKeyEdit edit;
        edit.name = "wifi";
        edit.cleartextKey = "c2VjcmV0"; // no key-format
        batch.symmetricKeys.push_back(edit);
        EXPECT_TRUE(rejects(batch));
    }
    {
        client::EditBatch batch;
        client::AsymmetricKeyEdit edit;
        edit.name = "host";
        edit.publicKey = "cHVi"; // no public-key-format
        batch.asymmetricKeys.push_back(edit);
        EXPECT_TRUE(rejects(batch));
    }
    {
        client::EditBatch batch;
        client::TruststoreCertificateEdit edit;
        edit.bag = "ca";
        edit.name = "root"; // no cert-data (mandatory)
        batch.truststoreCertificates.push_back(edit);
        EXPECT_TRUE(rejects(batch));
    }
    {
        client::EditBatch batch;
        client::AclEdit acl;
        acl.name = "l2";
        acl.type = "eth-acl-type";
        client::AceEdit ace;
        ace.name = "a";
        ace.family = "eth";
        ace.ethSourceMacMask = "ff:ff:ff:00:00:00"; // mask without address
        acl.aces.push_back(ace);
        batch.acls.push_back(acl);
        EXPECT_TRUE(rejects(batch));
    }
    {
        client::EditBatch batch;
        client::AclEdit acl;
        acl.name = "l2";
        acl.type = "eth-acl-type";
        client::AceEdit ace;
        ace.name = "a";
        ace.family = "eth";
        ace.sourceNetwork = "192.0.2.0/24"; // IP match in eth ACE
        acl.aces.push_back(ace);
        batch.acls.push_back(acl);
        EXPECT_TRUE(rejects(batch));
    }
}

TEST(ClientLeafEdit, BuildsSctpServerIdentityCertificateLeaves)
{
    // The DTLS endpoint identity tree exists only with the
    // ietf-tls-server features (server-ident-x509-cert,
    // client-auth-supported, client-auth-x509-cert) and
    // ietf-netconf-server central-netconf-server-supported, which
    // the client context now preloads (makeClientContext) exactly
    // as SchemaContext advertises them. server-identity needs
    // both central-keystore-reference leaves: asymmetric-key and
    // certificate must-reference each other in ietf-keystore.
    SchemaContext schema(STELLERI_YANG_DIR);
    if (!loadClientModules(schema)) {
        GTEST_SKIP() << "client YANG modules not in the yang directory";
    }
    const std::string endpoint =
        "/ietf-netconf-server:netconf-server/listen/endpoints"
        "/endpoint[name='sctp1']/stelleri-sctp-server:sctp";
    const std::string identity = endpoint
        + "/tls-server-parameters/server-identity/certificate"
          "/central-keystore-reference";
    auto forest = client::buildLeafEditForest(schema.context(), {
        {endpoint + "/sctp-server-parameters/local-bind"
                    "[local-address='0.0.0.0']/local-address",
            "0.0.0.0", "merge"},
        {identity + "/asymmetric-key", "host", "merge"},
        {identity + "/certificate", "ee", "merge"},
        {endpoint + "/tls-server-parameters/client-authentication"
                    "/ca-certs/central-truststore-reference",
            "ca", "merge"},
    });
    ASSERT_TRUE(forest.has_value()) << forest.error().message;
    ASSERT_EQ(forest->size(), 1u);
    EXPECT_EQ(leafValue(forest->front(), identity + "/asymmetric-key"),
        "host");
    EXPECT_EQ(leafValue(forest->front(), identity + "/certificate"),
        "ee");
}

TEST(NetconfClient, WirelessLongTailLeafEdits)
{
    client::WirelessEdit edit;
    edit.interface = "wlan0";
    edit.mode = "ahdemo";
    edit.longTail = {
        {"ampdu-tx", "true"},
        {"desired-channel/channel", "36"},
        {"tx-params[mode='ieee11a']/unicast-rate", "54.0"},
    };
    edit.longTailLists = {{"chan-list", {"36", "40"}}};
    edit.removeLongTailFields = {"hide-ssid"};
    auto edits = client::wirelessLeafEdits({edit});
    ASSERT_TRUE(edits.has_value()) << edits.error().message;
    const std::string base
        = "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless/long-tail";
    bool sawAmpdu = false;
    bool sawTxParams = false;
    int chanList = 0;
    bool sawDelete = false;
    for (const auto& leafEdit : *edits) {
        sawAmpdu |= leafEdit.path == base + "/ampdu-tx"
            && leafEdit.value == "true";
        sawTxParams |= leafEdit.path
            == base + "/tx-params[mode='ieee11a']/unicast-rate";
        chanList += leafEdit.path == base + "/chan-list" ? 1 : 0;
        sawDelete |= leafEdit.path == base + "/hide-ssid"
            && !leafEdit.value.has_value()
            && leafEdit.operation == "delete";
    }
    EXPECT_TRUE(sawAmpdu);
    EXPECT_TRUE(sawTxParams);
    EXPECT_EQ(chanList, 2);
    EXPECT_TRUE(sawDelete);

    edit.longTail = {{"../country", "US"}};
    EXPECT_FALSE(client::wirelessLeafEdits({edit}).has_value());
    edit.longTail = {{"not-a-leaf", "true"}};
    EXPECT_FALSE(client::wirelessLeafEdits({edit}).has_value());
    edit.longTail.clear();
    edit.longTailLists = {{"ampdu-tx", {"true"}}};
    EXPECT_FALSE(client::wirelessLeafEdits({edit}).has_value());
}
