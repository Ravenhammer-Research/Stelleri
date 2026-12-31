#include "kernel/Netgraph.hpp"

#include <format>
#include <gtest/gtest.h>

#include <cstdlib>
#include <unistd.h>

using namespace stelleri;
using namespace stelleri::kernel;

namespace {

bool privileged()
{
    return ::geteuid() == 0;
}

} // namespace

// Real graph round trip: create a tee node through the control
// socket, name it, connect an echo node to it, list both, then shut
// them down. Opt-in and root only, like the other privileged tests;
// node names are unlikely to collide with a real configuration.
TEST(PrivilegedNetgraph, CreateConnectListShutdown)
{
    auto socket = NetgraphSocket::open();
    ASSERT_TRUE(socket.has_value()) << socket.error().message;

    // Clean up leftovers from a previously interrupted run.
    [[maybe_unused]] auto staleTee = socket->shutdown("stelleri-test-tee:");
    [[maybe_unused]] auto staleEcho = socket->shutdown("stelleri-test-echo:");

    ASSERT_TRUE(socket->mkpeer(".:", "tee", "stelleri-test-tmp", "left")
                    .has_value());
    ASSERT_TRUE(socket->name(".:stelleri-test-tmp", "stelleri-test-tee")
                    .has_value());

    auto mk = socket->mkpeer("stelleri-test-tee:", "echo", "right", "hook");
    ASSERT_TRUE(mk.has_value()) << mk.error().message;
    ASSERT_TRUE(socket->name("stelleri-test-tee:right", "stelleri-test-echo")
                    .has_value());
    ASSERT_TRUE(socket->rmhook(".:", "stelleri-test-tmp").has_value());

    auto nodes = socket->listNodes();
    ASSERT_TRUE(nodes.has_value()) << nodes.error().message;
    bool sawTee = false;
    bool sawEcho = false;
    for (const auto& node : *nodes) {
        sawTee = sawTee || node.name == "stelleri-test-tee";
        sawEcho = sawEcho || node.name == "stelleri-test-echo";
    }
    EXPECT_TRUE(sawTee);
    EXPECT_TRUE(sawEcho);

    auto hooks = socket->listHooks("stelleri-test-tee:");
    ASSERT_TRUE(hooks.has_value()) << hooks.error().message;
    ASSERT_EQ(hooks->hooks.size(), 1u);
    EXPECT_EQ(hooks->hooks[0].hook, "right");
    EXPECT_EQ(hooks->hooks[0].peer.name, "stelleri-test-echo");
    EXPECT_EQ(hooks->hooks[0].peerHook, "hook");

    auto stats = socket->teeGetStats("stelleri-test-tee:");
    EXPECT_TRUE(stats.has_value()) << stats.error().message;

    [[maybe_unused]] auto echoShutdown = socket->shutdown("stelleri-test-echo:");
    [[maybe_unused]] auto teeShutdown = socket->shutdown("stelleri-test-tee:");
}
