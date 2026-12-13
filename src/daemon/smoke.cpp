#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/Context.hpp>

#include <cstdio>
#include <filesystem>
#include <string>

int main()
{
    libyang::Context ctx(std::filesystem::path(NETREPO_YANG_DIR "/ietf"));

    auto iface = ctx.loadModule("ietf-interfaces");
    std::printf("loaded %s\n", iface.name().c_str());

    auto routing = ctx.loadModule("ietf-routing");
    std::printf("loaded %s\n", routing.name().c_str());

    auto ni = ctx.loadModule("ietf-network-instance");
    std::printf("loaded %s\n", ni.name().c_str());

    auto acl = ctx.loadModule("ietf-access-control-list");
    std::printf("loaded %s\n", acl.name().c_str());

    return 0;
}
