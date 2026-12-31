#pragma once

#include "core/Plugin.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Jail.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <functional>
#include <map>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

/// VNET jail network assignment (`/stelleri-vnet:vnet`): binding
/// interfaces into existing vnet jails and owning epair pairs.
///
/// Boundary, plainly (split decided 2026-12-27): sparverius
/// supervises jails -- prison create/start/stop over the IPC,
/// configured through stelleri-jail and reconciled by JailPlugin
/// before this plugin -- so this plugin never creates, updates
/// or removes a jail itself. A configured jail must exist with
/// its own network stack (vnet=new) by the time this plugin
/// reconciles; if it does not, and interfaces are assigned to
/// it, the commit fails saying so. What stelleri owns is the
/// network assignment: loaning interfaces in (SIOCSIFVNET),
/// reclaiming them (SIOCSIFRVNET), creating/destroying epair
/// pairs, and applying the mounted per-jail tree (below).
///
/// A loaned interface disappears from the host stack and its host
/// configuration is stripped by the move, so an assigned
/// interface must not have a managed ietf-interfaces entry (the
/// interfaces plugin, which runs before this one, would try to
/// configure an absent interface on every later commit), and
/// addresses / bind-ni-name / wireless configuration for it are
/// rejected rather than silently dropped; in-jail addressing
/// belongs in the mounted tree. The per-jail mounted tree is
/// the vnet-root schema-mount point on the stelleri-jail jail
/// list: after loaning, this plugin extracts the mounted
/// desired state and applies it inside the prison through a
/// forked jail_attach worker (kernel::applyInJail) -- interface
/// enabled/MTU, IPv4/IPv6 addresses and static routes today.
/// Mounted configuration beyond that (ACLs, other protocols,
/// bridge/lagg/vlan/wireless, neighbors) is rejected at commit
/// naming the node, never accepted and dropped, and never
/// applied host-side, which would configure the wrong stack.
/// The operational tree reports jail state, the interfaces
/// actually present inside each jail, and where each assigned
/// interface is.
class VnetPlugin : public Plugin {
public:
    /// Kernel backends, injectable so unit tests never need root,
    /// a VIMAGE kernel, or a real jail.
    struct Backend {
        std::function<Result<std::optional<kernel::JailInfo>>(
            const std::string&)>
            findJail;
        std::function<Result<>(const std::string&, int)> moveInterface;
        std::function<Result<>(const std::string&, int)> reclaimInterface;
        std::function<Result<std::vector<std::string>>(int)> listJailInterfaces;
        std::function<bool(const std::string&)> interfaceExists;
        std::function<Result<>(const std::string&)> createEpair;
        std::function<Result<>(const std::string&)> destroyInterface;
        std::function<Result<>(int, const kernel::JailNetworkOps&)> applyInJail;

        Backend()
            : findJail([](const std::string& name) { return kernel::findJail(name); })
            , moveInterface([](const std::string& interface, int jid) {
                  return kernel::moveInterfaceToJail(interface, jid);
              })
            , reclaimInterface([](const std::string& interface, int jid) {
                  return kernel::reclaimInterfaceFromJail(interface, jid);
              })
            , listJailInterfaces([](int jid) { return kernel::listJailInterfaces(jid); })
            , interfaceExists([](const std::string& name) {
                  return kernel::Interface::exists(name);
              })
            , createEpair([](const std::string& name) {
                  return kernel::Interface::create(name);
              })
            , destroyInterface([](const std::string& name) {
                  return kernel::Interface(name).destroy();
              })
            , applyInJail([](int jid, const kernel::JailNetworkOps& ops) {
                  return kernel::applyInJail(jid, ops);
              })
        {
        }
    };

    explicit VnetPlugin(Backend backend = {});

    std::string name() const override { return "vnet"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(std::optional<libyang::DataNode>& root,
        libyang::Context& ctx) override;

    /// One configured jail binding, translated from a tree.
    struct JailBinding {
        std::string name;
        bool enabled = true;
        std::vector<std::string> interfaces;
    };

    /// One configured epair pair, translated from a tree.
    struct EpairPair {
        std::string name; // epair<N>
        std::optional<std::string> aJail;
        std::optional<std::string> bJail;
    };

    struct Desired {
        std::map<std::string, JailBinding> jails;
        std::map<std::string, EpairPair> pairs;

        bool empty() const { return jails.empty() && pairs.empty(); }
    };

    /// Pure translation of the /stelleri-vnet:vnet subtree, kept
    /// separate from the kernel calls so it can be unit tested.
    static Desired desiredConfig(
        const std::optional<libyang::DataNode>& tree);

    /// Desired in-jail network state from one jail's mounted
    /// vnet-root tree, translated to worker operations.
    struct MountedConfig {
        std::vector<kernel::InJailInterface> interfaces;
        std::vector<kernel::Route> routes;
    };

    /// Mounted vnet-root configuration by jail name. Unsupported
    /// mounted nodes are an error naming the node (see the
    /// class comment), not silently ignored.
    static Result<std::map<std::string, MountedConfig>> mountedConfig(
        const std::optional<libyang::DataNode>& tree);

private:
    Backend m_backend;
};

} // namespace stelleri
