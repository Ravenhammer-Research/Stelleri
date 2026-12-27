#include "plugins/HardwarePlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/System.hpp" // formatDateTime

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <map>
#include <set>
#include <utility>

namespace stelleri {
namespace {

constexpr const char* kModule = "ietf-hardware";
constexpr const char* kRootPath = "/ietf-hardware:hardware";

std::string classIdentity(kernel::HardwareClass hardwareClass)
{
    switch (hardwareClass) {
    case kernel::HardwareClass::Chassis:
        return "iana-hardware:chassis";
    case kernel::HardwareClass::Cpu:
        return "iana-hardware:cpu";
    case kernel::HardwareClass::Memory:
        // iana-hardware has no memory identity; a memory subsystem
        // is a module.
        return "iana-hardware:module";
    case kernel::HardwareClass::NetworkPort:
        return "iana-hardware:port";
    }
    return "iana-hardware:unknown";
}

/// One configured /hardware/component entry.
struct ConfiguredComponent {
    std::string name;
    std::optional<std::string> classIdentity;
    std::optional<std::string> parent;
    std::optional<std::int32_t> parentRelPos;
};

std::vector<ConfiguredComponent> configuredComponents(
    const std::optional<libyang::DataNode>& root)
{
    std::vector<ConfiguredComponent> result;
    auto hardware = yang::subtree(root, kRootPath);
    if (!hardware) {
        return result;
    }
    for (auto entry : yang::children(*hardware, "component", kModule)) {
        ConfiguredComponent configured;
        configured.name = yang::value(entry, "name", kModule).value_or("");
        configured.classIdentity = yang::value(entry, "class", kModule);
        configured.parent = yang::value(entry, "parent", kModule);
        if (auto text = yang::value(entry, "parent-rel-pos", kModule)) {
            try {
                configured.parentRelPos = std::stoi(*text);
            } catch (...) {
                configured.parentRelPos = std::nullopt;
            }
        }
        result.push_back(std::move(configured));
    }
    return result;
}

/// Why `configured` does not match the detected component, or
/// std::nullopt when it matches (RFC 8348: class, parent and
/// parent-rel-pos must equal the detected values).
std::optional<std::string> mismatch(const ConfiguredComponent& configured,
    const kernel::HardwareComponent& detected)
{
    if (configured.classIdentity
        && yang::identitySuffix(*configured.classIdentity)
            != yang::identitySuffix(classIdentity(detected.hardwareClass))) {
        return "class " + *configured.classIdentity + " does not match detected "
            + classIdentity(detected.hardwareClass);
    }
    if (configured.parent && configured.parent != detected.parent) {
        return "parent " + *configured.parent + " does not match detected parent "
            + detected.parent.value_or("(none)");
    }
    if (configured.parentRelPos
        && configured.parentRelPos != detected.parentRelPos) {
        return "parent-rel-pos " + std::to_string(*configured.parentRelPos)
            + " does not match detected parent-rel-pos "
            + (detected.parentRelPos ? std::to_string(*detected.parentRelPos)
                                     : std::string("(none)"));
    }
    return std::nullopt;
}

std::string fingerprint(const std::vector<kernel::HardwareComponent>& inventory)
{
    std::string result;
    for (const auto& component : inventory) {
        result += component.name;
        result += '\x1f';
        result += classIdentity(component.hardwareClass);
        result += '\x1f';
        result += component.description.value_or("");
        result += '\x1f';
        result += component.parent.value_or("");
        result += '\x1f';
        result += component.parentRelPos
            ? std::to_string(*component.parentRelPos)
            : "";
        result += '\x1e';
    }
    return result;
}

void unlinkChildren(const libyang::DataNode& parent, const char* name)
{
    for (auto child : yang::children(parent, name, kModule)) {
        child.unlink();
    }
}

} // namespace

HardwarePlugin::HardwarePlugin(Backend backend)
    : m_backend(std::move(backend))
{
}

std::vector<std::string> HardwarePlugin::roots() const
{
    return {kRootPath};
}

Result<> HardwarePlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& /*running*/)
{
    // alias/asset-id/uri are stored configuration only; there is no
    // hardware state to reconcile. The only refusal is a configured
    // entry that names a detected component but describes different
    // hardware (class/parent/parent-rel-pos mismatch): accepting it
    // would silently never apply. Entries for undetected components
    // are stored and apply when the hardware appears.
    const auto configured = configuredComponents(candidate);
    if (configured.empty()) {
        return {};
    }
    auto inventory = m_backend.inventory();
    if (!inventory) {
        return std::unexpected(inventory.error());
    }
    std::map<std::string, const kernel::HardwareComponent*> detected;
    for (const auto& component : *inventory) {
        detected.emplace(component.name, &component);
    }
    for (const auto& entry : configured) {
        auto found = detected.find(entry.name);
        if (found == detected.end()) {
            continue;
        }
        if (auto why = mismatch(entry, *found->second)) {
            return fail("ietf-hardware component '" + entry.name + "': " + *why
                + "; alias/asset-id/uri are stored configuration for the "
                  "detected component and cannot reclassify it");
        }
    }
    return {};
}

Result<> HardwarePlugin::provideOperational(std::optional<libyang::DataNode>& root,
    libyang::Context& ctx)
{
    try {
        auto inventory = m_backend.inventory();
        if (!inventory) {
            return std::unexpected(inventory.error());
        }

        const auto current = fingerprint(*inventory);
        if (current != m_lastFingerprint) {
            m_lastFingerprint = current;
            m_lastChange = kernel::formatDateTime(m_backend.now());
        }

        std::optional<libyang::DataNode> hardware = yang::subtree(root, kRootPath);
        if (!hardware) {
            auto created = ctx.newPath(kRootPath);
            if (!root) {
                root = std::move(created);
            } else {
                root->mergeWithSiblings(std::move(created));
            }
            hardware = yang::subtree(root, kRootPath);
            if (!hardware) {
                return fail("cannot create ietf-hardware operational tree");
            }
        }

        // Configured entries already in the tree carry the stored
        // alias/asset-id/uri. Remember which of them match detected
        // hardware; the rest are dropped below so operational state
        // never shows a component that is not there, and a mismatched
        // entry's stored leaves are not claimed for the detected one.
        std::map<std::string, libyang::DataNode> entries;
        std::set<std::string> mismatched;
        {
            std::map<std::string, const kernel::HardwareComponent*> detected;
            for (const auto& component : *inventory) {
                detected.emplace(component.name, &component);
            }
            const auto configured = configuredComponents(root);
            std::map<std::string, const ConfiguredComponent*> byName;
            for (const auto& entry : configured) {
                byName.emplace(entry.name, &entry);
            }
            for (auto entry : yang::children(*hardware, "component", kModule)) {
                const auto entryName = yang::value(entry, "name", kModule).value_or("");
                auto found = detected.find(entryName);
                if (found == detected.end()) {
                    entry.unlink();
                    continue;
                }
                auto configuredEntry = byName.find(entryName);
                if (configuredEntry != byName.end()
                    && mismatch(*configuredEntry->second, *found->second)) {
                    mismatched.insert(entryName);
                }
                entries.emplace(entryName, entry);
            }
        }

        const auto update = [](libyang::DataNode& parent, const std::string& path,
                                const std::string& value) {
            parent.newPath(path, value, libyang::CreationOptions::Update);
        };

        for (const auto& component : *inventory) {
            auto found = entries.find(component.name);
            if (found == entries.end()) {
                // Detected names come from the kernel (chassis, cpuN,
                // memory, interface names) and contain no quote.
                hardware->newPath("component[name='" + component.name + "']/class",
                    classIdentity(component.hardwareClass),
                    libyang::CreationOptions::Update);
                auto created = yang::subtree(root,
                    std::string(kRootPath) + "/component[name='" + component.name + "']");
                if (!created) {
                    return fail("cannot create ietf-hardware component '"
                        + component.name + "'");
                }
                found = entries.emplace(component.name, *created).first;
            }
            auto& entry = found->second;
            update(entry, "class", classIdentity(component.hardwareClass));
            if (component.parent) {
                update(entry, "parent", *component.parent);
            } else {
                unlinkChildren(entry, "parent");
            }
            if (component.parentRelPos) {
                update(entry, "parent-rel-pos",
                    std::to_string(*component.parentRelPos));
            } else {
                unlinkChildren(entry, "parent-rel-pos");
            }
            unlinkChildren(entry, "description");
            if (component.description) {
                update(entry, "description", *component.description);
            }
            unlinkChildren(entry, "contains-child");
            for (const auto& child : component.containsChild) {
                entry.newPath("contains-child", child);
            }
            if (mismatched.contains(component.name)) {
                // Stored config for different hardware under this
                // name; do not present it as this component's.
                unlinkChildren(entry, "alias");
                unlinkChildren(entry, "asset-id");
                unlinkChildren(entry, "uri");
            }
        }

        if (m_lastChange) {
            update(*hardware, "last-change", *m_lastChange);
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add ietf-hardware state: ") + e.what());
    }
}

} // namespace stelleri
