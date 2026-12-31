#include "client/DomainEditInternal.hpp"

#include "core/YangUtils.hpp"

#include <cstdlib>
#include <format>
#include <set>

namespace stelleri::client::detail {
namespace {

std::string keyLiteral(const std::string& value)
{
    return std::format("'{}'", value);
}

bool validEntryName(const std::string& name)
{
    return !name.empty() && name.size() <= 64
        && name.find_first_of("./ \t'\"") == std::string::npos;
}

/// Relative path with list keys stripped, for allowlist lookup:
/// mount[destination='/dev']/source -> mount/source. Also
/// validates the key syntax so a caller cannot smuggle a
/// different path past the allowlist.
std::optional<std::string> strippedPath(const std::string& path)
{
    std::string result;
    std::size_t start = 0;
    while (start < path.size()) {
        // Find the segment boundary outside bracketed predicates
        // (key values may contain '/', e.g. destination='/dev').
        std::size_t slash = std::string::npos;
        char quote = '\0';
        bool inBracket = false;
        for (std::size_t i = start; i < path.size(); ++i) {
            const char c = path[i];
            if (quote) {
                if (c == quote) {
                    quote = '\0';
                }
            } else if (c == '\'' || c == '"') {
                if (inBracket) {
                    quote = c;
                }
            } else if (c == '[') {
                inBracket = true;
            } else if (c == ']') {
                inBracket = false;
            } else if (c == '/' && !inBracket) {
                slash = i;
                break;
            }
        }
        const std::string segment = path.substr(start,
            slash == std::string::npos ? std::string::npos : slash - start);
        if (segment.empty() || segment == "." || segment == "..") {
            return std::nullopt;
        }
        const auto bracket = segment.find('[');
        const std::string name = segment.substr(0, bracket);
        if (name.empty()
            || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-")
                != std::string::npos) {
            return std::nullopt;
        }
        if (bracket != std::string::npos
            && (segment.back() != ']'
                || segment.find('=', bracket) == std::string::npos)) {
            return std::nullopt;
        }
        if (!result.empty()) {
            result += '/';
        }
        result += name;
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    if (result.empty()) {
        return std::nullopt;
    }
    return result;
}

} // namespace

Result<std::vector<LeafEdit>> domainLeafEdits(const Domain& domain,
    const std::vector<DomainFieldEdit>& edits, const char* what)
{
    std::vector<LeafEdit> leafEdits;
    for (const auto& edit : edits) {
        if (!validEntryName(edit.name)) {
            return fail(std::format(
                "{} edit requires a name with no dot, slash or whitespace, got '{}'",
                what, edit.name));
        }
        const std::string base = std::format("/{0}:{1}/{2}[name={3}]",
            domain.module, domain.container, domain.list, keyLiteral(edit.name));
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{base, std::nullopt, "delete"});
            continue;
        }
        leafEdits.push_back(LeafEdit{std::format("{}/name", base), edit.name, "merge"});
        for (const auto& [path, value] : edit.fields) {
            const auto stripped = strippedPath(path);
            if (!stripped || !domain.leaves.contains(*stripped)) {
                return fail(std::format("{} '{}': unknown or invalid field '{}'",
                    what, edit.name, path));
            }
            leafEdits.push_back(
                LeafEdit{std::format("{}/{}", base, path), value, "merge"});
        }
        for (const auto& [path, values] : edit.lists) {
            const auto stripped = strippedPath(path);
            if (!stripped || !domain.leafLists.contains(*stripped)) {
                return fail(std::format("{} '{}': unknown or invalid leaf-list '{}'",
                    what, edit.name, path));
            }
            for (const auto& value : values) {
                leafEdits.push_back(
                    LeafEdit{std::format("{}/{}", base, path), value, "merge"});
            }
        }
        for (const auto& path : edit.removeFields) {
            const auto stripped = strippedPath(path);
            // A whole sublist entry (mount[...], disk[...],
            // dataset[...]) may be removed by its key path.
            static const std::set<std::string> sublists = {
                "mount", "rctl", "disk", "network", "vdev", "dataset",
                "snapshot"};
            if (!stripped
                || (!domain.leaves.contains(*stripped)
                    && !domain.leafLists.contains(*stripped)
                    && !sublists.contains(*stripped))) {
                return fail(std::format(
                    "{} '{}': unknown or invalid field to remove '{}'",
                    what, edit.name, path));
            }
            leafEdits.push_back(
                LeafEdit{std::format("{}/{}", base, path), std::nullopt, "delete"});
        }
    }
    return leafEdits;
}

std::optional<libyang::DataNode> containerNode(const libyang::DataNode& data,
    const Domain& domain)
{
    for (auto sibling : data.siblings()) {
        if (sibling.schema().name() == domain.container
            && sibling.schema().module().name() == domain.module) {
            return sibling;
        }
    }
    return std::nullopt;
}

std::string leaf(const libyang::DataNode& parent, const char* name,
    const char* module)
{
    return yang::value(parent, name, module).value_or("");
}

std::uint64_t u64Leaf(const libyang::DataNode& parent, const char* name,
    const char* module)
{
    const auto text = yang::value(parent, name, module);
    return text ? std::strtoull(text->c_str(), nullptr, 10) : 0;
}

std::vector<std::pair<std::string, std::string>> flattened(
    const libyang::DataNode& entry)
{
    std::vector<std::pair<std::string, std::string>> result;
    for (auto node : entry.childrenDfs()) {
        if (node.isTerm()) {
            result.emplace_back(node.path(), node.asTerm().valueStr());
        }
    }
    return result;
}


} // namespace stelleri::client::detail
