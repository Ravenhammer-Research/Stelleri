#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>

#include <filesystem>
#include <string>
#include <vector>

namespace stelleri {

/// Owns the libyang schema context and loads the bundled model set.
class SchemaContext {
public:
    explicit SchemaContext(std::filesystem::path yangDir);

    SchemaContext(const SchemaContext&) = delete;
    SchemaContext& operator=(const SchemaContext&) = delete;

    libyang::Context& context() { return m_context; }
    const libyang::Context& context() const { return m_context; }
    const std::filesystem::path& yangDir() const { return m_yangDir; }

    /// Modules loaded at startup, in load order.
    const std::vector<std::string>& loadedModules() const { return m_loaded; }

private:
    std::filesystem::path m_yangDir;
    libyang::Context m_context;
    std::vector<std::string> m_loaded;
};

} // namespace stelleri
