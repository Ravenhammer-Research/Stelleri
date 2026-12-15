#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>

#include <memory>
#include <optional>
#include <string>

namespace libnetconf::client {
class Session;
}

namespace stelleri::client {

/// NETCONF client session to a Stelleri instance over its UNIX socket.
class NetconfSession {
public:
    NetconfSession(const NetconfSession&) = delete;
    NetconfSession& operator=(const NetconfSession&) = delete;
    NetconfSession(NetconfSession&& other) noexcept;
    NetconfSession& operator=(NetconfSession&& other) noexcept;
    ~NetconfSession();

    /// Connects to a Stelleri instance over its UNIX socket. `yangDir` sets
    /// the client-side module search path (needed to parse NETCONF replies).
    static Result<NetconfSession> connectUnix(const std::string& path,
        const std::string& yangDir = {});

    /// Running configuration as XML (empty when the datastore is empty).
    Result<std::string> getConfig();
    /// Operational data as XML, optionally filtered by an XPath expression.
    Result<std::string> getOperational(const std::string& xpath = {});
    /// Edits the candidate with `xml` and commits it.
    Result<> applyConfig(const std::string& xml);
    /// Discards uncommitted candidate changes.
    Result<> discard();

private:
    explicit NetconfSession(std::unique_ptr<libnetconf::client::Session> session,
        std::optional<libyang::Context> context = std::nullopt);

    // Declared before the session so it is destroyed after it: the session
    // keeps a raw ly_ctx pointer into this context.
    std::optional<libyang::Context> context_;
    std::unique_ptr<libnetconf::client::Session> session_;
};

} // namespace stelleri::client
