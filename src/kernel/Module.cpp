#include "kernel/Module.hpp"

#include <net/if_types.h>
#include <sys/kenv.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <format>
#include <string>

namespace stelleri::kernel {

  namespace {

    bool validModuleName(std::string_view name)
    {
      if (name.empty() || name.size() > 64) {
        return false;
      }
      for (const char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) {
          return false;
        }
      }
      return true;
    }

    // OID number of a sysctl node (e.g. net.link.me -> mib[2]), or -1
    // when the node does not exist.
    int sysctlNodeNumber(const char* name)
    {
      int mib[CTL_MAXNAME];
      std::size_t length = CTL_MAXNAME;
      if (::sysctlnametomib(name, mib, &length) < 0 || length < 3) {
        return -1;
      }
      return mib[2];
    }

    // Kernel bug guard: if_me and if_gre both registered their
    // net.link sysctl node with the static OID number IFT_TUNNEL
    // (131). Since sysctl OID reuse became a panic, loading the
    // second of the pair takes the box down ("panic: sysctl: OID
    // number(131) is already in use for 'gre'"). Fixed upstream
    // 2026-10-10 (if_me 21f2245de219 and if_gre both OID_AUTO), but
    // kernels built before that still panic. When the other module
    // is loaded and its node still carries the colliding static
    // number, refuse with a clear error instead of panicking the
    // box. On a fixed kernel the node number is auto-assigned and
    // this never fires.
    Result<> checkMeGreCollision(std::string_view name)
    {
      const char* otherFile = nullptr;
      const char* otherNode = nullptr;
      if (name == "if_gre") {
        otherFile = "if_me.ko";
        otherNode = "net.link.me";
      } else if (name == "if_me") {
        otherFile = "if_gre.ko";
        otherNode = "net.link.gre";
      } else {
        return {};
      }
      if (::kldfind(otherFile) < 0) {
        return {};
      }
      if (sysctlNodeNumber(otherNode) != IFT_TUNNEL) {
        return {}; // fixed kernel (OID_AUTO), both may load
      }
      return fail(
        std::format("refusing to load {} while {} is loaded: this kernel "
                    "predates the 2026-10-10 if_me/if_gre sysctl OID fix and "
                    "loading both panics (shared static OID IFT_TUNNEL under "
                    "net.link); unload the other module first or update the "
                    "kernel",
          name, otherFile),
        EBUSY);
    }

  } // namespace

  Result<> ensureModule(std::string_view name)
  {
    if (!validModuleName(name)) {
      return fail(
        std::format("invalid kernel module name '{}'", name), EINVAL);
    }
    const std::string file = std::format("{}.ko", name);
    if (::kldfind(file.c_str()) >= 0) {
      return {};
    }
    // Compiled into the kernel: the module is registered under its
    // own name even though no file was loaded. Loading the .ko on
    // top of a static copy is at best EEXIST and at worst a sysctl
    // OID collision panic, so treat presence as success.
    if (::modfind(std::string(name).c_str()) >= 0) {
      return {};
    }
    if (auto checked = checkMeGreCollision(name); !checked) {
      return checked;
    }
    if (name == "ipfw") {
      // Default-accept before the module exists: the ipfw default
      // rule must never be deny at load time, or loading ipfw
      // drops every existing connection. kenv is read by the
      // module at load; setting it at runtime before kldload is
      // the documented equivalent of the loader tunable.
      // kenv(2) has no libc prototype in the system headers.
      if (::syscall(
            SYS_kenv, KENV_SET, "net.inet.ip.fw.default_to_accept", "1") < 0 &&
        errno != EEXIST) {
        return fail(std::format("kenv net.inet.ip.fw.default_to_accept=1: {}",
                      std::strerror(errno)),
          errno);
      }
    }
    if (::kldload(file.c_str()) < 0) {
      if (errno == EEXIST) {
        return {}; // loaded concurrently / compiled in
      }
      return fail(
        std::format("kldload {}: {}", file, std::strerror(errno)), errno);
    }
    return {};
  }

  Result<> ensureCloneModule(std::string_view cloneType)
  {
    // Clone types whose providing module is not if_<type>.ko.
    if (cloneType == "pflog" || cloneType == "pfsync" || cloneType == "carp") {
      return ensureModule(cloneType);
    }
    if (cloneType == "ovpn") {
      return ensureModule("if_ovpn");
    }
    if (cloneType == "tap" || cloneType == "tun") {
      return ensureModule("if_tuntap");
    }
    if (cloneType == "lo") {
      return ensureModule("if_loop");
    }
    return ensureModule(std::format("if_{}", cloneType));
  }

} // namespace stelleri::kernel
