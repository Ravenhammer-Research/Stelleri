#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <unistd.h>
#include <utility>

#include "sparv/config.hpp"
#include "sparv/log.hpp"
#include "sparv/platform.hpp"
#include "sparv/process.hpp"
#include "sparv/version.hpp"

#include "manager.hpp"

namespace {

[[noreturn]] void emergency_shell() {
  for (;;) {
    auto shell = sparv::run_and_wait({"/bin/sh"});
    if (!shell) {
      ::sleep(3600);
    }
  }
}

struct Arguments {
  sparv::daemon::Options options;
  bool check_config{false};
  bool daemonize{false};
  bool show_help{false};
  bool show_version{false};
};

void print_usage(std::FILE* output) {
  std::fprintf(output,
               "usage: sparvd [options]\n"
               "\n"
               "  --config-dir DIR   unit directory (default: /usr/local/etc/sparverius/units)\n"
               "  --runtime-dir DIR  runtime directory for the control socket (default: "
               "/var/run/sparverius)\n"
               "  --log-dir DIR      per-unit log directory (default: /var/log/sparverius)\n"
               "  --devd-socket PATH devd(8) event socket (default: "
               "/var/run/devd.seqpacket.pipe)\n"
               "  --log-level LEVEL  debug, info, warning or error (default: info)\n"
               "  --target NAME      start NAME (e.g. default.target) after initialization\n"
               "  --pid1             PID 1 mode: no subreaper setup, shutdown powers off\n"
               "  --check-config     validate the unit files and exit\n"
               "  --daemonize        detach from the terminal\n"
               "  --version          print the version and exit\n"
               "  --help             print this help and exit\n");
}

[[nodiscard]] sparv::Result<Arguments> parse_arguments(int argc, char** argv) {
  Arguments arguments;
  arguments.options.config_dir = "/usr/local/etc/sparverius/units";
  arguments.options.runtime_dir = "/var/run/sparverius";
  arguments.options.log_dir = "/var/log/sparverius";

  for (int index = 1; index < argc; ++index) {
    const std::string_view argument = argv[index];
    const auto next_value = [&](std::string_view option) -> sparv::Result<std::string> {
      if (index + 1 >= argc) {
        return sparv::fail(sparv::ErrorCode::invalid_argument,
                           std::format("{} requires an argument", option));
      }
      return std::string(argv[++index]);
    };

    if (argument == "--config-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.config_dir = *value;
    } else if (argument == "--runtime-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.runtime_dir = *value;
    } else if (argument == "--log-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.log_dir = *value;
    } else if (argument == "--devd-socket") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.devd_socket = *value;
    } else if (argument == "--log-level") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.log_level = sparv::log_level_from_string(*value);
    } else if (argument == "--target") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.target = *value;
    } else if (argument == "--pid1") {
      arguments.options.pid1 = true;
    } else if (argument == "--check-config") {
      arguments.check_config = true;
    } else if (argument == "--daemonize") {
      arguments.daemonize = true;
    } else if (argument == "--version") {
      arguments.show_version = true;
    } else if (argument == "--help" || argument == "-h") {
      arguments.show_help = true;
    } else {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("unknown option '{}'", argument));
    }
  }
  return arguments;
}

} // namespace

int main(int argc, char** argv) {
  auto parsed = parse_arguments(argc, argv);
  if (!parsed) {
    std::fprintf(stderr, "sparvd: %s\n", parsed.error().describe().c_str());
    print_usage(stderr);
    return 2;
  }
  auto& arguments = *parsed;

  if (arguments.show_help) {
    print_usage(stdout);
    return 0;
  }
  if (arguments.show_version) {
    std::printf("sparvd %s\n", std::string(sparv::project_version).c_str());
    return 0;
  }

  sparv::Logger logger(arguments.options.log_level);

  if (arguments.check_config) {
    auto loaded = sparv::load_units(arguments.options.config_dir);
    if (!loaded) {
      std::fprintf(stderr, "sparvd: %s\n", loaded.error().describe().c_str());
      return 1;
    }
    for (const auto& warning : loaded->warnings) {
      std::printf("warning: %s\n", warning.c_str());
    }
    std::printf("%zu unit(s) in %s\n", loaded->units.size(), arguments.options.config_dir.c_str());
    return 0;
  }

  if (arguments.daemonize) {
    // Must happen before Manager::initialize(): the pid file and control socket
    // have to belong to the final process.
    if (auto result = sparv::platform::daemonize(); !result) {
      std::fprintf(stderr, "sparvd: %s\n", result.error().describe().c_str());
      return 1;
    }
  }

  const bool real_pid1 = ::getpid() == 1;
  if (real_pid1) {
    // init(8) does not keep the console as its controlling terminal; getty
    // claims it with TIOCSCTTY, which fails with EPERM while PID 1 owns it.
    // Console output still works through the open descriptors afterwards.
    (void)::ioctl(STDIN_FILENO, TIOCNOTTY);

    // The console belongs to getty: daemon logs go to syslog, never to the
    // console (where they would also be echoed into the kernel message buffer).
    logger.use_syslog("sparvd");
  }

  for (int i = 0; i < argc; ++i) arguments.options.argv.emplace_back(argv[i]);
  sparv::daemon::Manager manager(std::move(arguments.options), logger);
  if (auto result = manager.initialize(); !result) {
    std::fprintf(stderr, "sparvd: %s\n", result.error().describe().c_str());
    if (!real_pid1) {
      return 1;
    }
    // PID 1 must never exit: the kernel panics when init dies.
    emergency_shell();
  }

  if (auto result = manager.run(); !result) {
    std::fprintf(stderr, "sparvd: %s\n", result.error().describe().c_str());
    if (!real_pid1) {
      return 1;
    }
    emergency_shell();
  }

  if (manager.power_action() != sparv::daemon::PowerAction::none) {
    // Only a real PID 1 may power off the machine. A jailed or forced --pid1
    // instance just exits: the jail ends with its init.
    if (sparv::platform::jailed() || !real_pid1) {
      return 0;
    }
    const bool do_reboot = manager.power_action() == sparv::daemon::PowerAction::reboot;
    ::sync();
    (void)sparv::run_and_wait({"/sbin/umount", "-a", "-f"});
    ::reboot(do_reboot ? RB_AUTOBOOT : RB_POWEROFF);
    // PID 1 must never exit: the kernel panics when init dies.
    emergency_shell();
  }
  if (real_pid1) {
    // A shutdown without a power action (e.g. SIGTERM) still must not
    // return to the kernel.
    emergency_shell();
  }
  return 0;
}
