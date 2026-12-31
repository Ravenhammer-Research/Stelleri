#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <format>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/platform.hpp"
#include "sparv/process.hpp"
#include "sparv/version.hpp"

namespace {

struct Arguments {
  bool skip_mount{false};
  bool single{false};
  bool check{false};
  bool help{false};
  bool force_pid1{false};
  std::string daemon{"sparvd"};
  std::filesystem::path config_dir{"/usr/local/etc/sparverius/units"};
  std::filesystem::path runtime_dir{"/var/run/sparverius"};
  std::filesystem::path log_dir{"/var/log/sparverius"};
  std::string target;
};

void print_usage(std::FILE* output) {
  std::fprintf(output, "usage: sparv-init [options]\n"
                       "\n"
                       "PID 1 entry point for Sparverius: prepares early boot and execs\n"
                       "sparvd --pid1.\n"
                       "\n"
                       "  --daemon PATH      sparvd binary (default: sparvd from PATH)\n"
                       "  --config-dir DIR   unit directory\n"
                       "  --runtime-dir DIR  runtime directory\n"
                       "  --log-dir DIR      log directory\n"
                       "  --target NAME      target to start after boot\n"
                       "  --skip-mount       do not fsck/mount filesystems (jail/testing)\n"
                       "  --single (-s)      run a single-user shell before the manager\n"
                       "  --check            print the boot plan and exit (no PID 1 needed)\n"
                       "  --pid1             allow running when not PID 1 (testing only)\n"
                       "  --help             print this help\n");
}

[[nodiscard]] sparv::Result<Arguments> parse_arguments(int argc, char** argv) {
  Arguments arguments;
  for (int index = 1; index < argc; ++index) {
    const std::string_view argument = argv[index];
    const auto next_value = [&](std::string_view option) -> sparv::Result<std::string> {
      if (index + 1 >= argc) {
        return sparv::fail(sparv::ErrorCode::invalid_argument,
                           std::format("{} requires an argument", option));
      }
      return std::string(argv[++index]);
    };

    if (argument == "--daemon") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.daemon = *value;
    } else if (argument == "--config-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.config_dir = *value;
    } else if (argument == "--runtime-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.runtime_dir = *value;
    } else if (argument == "--log-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.log_dir = *value;
    } else if (argument == "--target") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.target = *value;
    } else if (argument == "--skip-mount") {
      arguments.skip_mount = true;
    } else if (argument == "--single" || argument == "-s") {
      // "-s" is what the kernel passes for `boot -s`.
      arguments.single = true;
    } else if (argument == "--check") {
      arguments.check = true;
    } else if (argument == "--pid1") {
      arguments.force_pid1 = true;
    } else if (argument == "--help" || argument == "-h") {
      arguments.help = true;
    } else {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("unknown option '{}'", argument));
    }
  }
  return arguments;
}

void emergency_shell() {
  for (;;) {
    auto shell = sparv::run_and_wait({"/bin/sh"});
    if (!shell) {
      ::sleep(3600);
    }
  }
}

} // namespace

int main(int argc, char** argv) {
  auto parsed = parse_arguments(argc, argv);
  if (!parsed) {
    std::fprintf(stderr, "sparv-init: %s\n", parsed.error().describe().c_str());
    print_usage(stderr);
    return 2;
  }
  auto& arguments = *parsed;

  if (arguments.help) {
    print_usage(stdout);
    return 0;
  }

  const bool really_pid1 = ::getpid() == 1;
  if (arguments.check) {
    std::printf("sparv-init %s\n", std::string(sparv::project_version).c_str());
    std::printf("daemon: %s\n", arguments.daemon.c_str());
    std::printf("config: %s\n", arguments.config_dir.c_str());
    std::printf("target: %s\n", arguments.target.empty() ? "(none)" : arguments.target.c_str());
    std::printf("mount:  %s\n", arguments.skip_mount || sparv::platform::jailed() || !really_pid1
                                    ? "skipped"
                                    : "fsck -p && mount -a");
    return 0;
  }

  if (!really_pid1 && !arguments.force_pid1) {
    std::fprintf(stderr, "sparv-init: must be run as PID 1 (use --pid1 to force for testing, "
                         "--check to validate)\n");
    return 1;
  }

  // Early boot: the kernel has already mounted root according to fstab.
  if (!arguments.skip_mount && really_pid1 && !sparv::platform::jailed()) {
    // The kernel mounts root read-only; rc(8) normally remounts it
    // read-write. As PID 1 we have to do that ourselves before anything
    // (fsck, mount -a, the runtime directory) writes to it.
    auto writable = sparv::run_and_wait({"/sbin/mount", "-uw", "/"});
    if (!writable) {
      std::fprintf(stderr, "sparv-init: cannot remount root: %s\n",
                   writable.error().describe().c_str());
      arguments.single = true;
    } else if (*writable != 0) {
      std::fprintf(stderr, "sparv-init: remounting root read-write failed\n");
      arguments.single = true;
    } else {
      std::printf("[  OK  ] sparv-init: remounted root read-write\n");
      std::fflush(stdout);
    }
    std::printf("[ .. ] sparv-init: checking filesystems (fsck -p)\n");
    std::fflush(stdout);
    auto fsck = sparv::run_and_wait({"/sbin/fsck", "-p"});
    if (!fsck) {
      std::fprintf(stderr, "sparv-init: cannot run fsck: %s\n", fsck.error().describe().c_str());
    } else if (*fsck != 0) {
      std::fprintf(stderr, "sparv-init: fsck failed, entering single-user mode\n");
      arguments.single = true;
    } else {
      std::printf("[  OK  ] sparv-init: filesystems clean\n");
      std::fflush(stdout);
    }
    std::printf("[ .. ] sparv-init: mounting filesystems (mount -a)\n");
    std::fflush(stdout);
    auto mounted = sparv::run_and_wait({"/sbin/mount", "-a"});
    if (!mounted) {
      std::fprintf(stderr, "sparv-init: cannot run mount: %s\n",
                   mounted.error().describe().c_str());
    } else if (*mounted != 0) {
      std::fprintf(stderr, "sparv-init: mount -a failed\n");
      arguments.single = true;
    } else {
      std::printf("[  OK  ] sparv-init: filesystems mounted\n");
      std::fflush(stdout);
    }
    // The kernel only mounts the root dataset: bring up the remaining ZFS
    // datasets the way rc.d/zfs does.
    if (std::filesystem::exists("/sbin/zfs")) {
      auto datasets = sparv::run_and_wait({"/sbin/zfs", "mount", "-a"});
      if (!datasets) {
        std::fprintf(stderr, "sparv-init: cannot run zfs: %s\n",
                     datasets.error().describe().c_str());
      } else if (*datasets != 0) {
        std::fprintf(stderr, "sparv-init: zfs mount -a failed\n");
      } else {
        std::printf("[  OK  ] sparv-init: ZFS datasets mounted\n");
        std::fflush(stdout);
      }
    }
  }

  if (arguments.single) {
    std::printf("sparv-init: single-user mode, exit the shell to continue\n");
    auto shell = sparv::run_and_wait({"/bin/sh"});
    if (!shell) {
      std::fprintf(stderr, "sparv-init: cannot run the single-user shell\n");
    }
  }

  std::vector<std::string> command{
      arguments.daemon, "--pid1",
      "--config-dir",   arguments.config_dir.string(),
      "--runtime-dir",  arguments.runtime_dir.string(),
      "--log-dir",      arguments.log_dir.string(),
  };
  if (!arguments.target.empty()) {
    command.push_back("--target");
    command.push_back(arguments.target);
  }
  std::vector<char*> pointers;
  pointers.reserve(command.size() + 1);
  for (auto& part : command) {
    pointers.push_back(part.data());
  }
  pointers.push_back(nullptr);

  std::printf("[  OK  ] sparv-init: starting sparvd (pid1)\n");
  std::fflush(stdout);
  ::execvp(arguments.daemon.c_str(), pointers.data());
  std::fprintf(stderr, "sparv-init: cannot execute '%s': %s\n", arguments.daemon.c_str(),
               std::strerror(errno));
  emergency_shell();
  return 1;
}
