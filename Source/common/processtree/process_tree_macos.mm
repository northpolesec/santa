/// Copyright 2023 Google LLC
/// Copyright 2026 North Pole Security, Inc.
///
/// Licensed under the Apache License, Version 2.0 (the "License");
/// you may not use this file except in compliance with the License.
/// You may obtain a copy of the License at
///
///     http://www.apache.org/licenses/LICENSE-2.0
///
/// Unless required by applicable law or agreed to in writing, software
/// distributed under the License is distributed on an "AS IS" BASIS,
/// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
/// See the License for the specific language governing permissions and
/// limitations under the License.

#include "Source/common/processtree/process_tree.h"

#import <Foundation/Foundation.h>
#include <bsm/libbsm.h>
#include <libproc.h>
#include <mach/message.h>
#include <string.h>
#include <sys/sysctl.h>

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "Source/common/AuditUtilities.h"
#include "Source/common/CSOpsHelper.h"
#include "Source/common/SystemResources.h"
#include "Source/common/processtree/process.h"
#include "Source/common/processtree/process_tree_macos.h"
#include "absl/container/flat_hash_map.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"

namespace santa::santad::process_tree {

namespace {

std::optional<CodeSigningInfo> LoadCodeSigningInfoForPID(pid_t pid) {
  auto flags = santa::CSOpsStatusFlags(pid);
  if (!flags) {
    return std::nullopt;
  }
  if (!(*flags & CS_VALID) || !(*flags & CS_SIGNED)) {
    return std::nullopt;
  }

  CodeSigningInfo info;
  info.is_platform_binary = (*flags & CS_PLATFORM_BINARY) != 0;

  auto cdhash = santa::CSOpsGetCDHashBytes(pid);
  if (cdhash && cdhash->size() == CS_CDHASH_LEN) {
    info.cdhash = *cdhash;
  }

  // Don't fetch SigningID or TeamID for adhoc signed binaries
  if (*flags & CS_ADHOC) {
    return info;
  }

  auto team_id = santa::CSOpsGetTeamID(pid);
  if (team_id) {
    info.team_id = *team_id;
  }

  auto signing_id = santa::CSOpsGetSigningID(pid);
  if (signing_id) {
    info.signing_id = *signing_id;
  }

  return info;
}

// Modified from
// https://chromium.googlesource.com/crashpad/crashpad/+/360e441c53ab4191a6fd2472cc57c3343a2f6944/util/posix/process_util_mac.cc
// TODO: https://github.com/apple-oss-distributions/adv_cmds/blob/main/ps/ps.c
absl::StatusOr<std::string> ProcArgsForPID(pid_t pid) {
  // It is possible for a process to exec() in between the two sysctl() calls
  // below. If that happens, and the string area of the new program is larger
  // than that of the old one, args_size_estimate will be too small. To detect
  // this situation, the second sysctl() attempts to fetch args_size_estimate +
  // 1 bytes, expecting to only receive args_size_estimate. If it gets the extra
  // byte, it indicates that the string area has grown, and the sysctl() pair
  // will be retried a limited number of times.
  size_t args_size_estimate;
  size_t args_size;
  std::string args;
  int tries = 3;
  do {
    int mib[] = {CTL_KERN, KERN_PROCARGS2, pid};
    int rv = sysctl(mib, 3, nullptr, &args_size_estimate, nullptr, 0);
    if (rv != 0) {
      return absl::InternalError("KERN_PROCARGS2");
    }
    args_size = args_size_estimate + 1;
    args.resize(args_size);
    rv = sysctl(mib, 3, &args[0], &args_size, nullptr, 0);
    if (rv != 0) {
      return absl::InternalError("KERN_PROCARGS2");
    }
  } while (args_size == args_size_estimate + 1 && tries--);
  if (args_size == args_size_estimate + 1) {
    return absl::InternalError("Couldn't determine size");
  }
  args.resize(args_size);
  return args;
}

}  // namespace

struct Pid PidFromAuditToken(const audit_token_t& tok) {
  return (struct Pid){.pid = audit_token_to_pid(tok),
                      .pidversion = (uint64_t)audit_token_to_pidversion(tok)};
}

absl::StatusOr<std::vector<std::string>> ParseProcArgs(
    std::string_view args, absl::FunctionRef<void(std::string_view)> on_env) {
  // The format of KERN_PROCARGS2 is explained in 10.9.2 adv_cmds-153/ps/print.c
  // getproclline(). It is an int (argc) followed by the executable’s string
  // area. The string area consists of NUL-terminated strings, beginning with
  // the executable path, and then starting on an aligned boundary, all of the
  // elements of argv, envp, and applev. An empty string ends envp.
  // KERN_PROCARGS2 needs to at least contain argc.
  if (args.size() < sizeof(int)) {
    return absl::InternalError("Bad args_size");
  }
  // Get argc.
  int argc;
  memcpy(&argc, args.data(), sizeof(argc));
  // Find the end of the executable path.
  size_t start_pos = sizeof(argc);
  size_t nul_pos = args.find('\0', start_pos);
  if (nul_pos == std::string_view::npos) {
    return absl::InternalError("Can't find end of executable path");
  }
  // Find the beginning of the string area.
  start_pos = args.find_first_not_of('\0', nul_pos);
  if (start_pos == std::string_view::npos) {
    return absl::InternalError("Can't find args after executable path");
  }
  std::vector<std::string> local_argv;
  while (argc-- && nul_pos != std::string_view::npos) {
    nul_pos = args.find('\0', start_pos);
    local_argv.emplace_back(args.substr(start_pos, nul_pos - start_pos));
    start_pos = nul_pos + 1;
  }
  while (nul_pos != std::string_view::npos && start_pos < args.size()) {
    nul_pos = args.find('\0', start_pos);
    if (nul_pos == start_pos || nul_pos == std::string_view::npos) break;
    on_env(args.substr(start_pos, nul_pos - start_pos));
    start_pos = nul_pos + 1;
  }
  return local_argv;
}

bool ProcessEnvironmentForPID(const struct Pid pid,
                              absl::FunctionRef<void(std::string_view)> on_env) {
  auto args = ProcArgsForPID(pid.pid);
  if (!args.ok() || !ParseProcArgs(*args, on_env).ok()) return false;
  // Checked after the read: a process that exited or exec'd during it has a
  // different (or no) pid version.
  audit_token_t token;
  return santa::AuditTokenForPid(pid.pid, &token) && PidFromAuditToken(token) == pid;
}

absl::StatusOr<BackfilledProcess> LoadPID(pid_t pid) {
  audit_token_t token;
  if (!santa::AuditTokenForPid(pid, &token)) {
    return absl::InternalError("task audit token");
  }

  char path[PROC_PIDPATHINFO_MAXSIZE];
  if (proc_pidpath_audittoken(&token, path, sizeof(path)) <= 0) {
    return absl::InternalError("proc_pidpath_audittoken");
  }

  // Don't fail Process creation if args can't be recovered.
  std::vector<std::string> args;
  if (auto procargs = ProcArgsForPID(audit_token_to_pid(token)); procargs.ok()) {
    args = ParseProcArgs(*procargs, [](std::string_view) {}).value_or(std::vector<std::string>());
  }

  return BackfilledProcess{
      .pid = {.pid = audit_token_to_pid(token),
              .pidversion = (uint64_t)audit_token_to_pidversion(token)},
      .cred = {.uid = audit_token_to_euid(token), .gid = audit_token_to_egid(token)},
      .program = std::make_shared<struct Program>((struct Program){
          .executable = path,
          .arguments = std::move(args),
          .code_signing = LoadCodeSigningInfoForPID(pid),
      }),
  };
}

absl::Status ProcessTree::Backfill() {
  std::optional<std::vector<pid_t>> pid_list = GetPidList();
  if (!pid_list.has_value()) {
    return absl::InternalError("GetPidList() failed");
  }

  absl::flat_hash_map<pid_t, std::vector<BackfilledProcess>> parent_map;
  for (pid_t pid : pid_list.value()) {
    auto proc_status = LoadPID(pid);
    if (proc_status.ok()) {
      auto backfilled_proc = std::move(proc_status).value();

      // Determine ppid
      // Alternatively, there's a sysctl interface:
      //  https://chromium.googlesource.com/chromium/chromium/+/master/base/process_util_openbsd.cc#32
      struct proc_bsdshortinfo bsdinfo;
      if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &bsdinfo, sizeof(bsdinfo)) !=
          PROC_PIDT_SHORTBSDINFO_SIZE) {
        continue;
      };

      parent_map[bsdinfo.pbsi_ppid].push_back(std::move(backfilled_proc));
    }
  }

  auto& roots = parent_map[0];
  for (const BackfilledProcess& p : roots) {
    BackfillInsertChildren(parent_map, std::shared_ptr<Process>(), p);
  }

  return absl::OkStatus();
}

}  // namespace santa::santad::process_tree
