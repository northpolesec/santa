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

#ifndef SANTA_COMMON_PROCESSTREE_PROCESSTREEMACOS_H
#define SANTA_COMMON_PROCESSTREE_PROCESSTREEMACOS_H

#include <bsm/libbsm.h>

#include <string>
#include <string_view>
#include <vector>

#include "Source/common/processtree/process.h"
#include "absl/functional/function_ref.h"
#include "absl/status/statusor.h"

namespace santa::santad::process_tree {

// Create a struct pid from the given audit token.
struct Pid PidFromAuditToken(const audit_token_t& tok);

// Parses a KERN_PROCARGS2 buffer and returns argv. Calls on_env with each
// "NAME=value" entry of envp.
absl::StatusOr<std::vector<std::string>> ParseProcArgs(
    std::string_view args, absl::FunctionRef<void(std::string_view)> on_env);

// Calls on_env with each envp entry of the running process. Returns false if
// the process cannot be read or is no longer the process named by pid.
bool ProcessEnvironmentForPID(struct Pid pid,
                              absl::FunctionRef<void(std::string_view)> on_env);

}  // namespace santa::santad::process_tree

#endif  // SANTA_COMMON_PROCESSTREE_PROCESSTREEMACOS_H
