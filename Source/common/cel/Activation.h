/// Copyright 2025 North Pole Security, Inc.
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

#ifndef SANTA_COMMON_CEL_ACTIVATION_H
#define SANTA_COMMON_CEL_ACTIVATION_H

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "Source/common/Memoizer.h"

#include "absl/strings/string_view.h"
#include "google/protobuf/arena.h"

// CEL headers have warnings and our config turns them into errors.
// For some reason these can't be disabled with --per_file_copt.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include "common/type.h"
#include "eval/public/activation.h"
#pragma clang diagnostic pop

namespace santa {
namespace cel {

// A CEL activation that provides lookups of values from the ExecutionContext
// message, and easy access to variables for return values. F is the family
// (see CELV1.h): it supplies the proto types, any state it adds to the
// activation, and the functions called at fixed points.
template <typename F>
class Activation : public ::google::api::expr::runtime::BaseActivation {
 public:
  using ExecutableFileT = typename F::ExecutableFileT;
  using ReturnValue = typename F::ReturnValue;

  // `state` constructs the family's State.
  template <typename... StateArgs>
  Activation(std::unique_ptr<ExecutableFileT> file, std::vector<std::string> (^args)(),
             std::map<std::string, std::string> (^envs)(),
             std::map<std::string, std::vector<std::string>> (^envValues)(), uid_t (^euid)(),
             std::string (^cwd)(), std::string (^path)(), StateArgs&&... state)
      : file_(std::move(file)),
        args_(args),
        envs_(envs),
        envValues_(envValues),
        euid_(euid),
        cwd_(cwd),
        path_(path),
        state_(std::forward<StateArgs>(state)...) {}
  ~Activation() = default;

  std::optional<::google::api::expr::runtime::CelValue> FindValue(
      absl::string_view name, google::protobuf::Arena* arena) const override;

  std::vector<const ::google::api::expr::runtime::CelFunction*> FindFunctionOverloads(
      absl::string_view name) const override;

  // The family decides what includeUnspecified means.
  static std::vector<std::pair<absl::string_view, ::cel::Type>> GetVariables(
      google::protobuf::Arena* arena, bool includeUnspecified);

  template <typename>
  friend class Evaluator;

 private:
  std::unique_ptr<ExecutableFileT> file_;
  Memoizer<std::vector<std::string>> args_;
  Memoizer<std::map<std::string, std::string>> envs_;
  Memoizer<std::map<std::string, std::vector<std::string>>> envValues_;
  Memoizer<uid_t> euid_;
  Memoizer<std::string> cwd_;
  Memoizer<std::string> path_;
  // Mutable so the family can update it from the const evaluation path.
  mutable typename F::State state_;

  // The CEL values of the containers, built on first lookup and kept for the
  // life of the activation. cel-cpp looks a name up again on every loop step,
  // so building them on each lookup would copy the whole container each time.
  mutable google::protobuf::Arena valueArena_;
  mutable std::optional<::google::api::expr::runtime::CelValue> argsValue_;
  mutable std::optional<::google::api::expr::runtime::CelValue> envsValue_;
  mutable std::optional<::google::api::expr::runtime::CelValue> envValuesValue_;

  bool IsResultCacheable() const;
};

}  // namespace cel
}  // namespace santa

#endif  // SANTA_COMMON_CEL_ACTIVATION_H
