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

#ifndef SANTA_COMMON_CEL_CELV1_H
#define SANTA_COMMON_CEL_CELV1_H

#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#include "Source/common/cel/Annotation.h"
#include "Source/common/cel/TimeWindow.h"
#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "cel/v1.pb.h"

// CEL headers have warnings and our config turns them into errors.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include "common/type.h"
#include "compiler/compiler.h"
#include "eval/public/cel_function.h"
#include "eval/public/cel_function_registry.h"
#include "eval/public/cel_options.h"
#include "eval/public/cel_value.h"
#pragma clang diagnostic pop

namespace santa {
namespace cel {

// The CEL v1 family. Activation and Evaluator are templates over a family,
// which supplies the proto types and the functions they call at fixed points.
// v1 adds nothing to the shared behavior, so its functions do nothing.
struct CELV1 {
  using ExecutionContextT = ::santa::cel::v1::ExecutionContext;
  using ExecutableFileT = ::santa::cel::v1::ExecutableFile;

  using ReturnValue = ::santa::cel::v1::ReturnValue;
  static constexpr ReturnValue ALLOWLIST = ::santa::cel::v1::ALLOWLIST;
  static constexpr ReturnValue ALLOWLIST_COMPILER =
      ::santa::cel::v1::ALLOWLIST_COMPILER;
  static constexpr ReturnValue BLOCKLIST = ::santa::cel::v1::BLOCKLIST;
  static constexpr ReturnValue SILENT_BLOCKLIST =
      ::santa::cel::v1::SILENT_BLOCKLIST;
  static constexpr ReturnValue SILENT_GUI_BLOCKLIST =
      ::santa::cel::v1::SILENT_GUI_BLOCKLIST;
  static constexpr ReturnValue SILENT_TTY_BLOCKLIST =
      ::santa::cel::v1::SILENT_TTY_BLOCKLIST;

  static const google::protobuf::Descriptor* ExecutionContext_descriptor() {
    return ExecutionContextT::descriptor();
  }

  // What the family adds to an Activation. v1 adds nothing.
  struct State {};

  // Names the family resolves before the shared ExecutionContext fields: the
  // return values, as ints.
  static std::optional<::google::api::expr::runtime::CelValue> FindValue(
      State& state, absl::string_view name, google::protobuf::Arena* arena) {
    const auto* value =
        ::santa::cel::v1::ReturnValue_descriptor()->FindValueByName(name);
    if (value == nullptr) return std::nullopt;
    return ::google::api::expr::runtime::CelValue::CreateInt64(value->number());
  }

  static std::vector<const ::google::api::expr::runtime::CelFunction*>
  FindFunctionOverloads(State& state, absl::string_view name) {
    return {};
  }

  // The identifiers FindValue resolves, for the type checker. v1 has no usable
  // UNSPECIFIED, so includeUnspecified is ignored.
  static void AddVariables(
      std::vector<std::pair<absl::string_view, ::cel::Type>>& v,
      google::protobuf::Arena* arena, bool includeUnspecified) {
    const auto* descriptor = ::santa::cel::v1::ReturnValue_descriptor();
    for (int i = 1; i < descriptor->value_count(); i++) {
      v.push_back({descriptor->value(i)->name(), ::cel::IntType()});
    }
  }

  static bool IsCacheable(const State& state) { return true; }
  static void BeforeEvaluate(State& state) {}
  static void AfterEvaluate(State& state, bool succeeded) {}
  static PendingAnnotations TakeAnnotations(State& state,
                                            PendingAnnotations pending = {}) {
    return pending;
  }
  static std::optional<PendingKill> GetPendingKill(const State& state) {
    return std::nullopt;
  }

  static absl::Status AddCompilerLibraries(::cel::CompilerBuilder& builder,
                                           bool allowUnspecified) {
    return absl::OkStatus();
  }
  static absl::Status RegisterFunctions(
      ::google::api::expr::runtime::CelFunctionRegistry* registry,
      const ::google::api::expr::runtime::InterpreterOptions& options,
      bool allowUnspecified) {
    return absl::OkStatus();
  }

  // Decodes a result that isn't a bool: an int64 that names a return value.
  struct Decoded {
    ReturnValue value;
    std::optional<uint64_t> authCooldownMinutes;
  };
  static std::optional<Decoded> DecodeResult(
      const ::google::api::expr::runtime::CelValue& result) {
    // v1 has no usable UNSPECIFIED, so 0 is an error like any other
    // non-result.
    int64_t value;
    if (!result.GetValue(&value) || value <= ::santa::cel::v1::UNSPECIFIED ||
        value > ::santa::cel::v1::ReturnValue_MAX ||
        !::santa::cel::v1::ReturnValue_IsValid(static_cast<int>(value))) {
      return std::nullopt;
    }
    return Decoded{static_cast<ReturnValue>(value), std::nullopt};
  }
};

}  // namespace cel
}  // namespace santa

#endif  // SANTA_COMMON_CEL_CELV1_H
