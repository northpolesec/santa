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

#ifndef SANTA_COMMON_CEL_EVALUATOR_H
#define SANTA_COMMON_CEL_EVALUATOR_H

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

#include "Source/common/cel/Activation.h"
#include "Source/common/cel/Annotation.h"
#include "Source/common/cel/TimeWindow.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"

// CEL headers have warnings and our config turns them into errors.
// For some reason these can't be disabled with --per_file_copt.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include "cel/expr/checked.pb.h"
#include "compiler/compiler.h"
#include "eval/public/cel_expression.h"
#pragma clang diagnostic pop

namespace santa {
namespace cel {

// Result of evaluating a CEL expression
template <typename F>
struct EvaluationResult {
  using ReturnValue = typename F::ReturnValue;

  ReturnValue value;
  bool cacheable;
  std::optional<uint64_t>
      authCooldownMinutes;  // nullopt = no caching (prompt every time)
  // Set when policy_for_range() matched an open window with a kill_on_expiry()
  // policy. The deadline is only recorded if the execution is allowed to run.
  std::optional<PendingKill> pendingKill;
  // Applied to the process tree only if the execution proceeds.
  PendingAnnotations pendingAnnotations;

  EvaluationResult(ReturnValue v, bool c,
                   std::optional<uint64_t> cooldown = std::nullopt,
                   std::optional<PendingKill> kill = std::nullopt)
      : value(v),
        cacheable(c),
        authCooldownMinutes(cooldown),
        pendingKill(std::move(kill)) {}
};

template <typename F>
class Evaluator {
 public:
  using ReturnValue = typename F::ReturnValue;
  using ActivationT = Activation<F>;
  using EvaluationResultT = EvaluationResult<F>;

  // Only fallback expressions set allowUnspecified. The family decides what it
  // means.
  static absl::StatusOr<std::unique_ptr<Evaluator>> Create(
      bool allowUnspecified = false);

  Evaluator(std::unique_ptr<::cel::Compiler> compiler,
            std::unique_ptr<google::protobuf::Arena> arena,
            bool allowUnspecified)
      : compiler_(std::move(compiler)),
        compiler_arena_(std::move(arena)),
        allowUnspecified_(allowUnspecified) {};
  ~Evaluator() = default;

  Evaluator(Evaluator&& other) = default;
  Evaluator& operator=(Evaluator&& rhs) = default;

  // Could be safe to implement these, but not currently needed
  Evaluator(const Evaluator& other) = delete;
  Evaluator& operator=(const Evaluator& other) = delete;

  // Compile a CEL expression from a string into an expression plan
  // ready for evaluation. The caller-provided arena is used for constant
  // folding and must outlive the returned expression plan.
  absl::StatusOr<std::unique_ptr<::google::api::expr::runtime::CelExpression>>
  Compile(absl::string_view cel_expr, google::protobuf::Arena* arena);

  // Evaluate an expression plan with a SantaActivation object. The
  // caller-provided arena is used for evaluation temporaries.
  absl::StatusOr<EvaluationResultT> Evaluate(
      ::google::api::expr::runtime::CelExpression const* expression_plan,
      const ActivationT& activation, google::protobuf::Arena* arena,
      PendingAnnotations pendingAnnotations = {});

 private:
  // The body of Evaluate. Kept separate so Evaluate can tell the family
  // whether the evaluation succeeded.
  static absl::StatusOr<EvaluationResultT> EvaluateChecked(
      const ::google::api::expr::runtime::CelExpression* expression_plan,
      const ActivationT& activation, google::protobuf::Arena* arena);

 public:
  // Compile and evaluate a CEL expression in a single call. Uses a
  // stack-local arena internally so no allocations persist after return.
  absl::StatusOr<EvaluationResultT> CompileAndEvaluate(
      absl::string_view cel_expr, const ActivationT& activation);

 private:
  std::unique_ptr<::cel::Compiler> compiler_;
  std::unique_ptr<google::protobuf::Arena>
      compiler_arena_;  // Kept alive for compiler type refs
  // Kept so Compile() registers the same set of functions the compiler
  // declared.
  bool allowUnspecified_ = false;
};

}  // namespace cel
}  // namespace santa

#endif  // SANTA_COMMON_CEL_EVALUATOR_H
