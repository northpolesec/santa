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

#ifndef SANTA_COMMON_CEL_ANNOTATION_H
#define SANTA_COMMON_CEL_ANNOTATION_H

#include <cstddef>
#include <string>
#include <vector>

namespace santa::cel {

inline constexpr size_t kMaxAnnotationNameLength = 128;
inline constexpr size_t kMaxAnnotations = 32;

// A process-tree annotation that a rule asked for. It is applied to the target
// only when the execution proceeds. `fork` and `exec` say whether it follows
// the process across a fork and across an exec.
struct PendingAnnotation {
  std::string name;
  bool fork = false;
  bool exec = false;
  // The name came from a {session} expansion. It stays in telemetry but does
  // not enter the process tree index behind annotation_exists().
  bool session = false;
};

using PendingAnnotations = std::vector<PendingAnnotation>;

}  // namespace santa::cel

#endif  // SANTA_COMMON_CEL_ANNOTATION_H
