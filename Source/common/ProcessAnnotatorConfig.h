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

#ifndef SANTA_COMMON_PROCESSANNOTATORCONFIG_H
#define SANTA_COMMON_PROCESSANNOTATORCONFIG_H

#include <cstddef>
#include <cstdint>

namespace santa {

// How a process annotation passes to descendants. The values are the sync
// server's process target propagation values.
enum class ProcessAnnotatorPropagation : int32_t {
  kUnspecified = 0,  // Same as kForkAndExec.
  kNone = 1,
  kForkOnly = 2,
  kExecOnly = 3,
  kForkAndExec = 4,
};

// The identity kinds that select an agent. The values are the field numbers of
// the sync server's process target identities. Santa does not match by SHA-256
// (field 4).
enum class ProcessAnnotatorIdentityKind : int32_t {
  kSigningID = 1,
  kTeamID = 2,
  kCDHash = 3,
  kPath = 5,
  kFileName = 6,
  kAnnotation = 7,
};

constexpr bool IsKnownProcessAnnotatorIdentityKind(int64_t value) {
  if (value < 0 || value > INT32_MAX) return false;
  switch (static_cast<ProcessAnnotatorIdentityKind>(value)) {
    case ProcessAnnotatorIdentityKind::kSigningID:
    case ProcessAnnotatorIdentityKind::kTeamID:
    case ProcessAnnotatorIdentityKind::kCDHash:
    case ProcessAnnotatorIdentityKind::kPath:
    case ProcessAnnotatorIdentityKind::kFileName:
    case ProcessAnnotatorIdentityKind::kAnnotation:
      return true;
  }
  return false;
}

// The most process annotators that the sync service stores, and the most
// identities that it keeps for each annotator.
inline constexpr size_t kMaxProcessAnnotators = 16;
inline constexpr size_t kMaxProcessAnnotatorIdentities = 64;

}  // namespace santa

#endif  // SANTA_COMMON_PROCESSANNOTATORCONFIG_H
