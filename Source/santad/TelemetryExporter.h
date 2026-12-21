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

#ifndef SANTA_SANTAD_TELEMETRYEXPORTER_H
#define SANTA_SANTAD_TELEMETRYEXPORTER_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"

namespace santa {

// Uploads closed telemetry files. The implementation is chosen at build time.
class TelemetryExporter {
 public:
  static std::unique_ptr<TelemetryExporter> Create();

  virtual ~TelemetryExporter() = default;

  // Exports the given files and waits up to timeout_seconds. On success the
  // caller treats every file as exported.
  virtual absl::Status Export(const std::vector<std::string>& files,
                              uint32_t timeout_seconds) = 0;
};

}  // namespace santa

#endif  // SANTA_SANTAD_TELEMETRYEXPORTER_H
