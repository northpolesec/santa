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

#include "Source/santad/TelemetryExporter.h"

#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"

namespace santa {

namespace {

// Not nullptr, so each export attempt fails and logs an error, as a
// failed real export does.
class UnavailableTelemetryExporter : public TelemetryExporter {
 public:
  absl::Status Export(const std::vector<std::string>& files, uint32_t timeout_seconds) override {
    return absl::UnimplementedError("Telemetry export is not available in this build");
  }
};

}  // namespace

std::unique_ptr<TelemetryExporter> TelemetryExporter::Create() {
  return std::make_unique<UnavailableTelemetryExporter>();
}

}  // namespace santa
