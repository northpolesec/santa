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

#include "Source/santad/SignalScanner.h"

#include <memory>
#include <string>

namespace santa {

namespace {

// Not nullptr, because callers use the scanner without a null check.
class NoopSignalScanner : public SignalScanner {
 public:
  void SetSignals(NSArray<SNTSignal*>* signals) override {}
  void ScanFile(std::string path, std::shared_ptr<ScopedFile> file) override {}
};

}  // namespace

std::shared_ptr<SignalScanner> SignalScanner::Create(uint32_t timeout_secs,
                                                     ReportHandlerBlock report_handler) {
  return std::make_shared<NoopSignalScanner>();
}

}  // namespace santa
