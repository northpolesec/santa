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

#ifndef SANTA_COMMON_CEL_TIMEWINDOW_H
#define SANTA_COMMON_CEL_TIMEWINDOW_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "absl/types/span.h"

namespace santa {
namespace cel {

// The result of testing a window at one instant.
struct WindowEval {
  bool in_range;
  // End of the current occurrence; meaningful when in_range.
  absl::Time window_end;
  // Length of that occurrence, for the notification lead formula.
  absl::Duration window_length;
};

// Resolves a zone argument to a time zone: "local" is the host's zone,
// [+-]HH:MM is a signed fixed offset from UTC, and anything else goes to the
// platform's zone loader (IANA names, "UTC", and whatever else it takes),
// except that a name holding a colon or ".." or starting with "/" is rejected
// first: those are the loader's spellings that open a caller-named path as a
// tzfile ("file:<path>", "libc:*", absolute paths, traversal out of its
// zoneinfo directory). Anything unresolved is an error naming the string.
// Shared by policy_for_range() and today(zone) so the two cannot drift apart.
absl::StatusOr<absl::TimeZone> ResolveTimeZone(absl::string_view zone);

// Parses a strict 24-hour "HH:MM" into minutes after midnight, nullopt for
// anything else: the width is exact, so no "9:00", no seconds field, and hour
// and minute are in range. Exported for the same reason as ResolveTimeZone():
// santad checks the window shape it read back from its state file, and the
// strings it must accept are exactly the ones a window can be rebuilt from.
std::optional<int> ParseHourMinute(absl::string_view time);

// The window math, kept separate from the CEL plumbing so the calendar cases
// are testable directly and so the notification lead formula can reuse it.
//
// `days` holds day-of-week numbers, 0=Sunday through 6=Saturday; anything else
// is an error. `now` is the instant being asked about and `zone` the zone the
// civil times are read in.
absl::StatusOr<WindowEval> EvalDaysHHMMWindow(absl::Span<const int64_t> days,
                                              absl::string_view start,
                                              absl::string_view end,
                                              absl::Time now,
                                              absl::TimeZone zone);

// How far before a window's close the user is warned: 10% of the occurrence's
// length, at least 5 minutes and at most an hour. A window shorter than the
// floor is warned about at launch, since the notify time never precedes the
// evaluation. One definition, so the evaluation that records a kill and the
// re-check that moves one to a later occurrence cannot disagree.
absl::Duration NotificationLead(absl::Duration window_length);

// The kill an in-window kill_on_expiry() asked for: quit what the rule covers
// at `deadline`, having warned at `notify_at`. The window shape is what a
// restart re-checks against: the zone string as written ("local" when the
// overload takes none), and empty for the non-recurring overloads.
struct PendingKill {
  absl::Time deadline;
  absl::Time notify_at;
  std::vector<int64_t> window_days;
  std::string window_start;
  std::string window_end;
  std::string window_zone;
};

}  // namespace cel
}  // namespace santa

#endif  // SANTA_COMMON_CEL_TIMEWINDOW_H
