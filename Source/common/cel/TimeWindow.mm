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

#include "Source/common/cel/TimeWindow.h"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/civil_time.h"
#include "absl/time/time.h"
#include "absl/types/span.h"

namespace santa {
namespace cel {

namespace {

// The warning lead is 10% of the window's length, at least 5 minutes and at
// most an hour: a work-day window warns 48 minutes out, anything from 10 hours
// up warns an hour out, and a window shorter than the floor warns at launch
// because the notify time clamps to the evaluation.
constexpr absl::Duration kMinNotificationLead = absl::Minutes(5);
constexpr absl::Duration kMaxNotificationLead = absl::Hours(1);
constexpr int64_t kNotificationLeadDivisor = 10;

// Parses a strict "[+-]HH:MM" fixed offset into seconds east of UTC. The width
// is exact: no "+5:30", no seconds field, no bare "05:30". cel-cpp's own
// timestamp functions handle such an offset by shifting the timestamp instead of
// building a zone, which loses the civil-day boundary the window math needs, so
// this parses the offset itself.
std::optional<int> ParseFixedOffsetSeconds(absl::string_view zone) {
  if (zone.size() != 6 || (zone[0] != '+' && zone[0] != '-')) {
    return std::nullopt;
  }

  std::optional<int> minutes = ParseHourMinute(zone.substr(1));
  if (!minutes) {
    return std::nullopt;
  }
  return zone[0] == '-' ? -*minutes * 60 : *minutes * 60;
}

// 0=Sunday through 6=Saturday, matching getDayOfWeek() in both CEL engines.
int64_t DayOfWeek(absl::CivilDay day) {
  switch (absl::GetWeekday(day)) {
    case absl::Weekday::sunday: return 0;
    case absl::Weekday::monday: return 1;
    case absl::Weekday::tuesday: return 2;
    case absl::Weekday::wednesday: return 3;
    case absl::Weekday::thursday: return 4;
    case absl::Weekday::friday: return 5;
    case absl::Weekday::saturday: return 6;
  }
}

bool ContainsDay(absl::Span<const int64_t> days, absl::CivilDay day) {
  return std::find(days.begin(), days.end(), DayOfWeek(day)) != days.end();
}

// The instant a local civil time falls on, resolved the way absl::FromCivil()
// does so that today() and a window edge never disagree about the same civil
// time. A DST transition makes the requested civil time either repeated or
// skipped. A repeated civil time resolves to its first occurrence, so a window
// with both edges inside the repeated hour keeps its full length and fires once,
// on the first pass. A skipped civil time resolves to the transition instant.
// FromCivil() is documented to be order preserving, which is what keeps
// windowStart <= windowEnd. Back-to-back 24h occurrences stay contiguous because
// a window's closing edge and the next occurrence's opening edge are the same
// civil expression and so land on the same instant under any deterministic rule.
absl::Time LocalInstant(absl::CivilDay day, int minutesAfterMidnight, absl::TimeZone zone) {
  return absl::FromCivil(absl::CivilSecond(day) + minutesAfterMidnight * 60, zone);
}

}  // namespace

// Minutes after midnight, so a caller comparing two of them is comparing civil
// times on the same day.
std::optional<int> ParseHourMinute(absl::string_view time) {
  if (time.size() != 5 || time[2] != ':') {
    return std::nullopt;
  }
  for (int index : {0, 1, 3, 4}) {
    if (time[index] < '0' || time[index] > '9') {
      return std::nullopt;
    }
  }

  int hour = (time[0] - '0') * 10 + (time[1] - '0');
  int minute = (time[3] - '0') * 10 + (time[4] - '0');
  if (hour > 23 || minute > 59) {
    return std::nullopt;
  }
  return hour * 60 + minute;
}

// Every day is 0 (Sunday) through 6 (Saturday); anything else is an error
// naming the offending day.
static absl::Status ValidateDays(absl::Span<const int64_t> days) {
  for (int64_t day : days) {
    if (day < 0 || day > 6) {
      return absl::InvalidArgumentError(absl::StrCat(
          "policy_for_range() day must be 0 (Sunday) through 6 (Saturday), got ", day));
    }
  }
  return absl::OkStatus();
}

absl::StatusOr<absl::TimeZone> ResolveTimeZone(absl::string_view zone) {
  // "local" is the only name that means "whatever this host is set to"; every
  // other form names the same calendar on every host.
  if (zone == "local") {
    return absl::LocalTimeZone();
  }

  if (std::optional<int> offsetSeconds = ParseFixedOffsetSeconds(zone); offsetSeconds) {
    return absl::FixedTimeZone(*offsetSeconds);
  }

  // Everything left goes to the platform's zone loader, which takes IANA names
  // and "UTC" but also opens some names as files: "file:<path>" and "libc:*"
  // (cctz documents both as test-only spellings), plus any name starting with
  // "/" (the loader skips its zoneinfo prefix for absolute paths) or escaping
  // that prefix with "..". No IANA name contains a colon or ".." or starts with
  // "/", and the offset form is already handled above, so all three shapes are
  // rejections here.
  absl::TimeZone loaded;
  if (!absl::StrContains(zone, ':') && !absl::StartsWith(zone, "/") &&
      !absl::StrContains(zone, "..") && absl::LoadTimeZone(std::string(zone), &loaded)) {
    return loaded;
  }

  return absl::InvalidArgumentError(
      absl::StrCat("unknown time zone '", zone,
                   "': expected \"local\", an IANA name such as \"America/New_York\", or a "
                   "[+-]HH:MM offset"));
}

// HH:MM in the given time zone. An end at or before the start crosses midnight,
// so the occurrence containing now may have begun yesterday; the day list
// applies to the day the window started.
absl::StatusOr<WindowEval> EvalDaysHHMMWindow(absl::Span<const int64_t> days,
                                              absl::string_view start, absl::string_view end,
                                              absl::Time now, absl::TimeZone zone) {
  if (absl::Status status = ValidateDays(days); !status.ok()) {
    return status;
  }

  std::optional<int> startMinutes = ParseHourMinute(start);
  std::optional<int> endMinutes = ParseHourMinute(end);
  if (!startMinutes || !endMinutes) {
    return absl::InvalidArgumentError(
        absl::StrCat("policy_for_range() expects HH:MM times, got '", start, "' and '", end, "'"));
  }

  absl::CivilDay currentDay{absl::ToCivilSecond(now, zone)};

  for (int dayOffset : {0, -1}) {
    absl::CivilDay startDay = currentDay + dayOffset;
    absl::CivilDay endDay = *endMinutes > *startMinutes ? startDay : startDay + 1;
    absl::Time windowStart = LocalInstant(startDay, *startMinutes, zone);
    absl::Time windowEnd = LocalInstant(endDay, *endMinutes, zone);

    if (windowStart <= now && now < windowEnd && ContainsDay(days, startDay)) {
      return WindowEval{
          .in_range = true, .window_end = windowEnd, .window_length = windowEnd - windowStart};
    }
  }

  return WindowEval{};
}

absl::Duration NotificationLead(absl::Duration window_length) {
  return std::clamp(window_length / kNotificationLeadDivisor, kMinNotificationLead,
                    kMaxNotificationLead);
}

}  // namespace cel
}  // namespace santa
