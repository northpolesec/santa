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

#import <XCTest/XCTest.h>

#import "Source/gui/SNTAboutWindowController.h"

@interface SNTAboutWindowControllerTest : XCTestCase
@end

@implementation SNTAboutWindowControllerTest

// Each open builds a new window. The one before it must be freed, and reopening
// must not touch a window that was released on close.
- (void)testReopeningFreesTheClosedWindow {
  SNTAboutWindowController* controller = [[SNTAboutWindowController alloc] init];
  __weak NSWindow* firstWindow;
  @autoreleasepool {
    [controller showWindow:nil];
    firstWindow = controller.window;
    XCTAssertNotNil(firstWindow);
    [controller.window close];
    [controller showWindow:nil];
  }

  // Draining the pool frees the closed window; no run loop turn is needed.
  XCTAssertNil(firstWindow);
  XCTAssertNotNil(controller.window);
  [controller.window close];
}

@end
