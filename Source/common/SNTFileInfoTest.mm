/// Copyright 2015 Google Inc. All rights reserved.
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
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#import "Source/common/SNTError.h"
#import "Source/common/SNTFileInfo.h"
#include "Source/common/SystemResources.h"

static const uint32_t kFatTestSliceSize = 8192;

///
///  Builds an es_file_t for `path` whose stat is `sb`. The struct borrows the
///  UTF-8 buffer, which -UTF8String only guarantees until the enclosing
///  autorelease pool drains, so the result must be used within the pool it was
///  built in. Every caller does, by keeping both inside one test.
///
static es_file_t MakeESFile(NSString* path, const struct stat* sb) {
  es_file_t file = {};
  const char* pathBytes = path.UTF8String;
  file.path.data = pathBytes;
  file.path.length = strlen(pathBytes);
  file.path_truncated = false;
  file.stat = *sb;
  return file;
}

@interface SNTFileInfo (Testing)
- (NSData*)safeSubdataWithRange:(NSRange)range;
- (NSDictionary*)embeddedPlist;
@end

///  Records the number of reads and the largest read SNTFileInfo makes from its file.
@interface SNTFileInfoReadRecorder : SNTFileInfo
@property NSUInteger readCount;
@property NSUInteger largestRead;
@end

@implementation SNTFileInfoReadRecorder
- (NSData*)safeSubdataWithRange:(NSRange)range {
  self.readCount++;
  self.largestRead = MAX(self.largestRead, range.length);
  return [super safeSubdataWithRange:range];
}
@end

@interface SNTFileInfoTest : XCTestCase
@property NSString* scratchDirPath;
@end

@implementation SNTFileInfoTest

- (void)tearDown {
  if (self.scratchDirPath) {
    [[NSFileManager defaultManager] removeItemAtPath:self.scratchDirPath error:NULL];
    self.scratchDirPath = nil;
  }
  // The overrides are behind #ifdef DEBUG so they cannot ship, and DEBUG follows
  // bazel's compilation mode (set under fastbuild, unset under -c opt). Tests
  // needing them skip rather than compile away, so a non-debug build reports the
  // gap instead of silently running a smaller suite.
#ifdef DEBUG
  SetBootVolumeGroupDevForTesting(std::nullopt);
  SetBootVolumeGroupDevUnavailableForTesting(false);
#endif
  [super tearDown];
}

- (NSString*)directoryBundle {
  NSString* rp = [[NSBundle bundleForClass:[self class]] resourcePath];
  return [rp stringByAppendingPathComponent:@"testdata/DirectoryBundle"];
}

- (NSString*)bundleExample {
  NSString* rp = [[NSBundle bundleForClass:[self class]] resourcePath];
  return [rp stringByAppendingPathComponent:@"testdata/BundleExample.app"];
}

///
///  Root of a per-test temporary directory, removed in -tearDown.
///
- (NSString*)scratchDir {
  if (!self.scratchDirPath) {
    self.scratchDirPath = [NSTemporaryDirectory()
        stringByAppendingPathComponent:[NSString stringWithFormat:@"SNTFileInfoTest-%@",
                                                                  NSUUID.UUID.UUIDString]];
    XCTAssertTrue([[NSFileManager defaultManager] createDirectoryAtPath:self.scratchDirPath
                                            withIntermediateDirectories:YES
                                                             attributes:nil
                                                                  error:NULL]);
  }
  return self.scratchDirPath;
}

///
///  Write an Info.plist declaring `identifier` at `path`, creating parent directories.
///
- (void)writeInfoPlistAtPath:(NSString*)path identifier:(NSString*)identifier {
  XCTAssertTrue([[NSFileManager defaultManager]
            createDirectoryAtPath:[path stringByDeletingLastPathComponent]
      withIntermediateDirectories:YES
                       attributes:nil
                            error:NULL]);
  NSDictionary* plist = @{
    @"CFBundleIdentifier" : identifier,
    @"CFBundleName" : identifier,
    @"CFBundleExecutable" : @"exe",
  };
  XCTAssertTrue([plist writeToFile:path atomically:YES]);
}

///
///  Create a non-empty regular file at `path`, creating parent directories.
///
- (void)writeExecutableAtPath:(NSString*)path {
  XCTAssertTrue([[NSFileManager defaultManager]
            createDirectoryAtPath:[path stringByDeletingLastPathComponent]
      withIntermediateDirectories:YES
                       attributes:nil
                            error:NULL]);
  XCTAssertTrue([@"#!/bin/sh\nexit 0\n" writeToFile:path
                                         atomically:YES
                                           encoding:NSUTF8StringEncoding
                                              error:NULL]);
}

///
///  Build a bundle at `<scratch>/<name>` whose Info.plist sits at `relPlistPath`, containing an
///  executable at `relExecPath`. Returns the path of the executable.
///
- (NSString*)bundleAtName:(NSString*)name
             plistRelPath:(NSString*)relPlistPath
              execRelPath:(NSString*)relExecPath
               identifier:(NSString*)identifier {
  NSString* bundlePath = [[self scratchDir] stringByAppendingPathComponent:name];
  [self writeInfoPlistAtPath:[bundlePath stringByAppendingPathComponent:relPlistPath]
                  identifier:identifier];
  NSString* execPath = [bundlePath stringByAppendingPathComponent:relExecPath];
  [self writeExecutableAtPath:execPath];
  return execPath;
}

- (void)testPathStandardizing {
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:@"/Applications/Safari.app"];
  XCTAssertNotNil(sut);
  XCTAssertEqualObjects(sut.path, @"/System/Volumes/Preboot/Cryptexes/App/System/Applications/"
                                  @"Safari.app/Contents/MacOS/Safari");

  sut = [[SNTFileInfo alloc] initWithPath:@"../../../../../../../../../../../../../../../bin/ls"];
  XCTAssertEqualObjects(sut.path, @"/bin/ls");

  // A symlink resolves to its target. The link is created here rather than borrowed from the
  // system: this used /usr/sbin/DirectoryService, which macOS 27 removed.
  NSString* target = [[self scratchDir] stringByAppendingPathComponent:@"target"];
  [self writeExecutableAtPath:target];
  NSString* link = [[self scratchDir] stringByAppendingPathComponent:@"pathstd-link"];
  XCTAssertTrue([[NSFileManager defaultManager] createSymbolicLinkAtPath:link
                                                     withDestinationPath:target
                                                                   error:NULL]);
  sut = [[SNTFileInfo alloc] initWithPath:link];
  XCTAssertEqualObjects(sut.path, [target stringByResolvingSymlinksInPath]);
}

- (void)testResolvedPathStatFailure {
  NSString* path = [NSTemporaryDirectory()
      stringByAppendingPathComponent:[NSString stringWithFormat:@"SNTFileInfo-%@",
                                                                NSUUID.UUID.UUIDString]];
  NSError* error;
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithResolvedPath:path error:&error];

  XCTAssertNil(sut);
  XCTAssertNotNil(error);
  XCTAssertTrue([error.localizedDescription containsString:@"Unable to stat file"]);
}

- (void)testSHA1 {
  NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:@"missing_pagezero"
                                                                    ofType:@""];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];

  XCTAssertNotNil(sut.SHA1);
  XCTAssertEqual(sut.SHA1.length, 40);
  XCTAssertEqualObjects(sut.SHA1, @"3a865bf47b4ceba20496e0e66e39e4cfa101ffe6");
}

- (void)testSHA256 {
  NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:@"missing_pagezero"
                                                                    ofType:@""];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];

  XCTAssertNotNil(sut.SHA256);
  XCTAssertEqual(sut.SHA256.length, 64);
  XCTAssertEqualObjects(sut.SHA256,
                        @"5e089b65a1e7a4696d84a34510710b6993d1de21250c41daaec63d9981083eba");
}

- (void)testSHA256CachesFailure {
  NSString* path = [self writeScratchFileNamed:@"hash-failure" bytes:8192];
  NSData* contents = [NSData dataWithContentsOfFile:path];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);

  NSFileHandle* handle = [NSFileHandle fileHandleForWritingAtPath:path];
  XCTAssertNotNil(handle);
  [handle truncateFileAtOffset:1];
  XCTAssertNil(sut.SHA256);

  // Restore the same inode: replacing the path would leave sut's descriptor truncated.
  [handle seekToFileOffset:0];
  [handle writeData:contents];
  XCTAssertNil(sut.SHA256);
  XCTAssertEqualObjects(sut.SHA1, @"35b6795ca20d6dc0aff8c7c110c96cd1070b8c38");
  XCTAssertNil(sut.SHA256);

  SNTFileInfo* restored = [[SNTFileInfo alloc] initWithPath:path];
  NSString* expected = @"f8ca02c69621dd84cd1212ebfd7d6cdc9ba6ad658854f29567723531912d1a35";
  XCTAssertEqualObjects(restored.SHA256, expected);

  [handle truncateFileAtOffset:1];
  XCTAssertEqualObjects(restored.SHA256, expected);
  [handle closeFile];
}

- (void)testExecutable {
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:@"/sbin/launchd"];

  XCTAssertTrue(sut.isMachO);
  XCTAssertTrue(sut.isExecutable);

  XCTAssertFalse(sut.isDylib);
  XCTAssertFalse(sut.isKext);
  XCTAssertFalse(sut.isScript);
}

- (void)testPageZero {
  NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:@"missing_pagezero"
                                                                    ofType:@""];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertTrue(sut.isMissingPageZero);

  path = [[NSBundle bundleForClass:[self class]] pathForResource:@"bad_pagezero" ofType:@""];
  sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertTrue(sut.isMissingPageZero);

  sut = [[SNTFileInfo alloc] initWithPath:@"/usr/sbin/bless"];
  XCTAssertFalse(sut.isMissingPageZero);
}

#pragma mark Universal (fat) binary slice offsets

///  Writes a universal binary wrapping one x86_64 slice at |sliceOffset|, with
///  the architecture record declaring |recordOffset| and |recordSize|. Header
///  fields are written big-endian as Apple's tools emit them. The slice is
///  written via seek, so the file is sparse and an offset above 2 GiB costs only
///  a few allocated blocks.
- (NSString*)writeFatFixtureWithRecordOffset:(uint32_t)recordOffset
                                  recordSize:(uint32_t)recordSize
                                 sliceOffset:(uint32_t)sliceOffset {
  NSString* path = [NSTemporaryDirectory()
      stringByAppendingPathComponent:[NSString stringWithFormat:@"SNTFileInfoFat-%@",
                                                                NSUUID.UUID.UUIDString]];

  struct fat_header fh = {
      .magic = OSSwapHostToBigInt32(FAT_MAGIC),
      .nfat_arch = OSSwapHostToBigInt32(1),
  };
  struct fat_arch fa = {
      .cputype = (cpu_type_t)OSSwapHostToBigInt32((uint32_t)CPU_TYPE_X86_64),
      .cpusubtype = (cpu_subtype_t)OSSwapHostToBigInt32((uint32_t)CPU_SUBTYPE_X86_64_ALL),
      .offset = OSSwapHostToBigInt32(recordOffset),
      .size = OSSwapHostToBigInt32(recordSize),
      .align = OSSwapHostToBigInt32(12),
  };
  NSMutableData* contents = [NSMutableData dataWithBytes:&fh length:sizeof(fh)];
  [contents appendBytes:&fa length:sizeof(fa)];
  XCTAssertTrue([[NSFileManager defaultManager] createFileAtPath:path
                                                        contents:contents
                                                      attributes:nil]);
  [self addTeardownBlock:^{
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
  }];

  NSMutableData* slice = [NSMutableData dataWithLength:kFatTestSliceSize];
  struct mach_header_64* mh = (struct mach_header_64*)slice.mutableBytes;
  mh->magic = MH_MAGIC_64;
  mh->cputype = CPU_TYPE_X86_64;
  mh->cpusubtype = CPU_SUBTYPE_X86_64_ALL;
  mh->filetype = MH_EXECUTE;

  NSFileHandle* handle = [NSFileHandle fileHandleForWritingAtPath:path];
  XCTAssertNotNil(handle);
  [handle seekToFileOffset:sliceOffset];
  [handle writeData:slice];
  [handle closeFile];

  return path;
}

- (void)testFatSliceOffsetBelowIntMax {
  NSString* path = [self writeFatFixtureWithRecordOffset:0x1000
                                              recordSize:kFatTestSliceSize
                                             sliceOffset:0x1000];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);
  XCTAssertTrue(sut.isMachO);
  XCTAssertEqualObjects(sut.architectures, @[ @"x86_64" ]);
}

- (void)testFatSliceOffsetAboveIntMax {
  // A slice offset with the high bit set is valid and must still resolve.
  NSString* path = [self writeFatFixtureWithRecordOffset:0x80001000
                                              recordSize:kFatTestSliceSize
                                             sliceOffset:0x80001000];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);
  XCTAssertTrue(sut.isMachO, @"a slice offset above INT_MAX must still resolve");
  XCTAssertEqualObjects(sut.architectures, @[ @"x86_64" ]);
}

- (void)testFatSliceOffsetPlusSizeDoesNotWrap {
  // offset + size exceeds UINT32_MAX and must be rejected, not wrapped.
  NSString* path = [self writeFatFixtureWithRecordOffset:0xFFFFF000
                                              recordSize:0xFFFFF000
                                             sliceOffset:0x1000];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);
  XCTAssertFalse(sut.isMachO);
}

- (void)testFatSliceIsIdentifiedFromItsHeaderAlone {
  const uint32_t kSliceOffset = 0x1000;
  const uint32_t kSliceSize = 0x80000000;  // 2 GiB
  NSString* path = [self writeFatFixtureWithRecordOffset:kSliceOffset
                                              recordSize:kSliceSize
                                             sliceOffset:kSliceOffset];

  // The declared slice runs past the end of the file, so it is not a slice.
  SNTFileInfoReadRecorder* sut = [[SNTFileInfoReadRecorder alloc] initWithPath:path];
  XCTAssertFalse(sut.isMachO, @"a slice that runs past the end of the file must be rejected");

  // Extend the file sparsely so the declared slice fits.
  NSFileHandle* handle = [NSFileHandle fileHandleForWritingAtPath:path];
  XCTAssertNotNil(handle);
  [handle truncateFileAtOffset:(uint64_t)kSliceOffset + kSliceSize];
  [handle closeFile];

  sut = [[SNTFileInfoReadRecorder alloc] initWithPath:path];
  XCTAssertEqualObjects(sut.architectures, @[ @"x86_64" ]);
  XCTAssertTrue(sut.isExecutable);
  XCTAssertLessThanOrEqual(sut.largestRead, 4096u,
                           @"identifying a slice must read its header, not the whole slice");
}

- (void)testFatArchCountTooLargeIsRejectedWithoutHugeRead {
  // An arch count far past anything real, on a file whose logical size is large
  // enough that the arch table appears to fit. The file is sparse, so it costs a
  // few blocks while the declared table is 40MB. Parsing must reject the count up
  // front rather than reading the table and iterating over it.
  const uint32_t kArchCount = 2000000;  // 20 bytes each -> 40MB table
  NSString* path = [NSTemporaryDirectory()
      stringByAppendingPathComponent:[NSString stringWithFormat:@"SNTFileInfoFat-%@",
                                                                NSUUID.UUID.UUIDString]];
  struct fat_header fh = {
      .magic = OSSwapHostToBigInt32(FAT_MAGIC),
      .nfat_arch = OSSwapHostToBigInt32(kArchCount),
  };
  XCTAssertTrue([[NSFileManager defaultManager] createFileAtPath:path
                                                        contents:[NSData dataWithBytes:&fh
                                                                                length:sizeof(fh)]
                                                      attributes:nil]);
  [self addTeardownBlock:^{
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
  }];

  // Extend logically without allocating, so the declared table fits inside the
  // reported file size.
  NSFileHandle* handle = [NSFileHandle fileHandleForWritingAtPath:path];
  XCTAssertNotNil(handle);
  [handle truncateFileAtOffset:(sizeof(struct fat_header) +
                                sizeof(struct fat_arch) * (uint64_t)kArchCount + 4096)];
  [handle closeFile];

  NSDate* start = [NSDate date];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);
  XCTAssertFalse(sut.isMachO);
  // Rejecting up front should be immediate. Reading and walking a 2M-entry table
  // would take far longer than this.
  XCTAssertLessThan(-[start timeIntervalSinceNow], 1.0);
}

- (void)testRealUniversalBinaryStillParses {
  NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:@"cal-yikes-universal"
                                                                    ofType:@""];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);
  XCTAssertTrue(sut.isMachO);
  XCTAssertTrue(sut.isFat);
}

///  Writes a universal binary declaring |archCount| architecture records. The
///  record at |realIndex| points at a genuine x86_64 slice; the rest are padding
///  records with distinct cputype/cpusubtype tuples and zero size. The real slice
///  is written via seek so the file stays sparse.
- (NSString*)writeFatFixtureWithArchCount:(uint32_t)archCount realIndex:(uint32_t)realIndex {
  NSString* path = [NSTemporaryDirectory()
      stringByAppendingPathComponent:[NSString stringWithFormat:@"SNTFileInfoFatMany-%@",
                                                                NSUUID.UUID.UUIDString]];

  const uint32_t kHeaderSize = sizeof(struct fat_header) + sizeof(struct fat_arch) * archCount;
  // Place the real slice on a page boundary past the arch table.
  const uint32_t kSliceOffset = (kHeaderSize + 0xFFF) & ~0xFFFu;

  struct fat_header fh = {
      .magic = OSSwapHostToBigInt32(FAT_MAGIC),
      .nfat_arch = OSSwapHostToBigInt32(archCount),
  };
  NSMutableData* contents = [NSMutableData dataWithBytes:&fh length:sizeof(fh)];
  for (uint32_t i = 0; i < archCount; ++i) {
    struct fat_arch fa = {0};
    if (i == realIndex) {
      fa.cputype = (cpu_type_t)OSSwapHostToBigInt32((uint32_t)CPU_TYPE_X86_64);
      fa.cpusubtype = (cpu_subtype_t)OSSwapHostToBigInt32((uint32_t)CPU_SUBTYPE_X86_64_ALL);
      fa.offset = OSSwapHostToBigInt32(kSliceOffset);
      fa.size = OSSwapHostToBigInt32(kFatTestSliceSize);
      fa.align = OSSwapHostToBigInt32(12);
    } else {
      // Distinct, deliberately non-real tuple; zero size so it claims no bytes.
      fa.cputype = (cpu_type_t)OSSwapHostToBigInt32(0x02000000u | i);
      fa.cpusubtype = (cpu_subtype_t)OSSwapHostToBigInt32(i);
      fa.offset = OSSwapHostToBigInt32(kHeaderSize);
      fa.size = 0;
    }
    [contents appendBytes:&fa length:sizeof(fa)];
  }
  XCTAssertTrue([[NSFileManager defaultManager] createFileAtPath:path
                                                        contents:contents
                                                      attributes:nil]);
  [self addTeardownBlock:^{
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
  }];

  NSMutableData* slice = [NSMutableData dataWithLength:kFatTestSliceSize];
  struct mach_header_64* mh = (struct mach_header_64*)slice.mutableBytes;
  mh->magic = MH_MAGIC_64;
  mh->cputype = CPU_TYPE_X86_64;
  mh->cpusubtype = CPU_SUBTYPE_X86_64_ALL;
  mh->filetype = MH_EXECUTE;

  NSFileHandle* handle = [NSFileHandle fileHandleForWritingAtPath:path];
  XCTAssertNotNil(handle);
  [handle seekToFileOffset:kSliceOffset];
  [handle writeData:slice];
  [handle closeFile];

  return path;
}

- (void)testFatManyArchesIsRecognized {
  // A universal binary may carry many architecture records; the kernel parses as
  // many as fit in a page. Santa should recognize the same binaries, so a
  // large-but-valid count is still parsed. The real slice is placed last to
  // exercise the full table.
  const uint32_t kArchCount = 100;
  NSString* path = [self writeFatFixtureWithArchCount:kArchCount realIndex:kArchCount - 1];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);
  XCTAssertTrue(sut.isMachO, @"a universal binary with 100 arch records must be recognized");
  XCTAssertTrue([sut.architectures containsObject:@"x86_64"]);
}

#pragma mark Thin Mach-O identification

///  Writes a thin little-endian 64-bit MH_EXECUTE of exactly |totalSize| bytes.
///  Only the header is meaningful; the remainder is padding.
- (NSString*)writeThinMachOFixtureOfSize:(NSUInteger)totalSize {
  XCTAssertGreaterThanOrEqual(totalSize, sizeof(struct mach_header_64));

  NSMutableData* contents = [NSMutableData dataWithLength:totalSize];
  struct mach_header_64* mh = (struct mach_header_64*)contents.mutableBytes;
  mh->magic = MH_MAGIC_64;
  mh->cputype = CPU_TYPE_X86_64;
  mh->cpusubtype = CPU_SUBTYPE_X86_64_ALL;
  mh->filetype = MH_EXECUTE;

  NSString* path = [NSTemporaryDirectory()
      stringByAppendingPathComponent:[NSString stringWithFormat:@"SNTFileInfoThin-%@",
                                                                NSUUID.UUID.UUIDString]];
  XCTAssertTrue([[NSFileManager defaultManager] createFileAtPath:path
                                                        contents:contents
                                                      attributes:nil]);
  [self addTeardownBlock:^{
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
  }];
  return path;
}

- (void)testThinMachOSmallerThanOnePage {
  // A complete image can be well under a page. Identification must not depend on
  // the file being large enough to satisfy a fixed-size read.
  for (NSUInteger size : {sizeof(struct mach_header_64), (size_t)64, (size_t)715, (size_t)2048}) {
    NSString* path = [self writeThinMachOFixtureOfSize:size];
    SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
    XCTAssertNotNil(sut);
    XCTAssertTrue(sut.isMachO, @"a %lu byte Mach-O must be recognized", (unsigned long)size);
    XCTAssertEqualObjects(sut.architectures, @[ @"x86_64" ]);
  }
}

- (void)testThinMachOAtPageBoundary {
  for (NSUInteger size : {(size_t)4095, (size_t)4096, (size_t)4097}) {
    NSString* path = [self writeThinMachOFixtureOfSize:size];
    SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
    XCTAssertNotNil(sut);
    XCTAssertTrue(sut.isMachO, @"a %lu byte Mach-O must be recognized", (unsigned long)size);
  }
}

- (void)testShortNonMachOIsNotRecognized {
  // The reverse guard: reading a short prefix must not start classifying small
  // non-executable files as Mach-O.
  NSString* path = [NSTemporaryDirectory()
      stringByAppendingPathComponent:[NSString stringWithFormat:@"SNTFileInfoShort-%@",
                                                                NSUUID.UUID.UUIDString]];
  NSMutableData* contents = [NSMutableData dataWithLength:512];
  memcpy(contents.mutableBytes, "not a mach-o at all", 19);
  XCTAssertTrue([[NSFileManager defaultManager] createFileAtPath:path
                                                        contents:contents
                                                      attributes:nil]);
  [self addTeardownBlock:^{
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
  }];

  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertNotNil(sut);
  XCTAssertFalse(sut.isMachO);
}

- (void)testDylibs {
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:@"/usr/lib/system/libsystem_platform.dylib"];

  XCTAssertTrue(sut.isMachO);
  XCTAssertTrue(sut.isDylib);
  XCTAssertTrue(sut.isFat);

  XCTAssertFalse(sut.isKext);
  XCTAssertFalse(sut.isExecutable);
  XCTAssertFalse(sut.isScript);
}

- (void)testScript {
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:@"/usr/bin/h2ph"];

  XCTAssertTrue(sut.isScript);

  XCTAssertFalse(sut.isDylib);
  XCTAssertFalse(sut.isExecutable);
  XCTAssertFalse(sut.isFat);
  XCTAssertFalse(sut.isKext);
  XCTAssertFalse(sut.isMachO);
}

- (void)testBundle {
  NSString* path = [self bundleExample];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];

  XCTAssertNotNil([sut bundle]);

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.BundleExample");
  XCTAssertEqualObjects([sut bundleName], @"BundleExample");
  XCTAssertEqualObjects([sut bundleVersion], @"1");
  XCTAssertEqualObjects([sut bundleShortVersionString], @"1.0");
  XCTAssertEqualObjects([sut bundleCategory], @"public.app-category.developer-tools");
  XCTAssertEqualObjects([sut bundlePath], path);
}

- (void)testAncestorBundle {
  NSString* path = [self bundleExample];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  sut.useAncestorBundle = YES;

  XCTAssertNotNil([sut bundle]);

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.UnitTest.SNTFileInfoTest");
  XCTAssertNotNil([sut bundleVersion]);
  XCTAssertNotNil([sut bundleShortVersionString]);

  NSString* ancestorBundlePath = path;
  for (int i = 0; i < 4; i++) {
    ancestorBundlePath = [ancestorBundlePath stringByDeletingLastPathComponent];
  }
  XCTAssertEqualObjects([sut bundlePath], ancestorBundlePath);
}

- (void)testBundleIsAncestor {
  NSString* path = [NSBundle bundleForClass:[self class]].bundlePath;
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  sut.useAncestorBundle = YES;

  XCTAssertNotNil([sut bundle]);

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.UnitTest.SNTFileInfoTest");
  XCTAssertNotNil([sut bundleVersion]);
  XCTAssertNotNil([sut bundleShortVersionString]);
  XCTAssertEqualObjects([sut bundlePath], path);
}

- (void)testDirectoryBundleIsNotAncestor {
  NSString* path = [self directoryBundle];
  NSString* directoryBundle = @"/tmp/DirectoryBundle";
  NSFileManager* fm = [NSFileManager defaultManager];
  [fm removeItemAtPath:directoryBundle error:NULL];
  [fm copyItemAtPath:path toPath:directoryBundle error:NULL];
  path = [directoryBundle stringByAppendingString:@"/Contents/Resources/BundleExample.app"];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  sut.useAncestorBundle = YES;

  XCTAssertNotNil([sut bundle]);

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.BundleExample");
  XCTAssertEqualObjects([sut bundleName], @"BundleExample");
  XCTAssertEqualObjects([sut bundleVersion], @"1");
  XCTAssertEqualObjects([sut bundleShortVersionString], @"1.0");
  XCTAssertEqualObjects([sut bundlePath], path);
}

- (void)testBundleCacheReset {
  NSString* path = [self bundleExample];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];

  XCTAssertNotNil([sut bundle]);

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.BundleExample");
  XCTAssertEqualObjects([sut bundleName], @"BundleExample");
  XCTAssertEqualObjects([sut bundleVersion], @"1");
  XCTAssertEqualObjects([sut bundleShortVersionString], @"1.0");
  XCTAssertEqualObjects([sut bundlePath], path);

  sut.useAncestorBundle = YES;

  XCTAssertNotNil([sut bundle]);

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.UnitTest.SNTFileInfoTest");
  XCTAssertNotNil([sut bundleVersion]);
  XCTAssertNotNil([sut bundleShortVersionString]);

  NSString* ancestorBundlePath = path;
  for (int i = 0; i < 4; i++) {
    ancestorBundlePath = [ancestorBundlePath stringByDeletingLastPathComponent];
  }
  XCTAssertEqualObjects([sut bundlePath], ancestorBundlePath);
}

- (void)testNonBundle {
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:@"/usr/bin/yes"];

  XCTAssertNil([sut bundle]);

  sut.useAncestorBundle = YES;

  XCTAssertNil([sut bundle]);
}

///
///  CFBundle recognizes several Info.plist layouts. All of them must be found.
///
- (void)testBundleLayouts {
  NSArray<NSArray<NSString*>*>* layouts = @[
    @[ @"Contents.app", @"Contents/Info.plist", @"Contents/MacOS/exe" ],
    @[ @"Flat.app", @"Info.plist", @"exe" ],
    @[ @"Resources.app", @"Resources/Info.plist", @"exe" ],
    @[ @"SupportFiles.app", @"Support Files/Info.plist", @"Support Files/exe" ],
  ];

  for (NSArray<NSString*>* layout in layouts) {
    NSString* identifier = [@"com.northpolesec.santa.test." stringByAppendingString:layout[0]];
    NSString* execPath = [self bundleAtName:layout[0]
                               plistRelPath:layout[1]
                                execRelPath:layout[2]
                                 identifier:identifier];
    SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:execPath];

    XCTAssertEqualObjects([sut bundleIdentifier], identifier, @"layout %@", layout[0]);
    XCTAssertEqualObjects([sut bundlePath],
                          [[self scratchDir] stringByAppendingPathComponent:layout[0]],
                          @"layout %@", layout[0]);
  }
}

///
///  Without useAncestorBundle any extension is accepted, not just the known bundle extensions.
///
- (void)testNonAncestorAcceptsAnyExtension {
  NSString* execPath = [self bundleAtName:@"Odd.someext"
                             plistRelPath:@"Contents/Info.plist"
                              execRelPath:@"Contents/MacOS/exe"
                               identifier:@"com.northpolesec.santa.test.Odd"];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:execPath];

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.test.Odd");

  // With useAncestorBundle only the known bundle extensions are considered, so this one is not.
  sut.useAncestorBundle = YES;
  XCTAssertNil([sut bundle]);
  XCTAssertNil([sut bundlePath]);
}

///
///  An extension-less directory can hold a valid Info.plist, but is never treated as the bundle.
///  The search passes over it and keeps going, rather than stopping there and reporting nothing.
///
- (void)testExtensionlessBundleIsSkipped {
  NSString* outer = [[self scratchDir] stringByAppendingPathComponent:@"Outer.app"];
  [self writeInfoPlistAtPath:[outer stringByAppendingPathComponent:@"Contents/Info.plist"]
                  identifier:@"com.northpolesec.santa.test.Outer"];

  NSString* inner = [outer stringByAppendingPathComponent:@"Contents/Resources/Payload"];
  [self writeInfoPlistAtPath:[inner stringByAppendingPathComponent:@"Contents/Info.plist"]
                  identifier:@"com.northpolesec.santa.test.Payload"];

  NSString* execPath = [inner stringByAppendingPathComponent:@"bin/exe"];
  [self writeExecutableAtPath:execPath];

  // Guard against this test passing for the wrong reason: the platform really does consider the
  // extension-less directory a bundle, so skipping it has to be a decision, not an accident.
  XCTAssertEqualObjects(
      [[NSBundle bundleWithPath:inner] objectForInfoDictionaryKey:@"CFBundleIdentifier"],
      @"com.northpolesec.santa.test.Payload");

  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:execPath];
  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.test.Outer");
  XCTAssertEqualObjects([sut bundlePath], outer);
}

///
///  Bundle extensions are matched case insensitively, as macOS volumes usually are.
///
- (void)testAncestorExtensionIsCaseInsensitive {
  NSString* execPath = [self bundleAtName:@"Upper.APP"
                             plistRelPath:@"Contents/Info.plist"
                              execRelPath:@"Contents/MacOS/exe"
                               identifier:@"com.northpolesec.santa.test.Upper"];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:execPath];
  sut.useAncestorBundle = YES;

  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.test.Upper");
  XCTAssertEqualObjects([sut bundlePath],
                        [[self scratchDir] stringByAppendingPathComponent:@"Upper.APP"]);
}

///
///  With nested bundles, useAncestorBundle selects the outermost and the default the innermost.
///
- (void)testNestedBundles {
  NSString* outer = [[self scratchDir] stringByAppendingPathComponent:@"Outer.app"];
  [self writeInfoPlistAtPath:[outer stringByAppendingPathComponent:@"Contents/Info.plist"]
                  identifier:@"com.northpolesec.santa.test.Outer"];

  NSString* inner = [outer stringByAppendingPathComponent:@"Contents/Library/LoginItems/Inner.app"];
  [self writeInfoPlistAtPath:[inner stringByAppendingPathComponent:@"Contents/Info.plist"]
                  identifier:@"com.northpolesec.santa.test.Inner"];

  NSString* execPath = [inner stringByAppendingPathComponent:@"Contents/MacOS/exe"];
  [self writeExecutableAtPath:execPath];

  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:execPath];
  XCTAssertEqualObjects([sut bundlePath], inner);
  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.test.Inner");

  sut.useAncestorBundle = YES;
  XCTAssertEqualObjects([sut bundlePath], outer);
  XCTAssertEqualObjects([sut bundleIdentifier], @"com.northpolesec.santa.test.Outer");
}

///
///  bundlePath is always a prefix of path, and doesn't change depending on whether the NSBundle
///  has been materialized. Callers do string arithmetic against these two, so they must agree.
///
- (void)testBundlePathIsStablePrefixOfPath {
  NSArray<NSString*>* paths = @[
    [self bundleAtName:@"Prefix.app"
          plistRelPath:@"Contents/Info.plist"
           execRelPath:@"Contents/MacOS/exe"
            identifier:@"com.northpolesec.santa.test.Prefix"],
    [self bundleExample],
  ];

  for (NSString* path in paths) {
    for (NSNumber* ancestor in @[ @NO, @YES ]) {
      SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
      sut.useAncestorBundle = ancestor.boolValue;

      // Read the path first, then materialize the NSBundle, then read it again.
      NSString* before = [sut bundlePath];
      XCTAssertNotNil([sut bundle], @"%@", path);
      NSString* after = [sut bundlePath];

      XCTAssertEqualObjects(before, after, @"%@ ancestor=%@", path, ancestor);
      XCTAssertTrue([sut.path hasPrefix:before], @"%@ is not a prefix of %@", before, sut.path);
      XCTAssertEqualObjects([sut bundle].bundlePath, before, @"%@ ancestor=%@", path, ancestor);
    }
  }
}

///
///  The prefix relationship holds even when the path given to the class contains a symlink.
///  NSBundle resolves symlinks in the paths it hands back, so deriving bundlePath from an
///  NSBundle would break the relationship that callers depend on.
///
- (void)testBundlePathIsPrefixOfPathThroughSymlink {
  NSString* execPath = [self bundleAtName:@"Symlinked.app"
                             plistRelPath:@"Contents/Info.plist"
                              execRelPath:@"Contents/MacOS/exe"
                               identifier:@"com.northpolesec.santa.test.Symlinked"];

  // <scratch>/link -> <scratch>, so <scratch>/link/Symlinked.app/... names the same file by a
  // path that is not fully resolved.
  NSString* link = [[self scratchDir] stringByAppendingPathComponent:@"link"];
  XCTAssertTrue([[NSFileManager defaultManager] createSymbolicLinkAtPath:link
                                                     withDestinationPath:[self scratchDir]
                                                                   error:NULL]);
  NSString* linkedExecPath = [link
      stringByAppendingPathComponent:[execPath substringFromIndex:[self scratchDir].length + 1]];

  // initWithResolvedPath: takes the path as-is, so self.path keeps the symlink in it.
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithResolvedPath:linkedExecPath error:NULL];
  XCTAssertNotNil(sut);
  XCTAssertEqualObjects(sut.path, linkedExecPath);

  NSString* before = [sut bundlePath];
  XCTAssertNotNil([sut bundle]);
  NSString* after = [sut bundlePath];

  XCTAssertEqualObjects(before, after);
  XCTAssertTrue([sut.path hasPrefix:before], @"%@ is not a prefix of %@", before, sut.path);
  XCTAssertEqualObjects(before, [link stringByAppendingPathComponent:@"Symlinked.app"]);
}

///
///  A deep path with no bundle anywhere in it resolves to nothing.
///
- (void)testDeepNonBundlePath {
  NSString* execPath =
      [[self scratchDir] stringByAppendingPathComponent:@"one/two/three/four/five/six/seven/exe"];
  [self writeExecutableAtPath:execPath];

  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:execPath];
  XCTAssertNil([sut bundle]);
  XCTAssertNil([sut bundlePath]);
  XCTAssertNil([sut bundleIdentifier]);

  sut.useAncestorBundle = YES;
  XCTAssertNil([sut bundle]);
  XCTAssertNil([sut bundlePath]);
}

- (void)testEmbeddedInfoPlist {
  NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:@"32bitplist"
                                                                    ofType:@""];
  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
  XCTAssertEqualObjects([sut infoPlistStringForKey:@"CFBundleShortVersionString"], @"1.0");
  XCTAssertEqualObjects([sut bundleShortVersionString], @"1.0");
  XCTAssertEqualObjects([sut infoPlistStringForKey:@"CFBundleIdentifier"], @"com.google.i386plist");
  XCTAssertEqualObjects([sut bundleIdentifier], @"com.google.i386plist");

  // A key present but of the wrong type reads as absent, not as a coerced/garbage value.
  XCTAssertNil([sut infoPlistObjectForKey:@"CFBundleIdentifier" ofClass:[NSArray class]]);

  // csreq is installed on all machines with Xcode installed. If you're running these tests,
  // it should be available..
  sut = [[SNTFileInfo alloc] initWithPath:@"/usr/bin/csreq"];
  XCTAssertNotNil([sut bundleIdentifier]);
}

// An embedded __info_plist whose top-level object is an array (not a dictionary) must not crash the
// bundle accessors: a crafted binary can put any type there. Before the type guard, this aborted
// with -[__NSArrayI objectForKey:] / objectForKeyedSubscript: unrecognized selector.
- (void)testEmbeddedInfoPlistArrayRootIsIgnored {
  NSString* src = [[NSBundle bundleForClass:[self class]] pathForResource:@"arrayplist" ofType:@""];
  XCTAssertNotNil(src);

  // Copy the fixture out of the test bundle so the embedded-plist path is exercised in isolation.
  // Left in place, it sits inside SNTFileInfoTest.xctest, and once the array root is rejected the
  // accessors fall back to the test bundle's own Info.plist, masking the case under test. A
  // standalone executable on disk (the real crash scenario) has no such containing bundle.
  NSString* dir = [NSTemporaryDirectory()
      stringByAppendingPathComponent:[NSString
                                         stringWithFormat:@"sntfi-%@", [[NSUUID UUID] UUIDString]]];
  NSFileManager* fm = [NSFileManager defaultManager];
  XCTAssertTrue([fm createDirectoryAtPath:dir
              withIntermediateDirectories:YES
                               attributes:nil
                                    error:NULL]);
  NSString* dst = [dir stringByAppendingPathComponent:@"arrayplist"];
  XCTAssertTrue([fm copyItemAtPath:src toPath:dst error:NULL]);

  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:dst];
  XCTAssertNotNil(sut);
  XCTAssertNil([sut bundlePath]);  // not inside any bundle

  // None of these may throw; the array-root embedded plist is unusable, so all report nil.
  XCTAssertNil([sut bundleIdentifier]);
  XCTAssertNil([sut bundleName]);
  XCTAssertNil([sut bundleVersion]);
  XCTAssertNil([sut bundleShortVersionString]);
  XCTAssertNil([sut infoPlistStringForKey:@"CFBundleIdentifier"]);
  XCTAssertNil([sut infoPlistObjectForKey:@"CFBundleIdentifier" ofClass:[NSString class]]);

  [fm removeItemAtPath:dir error:NULL];
}

///  Writes a 64-bit executable whose load commands are two 8-byte filler commands and a
///  __TEXT segment that declares |nsects| sections. It writes |sections| copies of one
///  __info_plist section, each pointing at |root| serialized at file offset 4096. The header
///  declares |ncmds| and |sizeofcmds|. The file is extended to |fileSize| without writing, so a
///  large size stays sparse.
- (NSString*)writeEmbeddedPlistFixtureWithCommands:(uint32_t)ncmds
                                        sizeofcmds:(uint32_t)sizeofcmds
                                            nsects:(uint32_t)nsects
                                          sections:(uint32_t)sections
                                              root:(id)root
                                          fileSize:(uint64_t)fileSize {
  NSData* plist = [NSPropertyListSerialization dataWithPropertyList:root
                                                             format:NSPropertyListXMLFormat_v1_0
                                                            options:0
                                                              error:NULL];
  XCTAssertNotNil(plist);

  struct mach_header_64 mh = {
      .magic = MH_MAGIC_64,
      .cputype = CPU_TYPE_ARM64,
      .cpusubtype = CPU_SUBTYPE_ARM64_ALL,
      .filetype = MH_EXECUTE,
      .ncmds = ncmds,
      .sizeofcmds = sizeofcmds,
  };
  struct load_command filler = {.cmd = LC_SOURCE_VERSION, .cmdsize = sizeof(filler)};
  struct segment_command_64 text = {
      .cmd = LC_SEGMENT_64,
      .cmdsize =
          (uint32_t)(sizeof(struct segment_command_64) + sections * sizeof(struct section_64)),
      .segname = "__TEXT",
      .nsects = nsects,
  };
  struct section_64 info = {
      .sectname = "__info_plist",
      .segname = "__TEXT",
      .size = plist.length,
      .offset = 4096,
  };

  NSMutableData* contents = [NSMutableData dataWithBytes:&mh length:sizeof(mh)];
  [contents appendBytes:&filler length:sizeof(filler)];
  [contents appendBytes:&filler length:sizeof(filler)];
  [contents appendBytes:&text length:sizeof(text)];
  for (uint32_t i = 0; i < sections; ++i) {
    [contents appendBytes:&info length:sizeof(info)];
  }
  contents.length = info.offset;
  [contents appendData:plist];

  NSString* path = [[self scratchDir] stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
  XCTAssertTrue([[NSFileManager defaultManager] createFileAtPath:path
                                                        contents:contents
                                                      attributes:nil]);
  NSFileHandle* handle = [NSFileHandle fileHandleForWritingAtPath:path];
  XCTAssertNotNil(handle);
  [handle truncateFileAtOffset:fileSize];
  [handle closeFile];
  return path;
}

- (void)testEmbeddedPlistScanStaysInsideLoadCommandRegion {
  const uint32_t kCommandsSize = 2 * sizeof(struct load_command) +
                                 sizeof(struct segment_command_64) + sizeof(struct section_64);
  const uint32_t kMaxRegion = 1024 * 1024;
  const uint64_t kSmallFile = 8192;
  const uint64_t kLargeFile = 2 * kMaxRegion + kSmallFile;
  const uint32_t kManySections = 32;
  const uint32_t kManySectionsSize =
      kCommandsSize + (kManySections - 1) * sizeof(struct section_64);
  NSDictionary* dict = @{@"CFBundleIdentifier" : @"com.northpolesec.santa.Embedded"};
  NSArray* array = @[ @"com.northpolesec.santa.Embedded" ];

  struct {
    NSString* name;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t nsects;
    uint32_t sections;
    id root;
    uint64_t fileSize;
    BOOL found;
  } cases[] = {
      {@"valid", 3, kCommandsSize, 1, 1, dict, kSmallFile, YES},
      {@"region at the size limit", 3, kMaxRegion, 1, 1, dict, kLargeFile, YES},
      {@"region over the size limit", 3, kMaxRegion + 8, 1, 1, dict, kLargeFile, NO},
      {@"command count past the region", UINT32_MAX, 2 * sizeof(struct load_command), 1, 1, dict,
       kSmallFile, NO},
      {@"command size past the region", 3, kCommandsSize - 1, 1, 1, dict, kSmallFile, NO},
      {@"section count past the segment", 3, kCommandsSize, UINT32_MAX, 1, dict, kSmallFile, NO},
      {@"many plist sections with an array root", 3, kManySectionsSize, kManySections,
       kManySections, array, kSmallFile, NO},
  };

  for (const auto& c : cases) {
    NSString* path = [self writeEmbeddedPlistFixtureWithCommands:c.ncmds
                                                      sizeofcmds:c.sizeofcmds
                                                          nsects:c.nsects
                                                        sections:c.sections
                                                            root:c.root
                                                        fileSize:c.fileSize];
    SNTFileInfoReadRecorder* sut = [[SNTFileInfoReadRecorder alloc] initWithPath:path];
    XCTAssertTrue(sut.isExecutable, @"%@", c.name);

    sut.readCount = 0;
    NSDictionary* plist = [sut embeddedPlist];
    if (c.found) {
      XCTAssertEqualObjects(plist[@"CFBundleIdentifier"], @"com.northpolesec.santa.Embedded", @"%@",
                            c.name);
    } else {
      XCTAssertNil(plist, @"%@", c.name);
    }
    // One read of the load-command region, then one read of the plist.
    XCTAssertLessThanOrEqual(sut.readCount, 2u, @"%@: reads of the load commands", c.name);
  }
}

- (void)testBundleCategoryIgnoresEmbeddedInfoPlist {
  NSString* bundlePath = [[self scratchDir] stringByAppendingPathComponent:@"Category.app"];
  NSString* plistPath = [bundlePath stringByAppendingPathComponent:@"Contents/Info.plist"];
  NSString* execPath = [bundlePath stringByAppendingPathComponent:@"Contents/MacOS/exe"];
  [self writeInfoPlistAtPath:plistPath identifier:@"com.northpolesec.santa.Category"];
  NSMutableDictionary* plist = [NSMutableDictionary dictionaryWithContentsOfFile:plistPath];
  plist[@"LSApplicationCategoryType"] = @"public.app-category.utilities";
  XCTAssertTrue([plist writeToFile:plistPath atomically:YES]);

  NSFileManager* fm = [NSFileManager defaultManager];
  XCTAssertTrue([fm createDirectoryAtPath:[execPath stringByDeletingLastPathComponent]
              withIntermediateDirectories:YES
                               attributes:nil
                                    error:NULL]);
  NSString* embedded = [[NSBundle bundleForClass:[self class]] pathForResource:@"32bitplist"
                                                                        ofType:@""];
  XCTAssertTrue([fm copyItemAtPath:embedded toPath:execPath error:NULL]);

  SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:execPath];
  // The embedded plist wins for infoPlist, but does not describe the bundle.
  XCTAssertEqualObjects([sut infoPlistStringForKey:@"CFBundleIdentifier"], @"com.google.i386plist");
  XCTAssertEqualObjects([sut bundleCategory], @"public.app-category.utilities");
}

- (void)testCodesignStatus {
  {
    NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:@"cal-yikes-universal"
                                                                      ofType:@""];
    SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
    XCTAssertNotNil(sut);
    XCTAssertEqualObjects([sut codesignStatus],
                          @"Yes, but signing is not consistent for all architectures");
  }

  {
    NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:@"32bitplist"
                                                                      ofType:@""];
    SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
    XCTAssertNotNil(sut);
    XCTAssertEqualObjects([sut codesignStatus], @"No");
  }

  {
    NSString* path =
        [[NSBundle bundleForClass:[self class]] pathForResource:@"yikes-universal_adhoc"
                                                         ofType:@""];
    SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
    XCTAssertNotNil(sut);
    XCTAssertEqualObjects([sut codesignStatus], @"Yes, but ad-hoc");
  }

  {
    NSString* path = @"/sbin/launchd";
    SNTFileInfo* sut = [[SNTFileInfo alloc] initWithPath:path];
    XCTAssertNotNil(sut);
    XCTAssertEqualObjects([sut codesignStatus], @"Yes, platform binary");
  }
}

#pragma mark Identity verification

- (NSString*)writeScratchFileNamed:(NSString*)name bytes:(size_t)bytes {
  NSString* path = [[self scratchDir] stringByAppendingPathComponent:name];
  NSMutableData* data = [NSMutableData dataWithLength:bytes];
  memset(data.mutableBytes, 'A', bytes);
  XCTAssertTrue([data writeToFile:path atomically:YES]);
  return path;
}

- (void)testIdentityVerifiedWhenStatMatches {
  NSString* path = [self writeScratchFileNamed:@"match" bytes:4096];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);

  es_file_t file = MakeESFile(path, &sb);
  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:&err];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityVerified);
  XCTAssertEqual(fi.fileSize, 4096);
}

- (void)testIdentityMismatchOnInode {
  NSString* path = [self writeScratchFileNamed:@"inode" bytes:4096];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  sb.st_ino += 1;

  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityMismatch);
}

- (void)testIdentityMismatchOnDevice {
  NSString* path = [self writeScratchFileNamed:@"dev" bytes:4096];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  sb.st_dev += 1;

  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityMismatch);
}

- (void)testIdentityMismatchOnSize {
  NSString* path = [self writeScratchFileNamed:@"size" bytes:4096];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  sb.st_size += 1;

  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityMismatch);
}

- (void)testModificationTimeIsNotCompared {
  // Deliberate: mtime is caller-settable, so it is not part of the comparison.
  NSString* path = [self writeScratchFileNamed:@"mtime" bytes:4096];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  sb.st_mtimespec.tv_sec -= 3600;
  sb.st_mtimespec.tv_nsec = 12345;

  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityVerified);
}

///
///  The two tests below fail against the pre-change implementation. They pin
///  that content-derived values are read through the descriptor rather than
///  from caller-supplied metadata.
///
- (void)testHashIsCorrectWhenSuppliedSizeIsTooSmall {
  NSString* path = [self writeScratchFileNamed:@"toosmall" bytes:8192];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  NSString* expected = [[SNTFileInfo alloc] initWithPath:path].SHA256;
  XCTAssertNotNil(expected);
  sb.st_size = 4096;

  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityMismatch);
  XCTAssertEqual(fi.fileSize, 8192);
  XCTAssertEqualObjects(fi.SHA256, expected);
}

- (void)testHashIsCorrectWhenSuppliedSizeIsTooLarge {
  NSString* path = [self writeScratchFileNamed:@"toolarge" bytes:4096];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  NSString* expected = [[SNTFileInfo alloc] initWithPath:path].SHA256;
  XCTAssertNotNil(expected);
  sb.st_size = 1 << 20;

  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityMismatch);
  XCTAssertEqual(fi.fileSize, 4096);
  XCTAssertNotNil(fi.SHA256);
  XCTAssertEqualObjects(fi.SHA256, expected);
}

- (void)testZeroLengthFileStillReportsMismatchThroughTheError {
  // A mismatch that also hits a nil-returning condition must not look like an
  // ordinary read failure to the caller.
  NSString* path = [self writeScratchFileNamed:@"empty" bytes:0];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  sb.st_ino += 1;
  sb.st_size = 4096;

  es_file_t file = MakeESFile(path, &sb);
  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:&err];

  XCTAssertNil(fi);
  XCTAssertEqual(err.code, SNTErrorCodeIdentityMismatch);
}

- (void)testZeroLengthFileWithoutMismatchReturnsNilWithoutIdentityError {
  NSString* path = [self writeScratchFileNamed:@"empty-ok" bytes:0];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);

  es_file_t file = MakeESFile(path, &sb);
  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:&err];

  XCTAssertNil(fi);
  // Not XCTAssertNotEqual against the mismatch code: this path returns nil
  // without populating the error at all, so `err` is nil and `err.code` is 0,
  // which no comparison against a nonzero code can ever fail.
  XCTAssertNil(err);
}

- (void)testResolvedPathInitializerReportsVerified {
  NSString* path = [self writeScratchFileNamed:@"selfstat" bytes:2048];
  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithResolvedPath:path error:&err];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityVerified);
  XCTAssertEqual(fi.fileSize, 2048);
}

// devfs synthesizes st_dev for an fdesc node, so a stat taken from a /dev/fd/N
// path disagrees with the file it opens on that field alone and the comparison
// cannot succeed. Callers that hold the descriptor supply its stat instead.
// Both halves are asserted here so that if devfs ever reports the real device,
// the first assertion identifies the cause rather than the second silently
// going vacuous.
- (void)testFileDescriptorPathNeedsTheDescriptorsOwnStat {
  NSString* path = [self writeScratchFileNamed:@"fdpath" bytes:2048];
  int fd = open(path.UTF8String, O_RDONLY | O_CLOEXEC);
  XCTAssertGreaterThanOrEqual(fd, 0);

  struct stat fdStat;
  XCTAssertEqual(fstat(fd, &fdStat), 0);

  NSString* fdPath = [NSString stringWithFormat:@"/dev/fd/%d", fd];

  // Precondition for everything below: devfs reports a device that is not the
  // one the descriptor is on, while passing the inode and size through.
  struct stat pathStat;
  XCTAssertEqual(lstat(fdPath.UTF8String, &pathStat), 0);
  XCTAssertNotEqual(pathStat.st_dev, fdStat.st_dev);
  XCTAssertEqual(pathStat.st_ino, fdStat.st_ino);
  XCTAssertEqual(pathStat.st_size, fdStat.st_size);

  // Taking the stat from the path cannot confirm the identity.
  SNTFileInfo* viaPath = [[SNTFileInfo alloc] initWithResolvedPath:fdPath error:NULL];
  XCTAssertNotNil(viaPath);
  XCTAssertEqual(viaPath.identityVerification, SNTFileInfoIdentityMismatch);

  // Supplying the descriptor's own stat does, and yields a usable vnode.
  NSError* err;
  SNTFileInfo* viaFd = [[SNTFileInfo alloc] initWithResolvedPath:fdPath stat:&fdStat error:&err];
  XCTAssertNotNil(viaFd);
  XCTAssertNil(err);
  XCTAssertEqual(viaFd.identityVerification, SNTFileInfoIdentityVerified);
  XCTAssertEqual(viaFd.fileSize, 2048);
  XCTAssertEqual(viaFd.vnode.fsid, (uint64_t)fdStat.st_dev);
  XCTAssertEqual(viaFd.vnode.fileid, (uint64_t)fdStat.st_ino);

  // Content read through fdPath is the pinned file's.
  SNTFileInfo* viaRealPath = [[SNTFileInfo alloc] initWithResolvedPath:path error:NULL];
  XCTAssertEqualObjects(viaFd.SHA256, viaRealPath.SHA256);

  close(fd);
}

- (void)testDirectoryIsRejected {
  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithResolvedPath:[self scratchDir] error:&err];

  XCTAssertNil(fi);
  XCTAssertEqual(err.code, SNTErrorCodeNonRegularFile);
}

- (void)testSymlinkIsStillRejected {
  // Contract guard. -initWithResolvedPath:error: keeps its lstat, so a symlink
  // is rejected before the file is opened. The assertions below are that
  // rejection, so if this starts failing, the sibling initializer was
  // restructured.
  NSString* target = [self writeScratchFileNamed:@"symlink-target" bytes:1024];
  NSString* link = [[self scratchDir] stringByAppendingPathComponent:@"link"];
  XCTAssertTrue([[NSFileManager defaultManager] createSymbolicLinkAtPath:link
                                                     withDestinationPath:target
                                                                   error:NULL]);
  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithResolvedPath:link error:&err];

  XCTAssertNil(fi);
  XCTAssertEqual(err.code, SNTErrorCodeNonRegularFile);
}

// The gate before the open reads the caller's stat, so a path that no longer
// matches it is opened anyway; only the re-check after the open can reject it.
//
// A directory rather than a FIFO, deliberately: a FIFO's zero size reaches the
// same error through the zero-size path, so that test would still pass with the
// re-check deleted.
- (void)testNonRegularFileBehindARegularFileStatIsRejectedAfterTheOpen {
  NSString* path = [[self scratchDir] stringByAppendingPathComponent:@"dir"];
  XCTAssertTrue([[NSFileManager defaultManager] createDirectoryAtPath:path
                                          withIntermediateDirectories:NO
                                                           attributes:nil
                                                                error:NULL]);

  struct stat actual;
  XCTAssertEqual(lstat(path.UTF8String, &actual), 0);

  struct stat supplied = actual;
  supplied.st_mode = (actual.st_mode & ~S_IFMT) | S_IFREG;
  // Must differ, or the identity comparison passes.
  supplied.st_size = actual.st_size + 4096;

  // Preconditions: really a directory, the supplied stat really claims regular,
  // and a nonzero size so the rejection cannot come from the zero-size path.
  XCTAssertEqual((mode_t)(S_IFMT & actual.st_mode), (mode_t)S_IFDIR);
  XCTAssertEqual((mode_t)(S_IFMT & supplied.st_mode), (mode_t)S_IFREG);
  XCTAssertNotEqual(actual.st_size, 0);

  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithResolvedPath:path stat:&supplied error:&err];

  XCTAssertNil(fi);
  XCTAssertEqual(err.code, SNTErrorCodeIdentityMismatch);
}

// Covers O_NONBLOCK on that open. Nothing opens the write end, so without the
// flag this hangs rather than fails -- a timed-out target is the only signal.
//
// A FIFO's zero size means the rejection could come from either branch, so this
// asserts only that the outcome is sane. The test above covers the branch.
- (void)testNonRegularFileBehindARegularFileStatDoesNotBlockTheOpen {
  NSString* path = [[self scratchDir] stringByAppendingPathComponent:@"fifo"];
  XCTAssertEqual(mkfifo(path.UTF8String, 0644), 0);

  struct stat actual;
  XCTAssertEqual(lstat(path.UTF8String, &actual), 0);

  struct stat supplied = actual;
  supplied.st_mode = (actual.st_mode & ~S_IFMT) | S_IFREG;
  supplied.st_size = 4096;

  // Preconditions: really a FIFO, the supplied stat really claims regular.
  XCTAssertEqual((mode_t)(S_IFMT & actual.st_mode), (mode_t)S_IFIFO);
  XCTAssertEqual((mode_t)(S_IFMT & supplied.st_mode), (mode_t)S_IFREG);

  NSError* err;
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithResolvedPath:path stat:&supplied error:&err];

  XCTAssertNil(fi);
  XCTAssertEqual(err.code, SNTErrorCodeIdentityMismatch);
}

- (void)testSystemBinaryTakesTheTrustedPath {
  // Precondition: /bin/ls is SIP-protected.
  struct stat sb;
  XCTAssertEqual(stat("/bin/ls", &sb), 0);
  XCTAssertNotEqual(sb.st_flags & SF_RESTRICTED, 0u, @"/bin/ls is expected to be SIP-protected");

  NSString* path = @"/bin/ls";
  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityTrustedUnverified);
}

- (void)testTrustedPathRequiresTheBootVolumeGroup {
#ifndef DEBUG
  XCTSkip(@"the boot volume group overrides are DEBUG-only and are not built with -c opt");
#else
  struct stat sb;
  XCTAssertEqual(stat("/bin/ls", &sb), 0);
  // Verified is also what a file that never qualified reports, so without this
  // the test would pass without exercising the device conjunct.
  XCTAssertNotEqual(sb.st_flags & SF_RESTRICTED, 0u, @"/bin/ls is expected to be SIP-protected");
  SetBootVolumeGroupDevForTesting(std::make_optional<dev_t>(sb.st_dev + 1));

  NSString* path = @"/bin/ls";
  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityVerified);

  SetBootVolumeGroupDevForTesting(std::nullopt);
#endif
}

- (void)testTrustedPathDisabledWhenBootVolumeUnknown {
#ifndef DEBUG
  XCTSkip(@"the boot volume group overrides are DEBUG-only and are not built with -c opt");
#else
  // An undetermined boot device must fail toward performing the comparison.
  struct stat sb;
  XCTAssertEqual(stat("/bin/ls", &sb), 0);
  // As above: must qualify on every other count, or the assertion below holds
  // for an unrelated reason.
  XCTAssertNotEqual(sb.st_flags & SF_RESTRICTED, 0u, @"/bin/ls is expected to be SIP-protected");
  SetBootVolumeGroupDevUnavailableForTesting(true);

  NSString* path = @"/bin/ls";
  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityVerified);

  SetBootVolumeGroupDevUnavailableForTesting(false);
#endif
}

- (void)testUnprotectedFileDoesNotTakeTheTrustedPath {
  NSString* path = [self writeScratchFileNamed:@"unprotected" bytes:1024];
  struct stat sb;
  XCTAssertEqual(stat(path.UTF8String, &sb), 0);
  XCTAssertEqual(sb.st_flags & SF_RESTRICTED, 0u);

  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityVerified);
}

- (void)testTrustedPathKeepsTheSuppliedSize {
  // The fast path performs no fstat, so the supplied size is used as-is.
  struct stat sb;
  XCTAssertEqual(stat("/bin/ls", &sb), 0);
  XCTAssertNotEqual(sb.st_flags & SF_RESTRICTED, 0u);
  off_t realSize = sb.st_size;
  sb.st_size = realSize + 4096;

  NSString* path = @"/bin/ls";
  es_file_t file = MakeESFile(path, &sb);
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithEndpointSecurityFile:&file error:NULL];

  XCTAssertNotNil(fi);
  XCTAssertEqual(fi.identityVerification, SNTFileInfoIdentityTrustedUnverified);
  XCTAssertEqual(fi.fileSize, (NSUInteger)(realSize + 4096));
}

@end
