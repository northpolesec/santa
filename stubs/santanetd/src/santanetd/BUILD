load("@rules_cc//cc:defs.bzl", "objc_library")

package(default_visibility = ["//visibility:public"])

licenses(["notice"])

objc_library(
    name = "SNDFilterConfigurationHelper",
    srcs = ["SNDFilterConfigurationHelper.mm"],
    hdrs = ["SNDFilterConfigurationHelper.h"],
)

objc_library(
    name = "SNDFlowInfo",
    srcs = ["SNDFlowInfo.mm"],
    hdrs = ["SNDFlowInfo.h"],
)

objc_library(
    name = "SNDProcessInfo",
    srcs = ["SNDProcessInfo.mm"],
    hdrs = ["SNDProcessInfo.h"],
)

objc_library(
    name = "SNDNetworkFlowDecision",
    srcs = ["SNDNetworkFlowDecision.mm"],
    hdrs = ["SNDNetworkFlowDecision.h"],
)

objc_library(
    name = "NetworkFlowsSerializer",
    srcs = ["NetworkFlowsSerializer.mm"],
    hdrs = ["NetworkFlowsSerializer.h"],
    deps = [
        "@protobuf",
        "@santa//Source/common:SNTCachedDecision",
    ],
)

objc_library(
    name = "SNDProcessFlows",
    srcs = ["SNDProcessFlows.mm"],
    hdrs = ["SNDProcessFlows.h"],
    deps = [
        ":SNDFlowInfo",
        ":SNDProcessInfo",
    ],
)

# The real module's tests are part of //:unit_tests. A test_suite with no
# tests listed collects every test in its package, and this package has none.
test_suite(name = "unit_tests")
