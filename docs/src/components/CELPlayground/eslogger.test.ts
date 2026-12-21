import { describe, it, expect } from "vitest";
import { parse as parseYAML } from "yaml";
import { convertEsloggerEvent } from "./eslogger";

function toObject(yaml: string): Record<string, any> {
  return parseYAML(yaml);
}

const MINIMAL_EXEC_EVENT = JSON.stringify({
  event: {
    exec: {
      args: ["/usr/bin/ls", "-la"],
      env: ["HOME=/Users/test", "PATH=/usr/bin"],
      target: { audit_token: { euid: 501 } },
      cwd: { path: "/Users/test" },
    },
  },
});

describe("convertEsloggerEvent", () => {
  it("extracts args from an exec event", () => {
    const result = toObject(convertEsloggerEvent(MINIMAL_EXEC_EVENT));
    expect(result.args).toEqual(["/usr/bin/ls", "-la"]);
  });

  it("converts env array to a map", () => {
    const result = toObject(convertEsloggerEvent(MINIMAL_EXEC_EVENT));
    expect(result.envs).toEqual({ HOME: "/Users/test", PATH: "/usr/bin" });
  });

  it("extracts euid from audit token", () => {
    const result = toObject(convertEsloggerEvent(MINIMAL_EXEC_EVENT));
    expect(result.euid).toBe(501);
  });

  it("extracts cwd path", () => {
    const result = toObject(convertEsloggerEvent(MINIMAL_EXEC_EVENT));
    expect(result.cwd).toBe("/Users/test");
  });

  it("always includes a target map with signing times", () => {
    const result = toObject(convertEsloggerEvent(MINIMAL_EXEC_EVENT));
    expect(result.target).toEqual({
      signing_time: "2025-06-01T00:00:00Z",
      secure_signing_time: "2025-06-01T00:00:00Z",
    });
  });

  it("always includes fake ancestors", () => {
    const result = toObject(convertEsloggerEvent(MINIMAL_EXEC_EVENT));
    expect(result.ancestors).toEqual([
      {
        signing_id: "platform:com.apple.Terminal",
        team_id: "",
        path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
        cdhash: "",
      },
    ]);
  });

  it("extracts fds and maps PROX_FDTYPE to CEL FD_TYPE", () => {
    const event = JSON.stringify({
      event: {
        exec: {
          args: ["/usr/bin/ls"],
          fds: [
            { fd: 0, fdtype: 1 },  // PROX_FDTYPE_VNODE
            { fd: 1, fdtype: 6 },  // PROX_FDTYPE_PIPE
            { fd: 3, fdtype: 2 },  // PROX_FDTYPE_SOCKET
          ],
        },
      },
    });
    const result = toObject(convertEsloggerEvent(event));
    expect(result.fds).toEqual([
      { fd: 0, type: 2 },  // FD_TYPE_VNODE
      { fd: 1, type: 7 },  // FD_TYPE_PIPE
      { fd: 3, type: 3 },  // FD_TYPE_SOCKET
    ]);
  });

  it("maps unknown fdtype to FD_TYPE_UNKNOWN (0)", () => {
    const event = JSON.stringify({
      event: {
        exec: {
          fds: [{ fd: 0, fdtype: 99 }],
        },
      },
    });
    const result = toObject(convertEsloggerEvent(event));
    expect(result.fds).toEqual([{ fd: 0, type: 0 }]);
  });

  it("handles env values containing '='", () => {
    const event = JSON.stringify({
      event: {
        exec: {
          env: ["OPTS=--foo=bar"],
        },
      },
    });
    const result = toObject(convertEsloggerEvent(event));
    expect(result.envs).toEqual({ OPTS: "--foo=bar" });
  });

  it("handles duplicate and bare env names the same way as Santa", () => {
    const missing = "SANTA_ENV_VAL_MISSING_PLACEHOLDER";
    const cases: [string[], Record<string, string>][] = [
      [["X=a", "X=b"], { X: "a" }],
      [["X=a", "X"], { X: "a" }],
      [["X", "X=a"], { X: "a" }],
      [["X"], { X: missing }],
      [["X=", "X=a"], { X: "" }],
      [["DYLD_X=a", "Y=1", "DYLD_X=b", "DYLD_X=c"], { DYLD_X: "a:b:c", Y: "1" }],
      [["DYLD_X=a", "DYLD_X"], { DYLD_X: "a" }],
      [["DYLD_X=a", "DYLD_X="], { DYLD_X: "a:" }],
      [["DYLDX=a", "DYLDX=b"], { DYLDX: "a" }],
      [["dyld_x=a", "dyld_x=b"], { dyld_x: "a" }],
    ];
    for (const [env, want] of cases) {
      const event = JSON.stringify({ event: { exec: { env } } });
      const result = toObject(convertEsloggerEvent(event));
      expect(result.envs, JSON.stringify(env)).toEqual(want);
    }
  });

  it("builds env_values the same way as Santa", () => {
    const cases: [string[], Record<string, string[]>][] = [
      [[], {}],
      [["X=a", "Y=b=c", "Z="], { X: ["a"], Y: ["b=c"], Z: [""] }],
      [["X=a", "X=b"], { X: ["a", "b"] }],
      [["X=a", "X", "X=b"], { X: ["a", "b"] }],
      [["X"], { X: [] }],
      [["X=", "X=a"], { X: ["", "a"] }],
      [["DYLD_X=a", "Y=1", "DYLD_X=b"], { DYLD_X: ["a", "b"], Y: ["1"] }],
      [["X", "X=a"], { X: ["a"] }],
      [["=foo"], { "": ["foo"] }],
      [[""], { "": [] }],
      [["=a", "=b"], { "": ["a", "b"] }],
    ];
    for (const [env, want] of cases) {
      const event = JSON.stringify({ event: { exec: { env } } });
      const result = toObject(convertEsloggerEvent(event));
      expect(result.env_values, JSON.stringify(env)).toEqual(want);
    }
  });

  it("handles missing optional fields", () => {
    const event = JSON.stringify({ event: { exec: {} } });
    const result = toObject(convertEsloggerEvent(event));
    expect(result.target).toEqual({
      signing_time: "2025-06-01T00:00:00Z",
      secure_signing_time: "2025-06-01T00:00:00Z",
    });
    expect(result.args).toBeUndefined();
    expect(result.envs).toBeUndefined();
    expect(result.env_values).toBeUndefined();
    expect(result.euid).toBeUndefined();
    expect(result.cwd).toBeUndefined();
  });

  it("picks the first exec event from newline-delimited JSON", () => {
    const line1 = JSON.stringify({
      event: { exec: { args: ["/bin/first"], cwd: { path: "/first" } } },
    });
    const line2 = JSON.stringify({
      event: { exec: { args: ["/bin/second"], cwd: { path: "/second" } } },
    });
    const result = toObject(convertEsloggerEvent(line1 + "\n" + line2));
    expect(result.args).toEqual(["/bin/first"]);
    expect(result.cwd).toBe("/first");
  });

  it("skips non-exec events in newline-delimited input", () => {
    const nonExec = JSON.stringify({ event: { open: {} } });
    const exec = JSON.stringify({
      event: { exec: { args: ["/bin/ls"] } },
    });
    const result = toObject(convertEsloggerEvent(nonExec + "\n" + exec));
    expect(result.args).toEqual(["/bin/ls"]);
  });

  it("throws for input with no exec event", () => {
    expect(() => convertEsloggerEvent("{}")).toThrow(
      "No exec event found in eslogger output",
    );
  });

  it("throws for invalid JSON", () => {
    expect(() => convertEsloggerEvent("not json at all")).toThrow();
  });

  it("returns valid YAML that can be round-tripped", () => {
    const yaml = convertEsloggerEvent(MINIMAL_EXEC_EVENT);
    const parsed = parseYAML(yaml);
    expect(typeof parsed).toBe("object");
    expect(parsed).not.toBeNull();
  });
});
