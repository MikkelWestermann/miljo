import { describe, expect, test } from "bun:test";
import { parseArgs } from "../src/cli";
import { open, seal } from "../src/crypto";
import { parseDotenv, serializeDotenv } from "../src/dotenv";
import { signV4 } from "../src/providers/sigv4";
import { mergeEnv } from "../src/run";

describe("dotenv", () => {
  test("parses common syntax", () => {
    const parsed = parseDotenv(
      [
        "# comment",
        "A=1",
        "export B=two words # trailing comment",
        "C='single # not a comment'",
        'D="line1\\nline2 \\"quoted\\""',
        "E=",
        'F="multi',
        'line"',
        "G=`back`",
        "  H = spaced  ",
        "URL=postgres://u:p@host:5432/db?ssl=true",
      ].join("\r\n"),
    );
    expect(parsed).toEqual({
      A: "1",
      B: "two words",
      C: "single # not a comment",
      D: 'line1\nline2 "quoted"',
      E: "",
      F: "multi\nline",
      G: "back",
      H: "spaced",
      URL: "postgres://u:p@host:5432/db?ssl=true",
    });
  });

  test("serialize round-trips", () => {
    const values = { A: 'quote " and \\ backslash', B: "multi\nline", C: "plain" };
    expect(parseDotenv(serializeDotenv(values))).toEqual(values);
  });
});

describe("crypto", () => {
  const key = Buffer.alloc(32, 7);
  test("round-trips and authenticates associated data", () => {
    const blob = seal(key, "hello", "aad");
    expect(open(key, blob, "aad").toString()).toBe("hello");
    expect(() => open(key, blob, "other")).toThrow();
    blob[15]! ^= 1;
    expect(() => open(key, blob, "aad")).toThrow();
  });
  test("uses a fresh nonce per value", () => {
    expect(seal(key, "x", "a").equals(seal(key, "x", "a"))).toBe(false);
  });
});

describe("sigv4", () => {
  // AWS SigV4 test suite: "get-vanilla"
  test("matches the reference signature", () => {
    const headers = signV4({
      method: "GET",
      url: new URL("https://example.amazonaws.com/"),
      headers: {},
      body: "",
      service: "service",
      region: "us-east-1",
      credentials: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" },
      now: new Date("2015-08-30T12:36:00Z"),
    });
    expect(headers.authorization).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
    );
  });
});

describe("parseArgs", () => {
  test("anything that isn't a subcommand is run", () => {
    expect(parseArgs(["next", "dev", "--turbo", "-e", "x"])).toMatchObject({
      command: "run",
      passthrough: ["next", "dev", "--turbo", "-e", "x"],
    });
  });
  test("options before the command belong to mlj", () => {
    expect(parseArgs(["-e", "staging", "--override", "vite"])).toMatchObject({
      command: "run",
      flags: { env: "staging", override: true },
      passthrough: ["vite"],
    });
    expect(parseArgs(["--env=prod", "--", "ls", "-la"])).toMatchObject({
      command: "run",
      flags: { env: "prod" },
      passthrough: ["ls", "-la"],
    });
  });
  test("explicit run and subcommands", () => {
    expect(parseArgs(["run", "-q", "--", "set", "x"])).toMatchObject({ command: "run", flags: { quiet: true }, passthrough: ["set", "x"] });
    expect(parseArgs(["set", "A", "-e", "prod", "B=1"])).toMatchObject({
      command: "set",
      flags: { env: "prod" },
      positionals: ["A", "B=1"],
    });
    expect(parseArgs([])).toMatchObject({ command: "help" });
    expect(() => parseArgs(["--nope", "next"])).toThrow("unknown option --nope");
  });
});

describe("mergeEnv", () => {
  test("existing variables win unless override", () => {
    expect(mergeEnv({ A: "shell" }, { A: "file", B: "file" }, false)).toEqual({
      env: { A: "shell", B: "file" },
      injected: 1,
      kept: 1,
    });
    expect(mergeEnv({ A: "shell" }, { A: "file" }, true).env.A).toBe("file");
  });
});
