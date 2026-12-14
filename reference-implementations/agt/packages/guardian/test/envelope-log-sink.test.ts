import { describe, expect, it } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmdirSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createEnvelopeLogSink,
  extractRpcId,
  NULL_ENVELOPE_LOG_SINK,
  type EnvelopeLogEntry,
} from "../src/envelope-log-sink.ts";

/** A temp directory per test. Cleanup is deliberately non-recursive --
 * unlink the one file we created, then rmdir -- so a stray file makes the
 * test fail loudly instead of being silently blown away. */
function withTempDir(run: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "acs-envelope-log-"));
  try {
    run(dir);
  } finally {
    try {
      unlinkSync(join(dir, "envelopes.jsonl"));
    } catch {
      // the test may not have produced a log at all -- that is the point of some of them
    }
    rmdirSync(dir);
  }
}

function readEntries(path: string): EnvelopeLogEntry[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => JSON.parse(line) as EnvelopeLogEntry);
}

const REQUEST = { jsonrpc: "2.0", method: "steps/toolCallRequest", id: 7, params: { acs_version: "0.1.0" } };
const RESPONSE = { jsonrpc: "2.0", id: 7, result: { decision: "deny" } };

describe("createEnvelopeLogSink -- the envelope log's JSONL format", () => {
  it("writes one line per call, with a monotonic seq starting at 1", () => {
    withTempDir((dir) => {
      const path = join(dir, "envelopes.jsonl");
      const sink = createEnvelopeLogSink({ path });

      sink.write("request", REQUEST, "steps/toolCallRequest");
      sink.write("response", RESPONSE, "steps/toolCallRequest");

      const entries = readEntries(path);
      expect(entries.map((e) => e.seq)).toEqual([1, 2]);
      expect(entries.map((e) => e.direction)).toEqual(["request", "response"]);
    });
  });

  // Checks that the JSON value reaches the envelope log unmodified --
  // nothing stripped, nothing reordered. This is not byte identity with the
  // wire: the sink is handed the already-parsed result of `await
  // req.json()`.
  it("records the envelope unmodified -- no reformatting or stripping", () => {
    withTempDir((dir) => {
      const path = join(dir, "envelopes.jsonl");
      createEnvelopeLogSink({ path }).write("request", REQUEST, "steps/toolCallRequest");

      expect(readEntries(path)[0]?.envelope).toEqual(REQUEST);
    });
  });

  it("carries rpc_id from both directions, so the Inspector can pair them", () => {
    withTempDir((dir) => {
      const path = join(dir, "envelopes.jsonl");
      const sink = createEnvelopeLogSink({ path });

      sink.write("request", REQUEST, "steps/toolCallRequest");
      sink.write("response", RESPONSE, "steps/toolCallRequest");

      expect(readEntries(path).map((e) => e.rpc_id)).toEqual([7, 7]);
    });
  });

  it("stamps recorded_at from the injected clock", () => {
    withTempDir((dir) => {
      const path = join(dir, "envelopes.jsonl");
      const sink = createEnvelopeLogSink({ path, now: () => new Date("2026-08-09T12:04:31.221Z") });

      sink.write("request", REQUEST, "steps/toolCallRequest");

      expect(readEntries(path)[0]?.recorded_at).toBe("2026-08-09T12:04:31.221Z");
    });
  });

  it("records method as null when the caller cannot determine one", () => {
    withTempDir((dir) => {
      const path = join(dir, "envelopes.jsonl");
      createEnvelopeLogSink({ path }).write("response", { jsonrpc: "2.0", id: null, error: { code: -32700 } }, null);

      const entry = readEntries(path)[0];
      expect(entry?.method).toBeNull();
      expect(entry?.rpc_id).toBeNull();
    });
  });

  // The whole reason the sink is a module rather than three inline
  // appendFileSync calls.
  it("never throws when the log path is unwritable, reports once, and goes quiet", () => {
    withTempDir((dir) => {
      const blocker = join(dir, "envelopes.jsonl");
      writeFileSync(blocker, "");
      // A path *through* a regular file: mkdirSync and appendFileSync both
      // fail with ENOTDIR, deterministically, on every platform.
      const path = join(blocker, "nested", "envelopes.jsonl");
      const errors: unknown[] = [];
      const sink = createEnvelopeLogSink({ path, onError: (error) => errors.push(error) });

      expect(() => sink.write("request", REQUEST, "steps/toolCallRequest")).not.toThrow();
      expect(() => sink.write("response", RESPONSE, "steps/toolCallRequest")).not.toThrow();
      expect(errors.length).toBe(1);
    });
  });

  it("never throws on an envelope JSON.stringify cannot serialize", () => {
    withTempDir((dir) => {
      const path = join(dir, "envelopes.jsonl");
      const errors: unknown[] = [];
      const sink = createEnvelopeLogSink({ path, onError: (error) => errors.push(error) });
      const circular: Record<string, unknown> = { id: 1 };
      circular.self = circular;

      expect(() => sink.write("request", circular, "steps/toolCallRequest")).not.toThrow();
      expect(errors.length).toBe(1);
    });
  });

  it("never throws when onError itself throws at construction time", () => {
    withTempDir((dir) => {
      const blocker = join(dir, "envelopes.jsonl");
      writeFileSync(blocker, "");
      const path = join(blocker, "nested", "envelopes.jsonl");

      expect(() => {
        createEnvelopeLogSink({
          path,
          onError: () => {
            throw new Error("onError threw");
          },
        });
      }).not.toThrow();
    });
  });

  it("never throws when onError itself throws at write time, and disables the sink", () => {
    withTempDir((dir) => {
      const path = join(dir, "envelopes.jsonl");
      const blocker = join(dir, "envelopes.jsonl");
      writeFileSync(blocker, "");

      const sink = createEnvelopeLogSink({
        path: join(blocker, "nested", "envelopes.jsonl"),
        onError: () => {
          throw new Error("onError threw");
        },
      });

      expect(() => sink.write("request", REQUEST, "steps/toolCallRequest")).not.toThrow();
      // The sink should be disabled, so the second write is a silent no-op
      expect(() => sink.write("response", RESPONSE, "steps/toolCallRequest")).not.toThrow();
    });
  });

  it("NULL_ENVELOPE_LOG_SINK writes nothing and never throws", () => {
    expect(() => NULL_ENVELOPE_LOG_SINK.write("request", REQUEST, "steps/toolCallRequest")).not.toThrow();
    expect(NULL_ENVELOPE_LOG_SINK.path).toBeNull();
  });

  it.skipIf(process.platform === "win32")("creates the file 0600 and its directory 0700 (#71)", () => {
    const dir = mkdtempSync(join(tmpdir(), "acs-envelope-log-mode-"));
    const nested = join(dir, "nested");
    const path = join(nested, "envelopes.jsonl");
    const previous = process.umask(0);
    try {
      const sink = createEnvelopeLogSink({ path });
      expect(sink.write("request", REQUEST, "steps/toolCallRequest")).toBe(true);
      expect((statSync(nested).mode & 0o777).toString(8)).toBe("700");
      expect((statSync(path).mode & 0o777).toString(8)).toBe("600");
      // A log an older version left behind, opened by a new sink.
      chmodSync(path, 0o644);
      expect(createEnvelopeLogSink({ path }).write("request", REQUEST, "steps/toolCallRequest")).toBe(true);
      expect((statSync(path).mode & 0o777).toString(8)).toBe("600");
      expect(readFileSync(path, "utf8").trim().split("\n")).toHaveLength(2);
    } finally {
      process.umask(previous);
      try {
        unlinkSync(path);
        rmdirSync(nested);
      } catch {
        // ignore if failed before write
      }
      rmdirSync(dir);
    }
  });

  it.skipIf(process.platform === "win32")("writes to a device without changing its mode (#71)", () => {
    expect(createEnvelopeLogSink({ path: "/dev/null" }).write("request", REQUEST, "steps/toolCallRequest")).toBe(true);
  });

  it.skipIf(process.platform === "win32")(
    "refuses a symbolic link at the log path and leaves its target's contents and mode untouched (#71)",
    () => {
      const dir = mkdtempSync(join(tmpdir(), "acs-envelope-log-symlink-"));
      const target = join(dir, "target.txt");
      const link = join(dir, "envelopes.jsonl");
      const errors: unknown[] = [];
      const previous = process.umask(0);
      try {
        writeFileSync(target, "original\n", { mode: 0o644 });
        chmodSync(target, 0o644);
        symlinkSync(target, link);

        const sink = createEnvelopeLogSink({ path: link, onError: (error) => errors.push(error) });
        expect(sink.write("request", REQUEST, "steps/toolCallRequest")).toBe(false);
        expect(errors).toHaveLength(1);
        expect((errors[0] as NodeJS.ErrnoException).code).toBe("ELOOP");
        expect(readFileSync(target, "utf8")).toBe("original\n");
        expect((statSync(target).mode & 0o777).toString(8)).toBe("644");
      } finally {
        process.umask(previous);
        try {
          unlinkSync(link);
        } catch {
          // ignore
        }
        try {
          unlinkSync(target);
        } catch {
          // ignore
        }
        rmdirSync(dir);
      }
    },
  );
});

describe("extractRpcId", () => {
  it("reads string and number ids", () => {
    expect(extractRpcId({ id: 7 })).toBe(7);
    expect(extractRpcId({ id: "abc" })).toBe("abc");
  });

  it("returns null for a missing, null, or non-scalar id", () => {
    expect(extractRpcId({})).toBeNull();
    expect(extractRpcId({ id: null })).toBeNull();
    expect(extractRpcId({ id: { nested: true } })).toBeNull();
    expect(extractRpcId("not an object")).toBeNull();
  });
});

describe("createEnvelopeLogSink -- write says whether the line landed", () => {
  it("answers true for a written line, and false once a write fails mid-run", () => {
    const dir = mkdtempSync(join(tmpdir(), "acs-envelope-log-"));
    const path = join(dir, "envelopes.jsonl");
    const sink = createEnvelopeLogSink({ path, onError: () => {} });
    try {
      expect(sink.write("request", { id: 1 }, "steps/toolCallRequest")).toBe(true);
      // A directory where the log file was: the next append throws EISDIR,
      // which is a failure after earlier writes succeeded.
      unlinkSync(path);
      mkdirSync(path);
      expect(sink.write("request", { id: 2 }, "steps/toolCallRequest")).toBe(false);
      expect(sink.write("request", { id: 3 }, "steps/toolCallRequest")).toBe(false);
    } finally {
      // Non-recursive, like the rest of this file: the log path is a
      // directory if the test got that far and a file if it did not.
      try {
        rmdirSync(path);
      } catch {
        unlinkSync(path);
      }
      rmdirSync(dir);
    }
  });

  it("answers false from the null sink, which writes nowhere", () => {
    expect(NULL_ENVELOPE_LOG_SINK.write("finding", {}, "steps/toolCallResult")).toBe(false);
  });
});
