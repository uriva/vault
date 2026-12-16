import { Transform, type TransformCallback } from "node:stream";
import { DEFAULT_REDACTION_MARKER, redactString } from "../redact.js";

/**
 * Create a Node.js Transform stream that scrubs secret patterns using a
 * rolling latin1 carry buffer so secrets split across chunk boundaries are caught.
 */
export const createRedactionTransform = (
  patterns: readonly string[],
  marker = DEFAULT_REDACTION_MARKER,
): Transform => {
  if (!patterns || patterns.length === 0) {
    return new Transform({
      transform(
        chunk: Buffer,
        _enc: BufferEncoding,
        cb: TransformCallback,
      ): void {
        cb(null, chunk);
      },
    });
  }

  const maxLen = patterns.reduce((m, p) => Math.max(m, p.length), 0);
  const keepTail = Math.max(0, maxLen - 1);
  let carry = "";

  return new Transform({
    transform(
      chunk: Buffer,
      _enc: BufferEncoding,
      cb: TransformCallback,
    ): void {
      const combined = carry + chunk.toString("latin1");
      const redacted = redactString(combined, patterns, marker);
      if (redacted.length <= keepTail) {
        carry = redacted;
        cb();
        return;
      }
      const flushLen = redacted.length - keepTail;
      const toFlush = redacted.slice(0, flushLen);
      carry = redacted.slice(flushLen);
      cb(null, Buffer.from(toFlush, "latin1"));
    },
    flush(cb: TransformCallback): void {
      if (carry.length > 0) {
        this.push(Buffer.from(redactString(carry, patterns, marker), "latin1"));
        carry = "";
      }
      cb();
    },
  });
};
