import { NovaSecureStreamEngine } from "./stream.mjs";
import assert from "node:assert/strict";

function enc(str) {
  return new TextEncoder().encode(str);
}
function dec(buf) {
  return new TextDecoder().decode(buf);
}

async function identityDecrypt(ciphertext) {
  return ciphertext;
}

async function test(name, fn) {
  try {
    await fn();
    console.log(`PASS: ${name}`);
  } catch (e) {
    console.error(`FAIL: ${name}`);
    console.error(e);
    process.exitCode = 1;
  }
}

await test("in-order delivery flushes in sequence", async () => {
  const engine = new NovaSecureStreamEngine();
  const written = [];
  const writer = { write: async (b) => { written.push(dec(b)); } };

  await engine.ingestChunk(0, enc("a"), identityDecrypt);
  await engine.ingestChunk(1, enc("b"), identityDecrypt);
  await engine.flushOrderedStream(writer);

  assert.deepEqual(written, ["a", "b"]);
  assert.equal(engine.highestDeliveredIndex, 1);
});

await test("out-of-order chunks buffer then flush in order", async () => {
  const engine = new NovaSecureStreamEngine();
  const written = [];
  const writer = { write: async (b) => { written.push(dec(b)); } };

  await engine.ingestChunk(2, enc("c"), identityDecrypt);
  await engine.ingestChunk(0, enc("a"), identityDecrypt);
  await engine.flushOrderedStream(writer); // only "a" flushes, index 2 waits for 1
  assert.deepEqual(written, ["a"]);

  await engine.ingestChunk(1, enc("b"), identityDecrypt);
  await engine.flushOrderedStream(writer);
  assert.deepEqual(written, ["a", "b", "c"]);
});

await test("duplicate chunk is rejected", async () => {
  const engine = new NovaSecureStreamEngine();
  await engine.ingestChunk(0, enc("a"), identityDecrypt);
  await assert.rejects(() => engine.ingestChunk(0, enc("a-again"), identityDecrypt), /Duplicate chunk/);
});

await test("oversized frame is rejected", async () => {
  const engine = new NovaSecureStreamEngine(1024, 4);
  await assert.rejects(() => engine.ingestChunk(0, enc("toolong"), identityDecrypt), /Frame size/);
});

await test("window boundary is enforced", async () => {
  const engine = new NovaSecureStreamEngine(4);
  await assert.rejects(() => engine.ingestChunk(100, enc("x"), identityDecrypt), /receive window boundary/);
});

await test("maxBufferedChunks cap is enforced (memory DoS guard)", async () => {
  const engine = new NovaSecureStreamEngine(1000, 65536, 2); // only 2 chunks allowed buffered
  await engine.ingestChunk(5, enc("x"), identityDecrypt);
  await engine.ingestChunk(6, enc("y"), identityDecrypt);
  await assert.rejects(() => engine.ingestChunk(7, enc("z"), identityDecrypt), /Reorder buffer full/);
});

await test("maxBufferedBytes cap is enforced (memory DoS guard)", async () => {
  const engine = new NovaSecureStreamEngine(1000, 65536, 100, 5); // 5 byte budget
  await engine.ingestChunk(0, enc("abc"), identityDecrypt); // 3 bytes, ok
  await assert.rejects(() => engine.ingestChunk(1, enc("abc"), identityDecrypt), /byte budget exceeded/);
});

await test("write failure does not lose the chunk (write-before-delete)", async () => {
  const engine = new NovaSecureStreamEngine();
  await engine.ingestChunk(0, enc("a"), identityDecrypt);

  let calls = 0;
  const failingWriter = {
    write: async () => {
      calls++;
      throw new Error("simulated write failure");
    },
  };
  await assert.rejects(() => engine.flushOrderedStream(failingWriter));
  // The chunk must still be in the buffer, and highestDeliveredIndex must
  // NOT have advanced, since the write never succeeded.
  assert.equal(engine.reorderBuffer.has(0), true);
  assert.equal(engine.highestDeliveredIndex, -1);

  // A retry with a working writer should now succeed and deliver it.
  const written = [];
  const workingWriter = { write: async (b) => { written.push(dec(b)); } };
  await engine.flushOrderedStream(workingWriter);
  assert.deepEqual(written, ["a"]);
  assert.equal(calls, 1);
});

await test("reset() epoch guards against a race with a slow in-flight decrypt", async () => {
  const engine = new NovaSecureStreamEngine();
  let releaseDecrypt;
  const slowDecrypt = (ciphertext) =>
    new Promise((resolve) => {
      releaseDecrypt = () => resolve(ciphertext);
    });

  const ingestPromise = engine.ingestChunk(0, enc("stale"), slowDecrypt);
  engine.reset(); // reset happens WHILE the decrypt above is still pending
  releaseDecrypt();
  await ingestPromise;

  // The stale chunk must NOT have been resurrected into the post-reset buffer.
  assert.equal(engine.reorderBuffer.has(0), false);
  assert.equal(engine.bufferedBytes, 0);
});

if (process.exitCode === 1) {
  console.error("\nSome tests FAILED");
} else {
  console.log("\nAll stream.mjs tests PASSED");
}
