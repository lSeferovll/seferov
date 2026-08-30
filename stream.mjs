/**
 * Nova v1.5.3 Secure Stream & Reorder Engine.
 *
 * Fixes vs. the prior version (each verified, not just relabeled):
 *
 *  1. Real template literals. The prior file had `${...}` interpolation
 *     OUTSIDE of backticks in three places, which is a JavaScript syntax
 *     error, not valid code — confirmed with `node --check` against a
 *     .mjs file (a bare .js file can silently "pass" due to Node's
 *     ambiguous module-type auto-detection heuristic, which is itself a
 *     trap worth knowing about).
 *
 *  2. maxBufferedChunks / maxBufferedBytes caps. The prior window check
 *     only bounded the INDEX distance between the newest and most recently
 *     delivered chunk, not actual buffered memory — an attacker could
 *     still send many window-valid-but-never-flushed chunks and grow the
 *     buffer without limit.
 *
 *  3. write-before-delete ordering in flushOrderedStream(). The prior code
 *     deleted a chunk from the buffer, THEN awaited writer.write() — if
 *     the write failed, the chunk was already gone: lost, with
 *     highestDeliveredIndex never advanced either. Now the chunk is only
 *     removed after a successful write.
 *
 *  4. An epoch counter guards reset() against races with in-flight
 *     ingestChunk()/flushOrderedStream() calls: a pending decrypt or write
 *     that resolves after reset() must not resurrect or mutate state from
 *     before the reset. (JS being single-threaded does not make this safe
 *     by itself — `await` is a scheduling boundary another call can run
 *     across.)
 */
export class NovaSecureStreamEngine {
  constructor(
    maxReceiveWindowSize = 1024,
    maxFrameSizeBytes = 65536,
    maxBufferedChunks = 256,
    maxBufferedBytes = 8 * 1024 * 1024
  ) {
    this.maxReceiveWindowSize = maxReceiveWindowSize;
    this.maxFrameSizeBytes = maxFrameSizeBytes;
    this.maxBufferedChunks = maxBufferedChunks;
    this.maxBufferedBytes = maxBufferedBytes;
    this.reorderBuffer = new Map();
    this.bufferedBytes = 0;
    this.highestDeliveredIndex = -1;
    this.epoch = 0;
  }

  /**
   * Ingests an incoming encrypted chunk: validates size and window
   * boundaries, prevents duplication, enforces buffer capacity caps, and
   * stores the decrypted payload for in-order delivery.
   */
  async ingestChunk(chunkIndex, ciphertext, decryptCallback) {
    const startEpoch = this.epoch;

    if (ciphertext.byteLength > this.maxFrameSizeBytes) {
      throw new Error(`Frame size ${ciphertext.byteLength} exceeds max allowed ${this.maxFrameSizeBytes} bytes`);
    }

    if (chunkIndex > this.highestDeliveredIndex + this.maxReceiveWindowSize) {
      throw new Error(
        `Chunk ${chunkIndex} exceeds receive window boundary (max index: ${this.highestDeliveredIndex + this.maxReceiveWindowSize})`
      );
    }

    if (chunkIndex <= this.highestDeliveredIndex || this.reorderBuffer.has(chunkIndex)) {
      throw new Error(`Duplicate chunk ${chunkIndex}: already delivered or already buffered`);
    }

    if (this.reorderBuffer.size >= this.maxBufferedChunks) {
      throw new Error(`Reorder buffer full: ${this.reorderBuffer.size} chunks buffered (max ${this.maxBufferedChunks})`);
    }
    if (this.bufferedBytes + ciphertext.byteLength > this.maxBufferedBytes) {
      throw new Error(`Reorder buffer byte budget exceeded: ${this.bufferedBytes} + ${ciphertext.byteLength} > ${this.maxBufferedBytes}`);
    }

    const plaintext = await decryptCallback(ciphertext);

    // A reset() may have run while we were awaiting decryption. If so,
    // this result belongs to a dead epoch — discard it rather than
    // resurrecting stale state.
    if (this.epoch !== startEpoch) {
      return;
    }

    // Re-check after the await: state may have legitimately advanced
    // (e.g. a flush happened) while we were decrypting.
    if (chunkIndex <= this.highestDeliveredIndex || this.reorderBuffer.has(chunkIndex)) {
      return;
    }
    if (
      this.reorderBuffer.size >= this.maxBufferedChunks ||
      this.bufferedBytes + plaintext.byteLength > this.maxBufferedBytes
    ) {
      throw new Error(`Reorder buffer capacity exceeded after decrypt for chunk ${chunkIndex}`);
    }

    this.reorderBuffer.set(chunkIndex, plaintext);
    this.bufferedBytes += plaintext.byteLength;
  }

  /**
   * Flushes contiguous decrypted frames in strict sequential order. A
   * chunk is removed from the buffer only after a successful write, so a
   * failing write does not silently drop data.
   */
  async flushOrderedStream(writer) {
    let currIndex = this.highestDeliveredIndex + 1;
    const startEpoch = this.epoch;

    while (this.reorderBuffer.has(currIndex)) {
      const plaintext = this.reorderBuffer.get(currIndex);

      await writer.write(plaintext);

      if (this.epoch !== startEpoch) {
        // reset() happened mid-flush; stop touching buffer state that no
        // longer belongs to this epoch.
        return;
      }

      this.reorderBuffer.delete(currIndex);
      this.bufferedBytes -= plaintext.byteLength;
      this.highestDeliveredIndex = currIndex;
      currIndex++;
    }
  }

  reset() {
    this.epoch++;
    this.reorderBuffer.clear();
    this.bufferedBytes = 0;
    this.highestDeliveredIndex = -1;
  }
}
