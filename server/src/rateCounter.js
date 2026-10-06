'use strict';

/**
 * Fixed-bucket sliding-window rate counter.
 *
 * Instead of storing a timestamp per event (which gets expensive fast once an
 * attack is pushing thousands of events/sec), time is divided into small
 * buckets. Each event increments the current bucket; a timer rotates the
 * window forward and clears the bucket that just fell out of range. Rate is
 * then just "sum the last N buckets / N buckets' worth of seconds" - O(1) per
 * event, O(window / bucket) per read.
 */
class RateCounter {
  constructor({ windowMs = 5000, bucketMs = 100 } = {}) {
    this.bucketMs = bucketMs;
    this.numBuckets = Math.max(1, Math.round(windowMs / bucketMs));
    this.eventBuckets = new Array(this.numBuckets).fill(0);
    this.byteBuckets = new Array(this.numBuckets).fill(0);
    this.idx = 0;
    this.total = 0;
    this.totalBytes = 0;
    this.lastEventAt = 0;
    this._timer = setInterval(() => this._rotate(), bucketMs);
    if (this._timer.unref) this._timer.unref();
  }

  _rotate() {
    this.idx = (this.idx + 1) % this.numBuckets;
    this.eventBuckets[this.idx] = 0;
    this.byteBuckets[this.idx] = 0;
  }

  record(bytes = 0) {
    this.eventBuckets[this.idx]++;
    this.byteBuckets[this.idx] += bytes;
    this.total++;
    this.totalBytes += bytes;
    this.lastEventAt = Date.now();
  }

  /** Rate over the trailing `windowMs` (defaults to one bucket-window's full span). */
  rate(windowMs = this.numBuckets * this.bucketMs) {
    const n = Math.max(1, Math.min(this.numBuckets, Math.round(windowMs / this.bucketMs)));
    let events = 0;
    let bytes = 0;
    for (let i = 0; i < n; i++) {
      const b = (this.idx - i + this.numBuckets) % this.numBuckets;
      events += this.eventBuckets[b];
      bytes += this.byteBuckets[b];
    }
    const seconds = (n * this.bucketMs) / 1000;
    return {
      eventsPerSec: events / seconds,
      bytesPerSec: bytes / seconds,
      events,
    };
  }

  destroy() {
    clearInterval(this._timer);
  }
}

module.exports = { RateCounter };
