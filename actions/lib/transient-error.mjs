export class TransientError extends Error {
  constructor(message, retryFloorMs = 0, options) {
    super(message, options);
    this.retryFloorMs = retryFloorMs;
  }
}
