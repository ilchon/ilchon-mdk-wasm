export function withClock(nowMs, action) {
  const original = Date.now;
  try {
    Date.now = () => nowMs;
    return action();
  } finally {
    Date.now = original;
  }
}
