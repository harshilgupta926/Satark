/** Remove one browser session value and report whether storage accepted it. */
export function removeSessionValue(storage, key) {
  try {
    storage.removeItem(key);
    return true;
  } catch {
    return false;
  }
}
