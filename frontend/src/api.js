export async function readApi(route, signal) {
  const timeout = AbortSignal.timeout(8000);
  let response;
  try {
    response = await fetch("/api/" + route, {
      cache: "no-store",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new Error("The local Flask API did not respond.");
  }
  const body = await response.json().catch(() => null);
  if (!response.ok || body === null) {
    throw new Error(body?.error ?? "The local Flask API is unavailable. Check port 8000.");
  }
  return body;
}
