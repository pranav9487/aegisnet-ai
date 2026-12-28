async function requestApi(route, signal, options = {}) {
  const timeout = AbortSignal.timeout(options.method === "POST" ? 60000 : 8000);
  let response;
  try {
    response = await fetch("/api/" + route, {
      ...options, cache: "no-store",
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

export function readApi(route, signal) {
  return requestApi(route, signal);
}

export function writeApi(route, data) {
  return requestApi(route, null, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(data)
  });
}
