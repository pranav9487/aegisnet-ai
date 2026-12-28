async function apiResponse(route, signal, options = {}) {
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
  return response;
}

async function requestApi(route, signal, options) {
  const response = await apiResponse(route, signal, options);
  const body = await response.json().catch(() => null);
  if (!response.ok || body === null) {
    throw new Error(body?.error ?? "The local Flask API is unavailable. Check port 8000.");
  }
  return body;
}

export async function downloadApi(route, fallbackName) {
  const response = await apiResponse(route);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.error ?? "The incident report could not be downloaded.");
  }
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const filename = disposition.match(/filename="?([a-zA-Z0-9_.-]+)"?/i)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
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
