import { MiljoError } from "../errors";

export async function requestJson(
  url: URL,
  init: { method: string; headers: Record<string, string>; body?: string },
  what: string,
  hint?: string,
): Promise<any> {
  // Plain http only for local emulators and tests: credentials never go over http otherwise.
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
    throw new MiljoError(`${what}: refusing to send credentials to ${url.origin} (https required)`);
  }
  let res: Response;
  try {
    res = await fetch(url, init);
  } catch (err) {
    throw new MiljoError(`${what}: request to ${url.host} failed: ${(err as Error).message}`, hint);
  }
  const text = await res.text();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {}
  if (!res.ok) {
    const type: string | undefined = json?.__type?.split("#").pop() ?? json?.error?.code ?? json?.error?.status;
    const message: string = json?.error?.message ?? json?.message ?? json?.Message ?? text.slice(0, 300);
    throw new MiljoError(`${what}: ${res.status}${type ? ` ${type}` : ""}: ${message}`.trim(), hint);
  }
  if (json === undefined) throw new MiljoError(`${what}: unexpected non-JSON response from ${url.host}`);
  return json;
}
