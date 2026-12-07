// 统一的代理感知网络层 —— 热侧共用
// 国内直连公共 API 常卡死，这里统一挂代理(BUTLER_PROXY/HTTPS_PROXY)+超时。

import { ProxyAgent, fetch as undiciFetch } from "undici";

export function proxyUrl(): string | undefined {
  return (
    process.env.BUTLER_PROXY ||
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    undefined
  );
}

const agents = new Map<string, ProxyAgent>();
export function proxyDispatcher(proxy = proxyUrl()): ProxyAgent | undefined {
  if (!proxy) return undefined;
  let agent = agents.get(proxy);
  if (!agent) {
    agent = new ProxyAgent(proxy);
    agents.set(proxy, agent);
  }
  return agent;
}

export async function httpJson<T = unknown>(url: string, timeoutMs: number | AbortSignal = 10000): Promise<T> {
  const res = await undiciFetch(url, {
    dispatcher: proxyDispatcher(),
    signal: typeof timeoutMs === "number" ? AbortSignal.timeout(timeoutMs) : timeoutMs,
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${url}`);
  return (await res.json()) as T;
}

export async function httpPostJson<T = unknown>(url: string, body: unknown, timeoutMs: number | AbortSignal = 10000, proxy?: string): Promise<T> {
  const res = await undiciFetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    dispatcher: proxyDispatcher(proxy),
    signal: typeof timeoutMs === "number" ? AbortSignal.timeout(timeoutMs) : timeoutMs,
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${url}`);
  return (await res.json()) as T;
}
