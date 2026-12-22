/**
 * DNSHE 优选 DNS 更新脚本 (适配 Loon 3.5.x + Cloudflare for SaaS)
 * 支持三种模式：
 *   - AUTO 模式：并发拉取候选 CNAME（直进精细测速）与多条优选 IP 接口（识别本地运营商筛选 + 1 轮初筛进前 15 个），统一跑 6 轮去首轮、去极值精细测速择优写入
 *   - CNAME 模式：支持单个/多个优选域名或域名列表链接，直接 6 轮去首轮、去极值测速择优写入
 *   - A 模式：支持手动 IP 与多条优选 IP 接口，自动识别本地运营商筛选 + 两阶段测速择优写入 A 记录
 * 安全保护：仅操作目标 record_name 的 A / CNAME 记录，绝不触碰 TXT 验证记录。
 */

const DNSHE_API_BASE = "https://api005.dnshe.com/index.php";
const DEFAULT_TTL = 600;
const MIN_LATENCY_MS = 5;
const MAX_LATENCY_MS = 1500;
const PRE_PROBE_TIMEOUT_MS = 1800;
const PRE_PROBE_CONCURRENCY = 10;
const PRE_PROBE_MAX_POOL = 60;
const FINAL_CANDIDATES = 15;
const MAX_CNAME_FINAL = 20;
const MAX_PER_SOURCE = 25;
const MANUAL_CIDR_SAMPLE = 5;
const PROBE_ROUNDS = 6;
const PROBE_WARMUP_ROUNDS = 1;
const MIN_VALID_SAMPLES = 4;
const DROP_PENALTY_MS = 20;
const PROBE_TIMEOUT_MS = 2500;
const PROBE_CONCURRENCY = 5;
const API_TIMEOUT_MS = 15000;
const FETCH_TIMEOUT_MS = 12000;
const ISP_TIMEOUT_MS = 5000;
const SHORT_RERUN_WINDOW_MS = 10 * 60 * 1000;
const COOLDOWN_MS = 30 * 60 * 1000;

function log(msg) {
  console.log(`[DNSHE] ${msg}`);
}

function getArgs() {
  const raw = typeof $argument !== "undefined" ? $argument : {};
  let parsed = {};
  if (typeof raw === "string") {
    raw.split("&").forEach((pair) => {
      const idx = pair.indexOf("=");
      if (idx > 0) {
        const k = decodeURIComponent(pair.slice(0, idx).trim());
        const v = decodeURIComponent(pair.slice(idx + 1).trim());
        parsed[k] = v;
      }
    });
  } else if (raw && typeof raw === "object") {
    parsed = { ...raw };
  }

  const toBool = (val, defVal) => {
    if (typeof val === "boolean") return val;
    if (typeof val === "string") {
      const s = val.trim().toLowerCase();
      if (s === "true" || s === "1" || s === "yes") return true;
      if (s === "false" || s === "0" || s === "no") return false;
    }
    return defVal;
  };

  const toInt = (val, defVal, minVal, maxVal) => {
    const n = parseInt(val, 10);
    if (Number.isNaN(n)) return defVal;
    return Math.min(maxVal, Math.max(minVal, n));
  };

  return {
    mode: String(parsed.mode || "AUTO").trim().toUpperCase(),
    cname_target: String(parsed.cname_target || "saas.sin.fan").trim(),
    custom_api: String(parsed.custom_api || "").trim(),
    ct_manual_ips: String(parsed.ct_manual_ips !== undefined ? parsed.ct_manual_ips : parsed.manual_ips || "").trim(),
    cmcc_manual_ips: String(parsed.cmcc_manual_ips || "").trim(),
    ip_count: toInt(parsed.ip_count, 1, 1, 5),
    enable_probe: toBool(parsed.enable_probe, true),
    api_key: String(parsed.api_key || "").trim(),
    api_secret: String(parsed.api_secret || "").trim(),
    domain: String(parsed.domain || "doctorqin.bbroot.com").trim().toLowerCase(),
    record_name: String(parsed.record_name || "emby").trim().toLowerCase(),
  };
}

function httpRequest(method, options) {
  return new Promise((resolve, reject) => {
    const fn = $httpClient[method.toLowerCase()];
    if (!fn) {
      reject(new Error(`Unsupported HTTP method: ${method}`));
      return;
    }
    fn(options, (error, response, body) => {
      if (error) {
        reject(error);
      } else {
        resolve({ response, body });
      }
    });
  });
}

function buildDnsheUrl(endpoint, action, params = {}) {
  const query = [
    "m=domain_hub",
    `endpoint=${encodeURIComponent(endpoint)}`,
    `action=${encodeURIComponent(action)}`,
  ];
  Object.keys(params).forEach((k) => {
    if (params[k] !== undefined && params[k] !== null && params[k] !== "") {
      query.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(params[k]))}`);
    }
  });
  return `${DNSHE_API_BASE}?${query.join("&")}`;
}

async function dnsheApi(cfg, endpoint, action, method = "GET", payload = null) {
  const headers = {
    "X-API-Key": cfg.api_key,
    "X-API-Secret": cfg.api_secret,
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  const isGet = method.toUpperCase() === "GET";
  const url = buildDnsheUrl(endpoint, action, isGet && payload ? payload : {});
  const reqOpts = { url, headers, timeout: API_TIMEOUT_MS };
  if (!isGet && payload) {
    reqOpts.body = JSON.stringify(payload);
  }
  const { response, body } = await httpRequest(method, reqOpts);
  let data;
  try {
    data = JSON.parse(body || "{}");
  } catch (e) {
    throw new Error(`DNSHE 响应非 JSON (HTTP ${response && response.status}): ${String(body).slice(0, 120)}`);
  }
  if (!data || data.success === false || (response && response.status >= 400)) {
    throw new Error(data.error || data.message || `DNSHE API 失败 (HTTP ${response && response.status})`);
  }
  return data;
}

function isValidIpv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  const nums = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (nums.some((n) => n < 0 || n > 255)) return false;
  if (nums[0] === 0 || nums[0] === 10 || nums[0] === 127) return false;
  if (nums[0] === 172 && nums[1] >= 16 && nums[1] <= 31) return false;
  if (nums[0] === 192 && nums[1] === 168) return false;
  return true;
}

function extractIpv4List(text) {
  if (!text) return [];
  const matches = String(text).match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  const seen = new Set();
  const out = [];
  for (const ip of matches) {
    if (isValidIpv4(ip) && !seen.has(ip)) {
      seen.add(ip);
      out.push(ip);
    }
  }
  return out;
}

function ipv4ToInt(ip) {
  const parts = ip.split(".").map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function intToIpv4(num) {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join(".");
}

function sampleCidrIps(baseIp, prefix, count = MANUAL_CIDR_SAMPLE) {
  const p = Number(prefix);
  if (!isValidIpv4(baseIp) || Number.isNaN(p) || p < 16 || p > 32) return [];
  if (p === 32) return [baseIp];
  const mask = (~((1 << (32 - p)) - 1)) >>> 0;
  const network = (ipv4ToInt(baseIp) & mask) >>> 0;
  const total = Math.pow(2, 32 - p);
  const start = total > 2 ? network + 1 : network;
  const usable = total > 2 ? total - 2 : total;
  const targetCount = Math.min(count, usable);
  const picked = new Set();
  let guard = 0;
  while (picked.size < targetCount && guard < targetCount * 20) {
    guard++;
    const offset = Math.floor(Math.random() * usable);
    const candidate = intToIpv4((start + offset) >>> 0);
    if (isValidIpv4(candidate)) picked.add(candidate);
  }
  return [...picked];
}

function parseManualIps(text) {
  const tokens = splitList(text);
  const seen = new Set();
  const out = [];
  const add = (ip) => {
    if (isValidIpv4(ip) && !seen.has(ip)) {
      seen.add(ip);
      out.push(ip);
    }
  };
  for (const token of tokens) {
    const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(token);
    if (cidr) {
      const sampled = sampleCidrIps(cidr[1], cidr[2], MANUAL_CIDR_SAMPLE);
      if (sampled.length > 0) {
        log(`手动 IP 段 ${token} 随机抽样 ${sampled.length} 个: ${sampled.join(", ")}`);
        sampled.forEach(add);
      }
    } else {
      extractIpv4List(token).forEach(add);
    }
  }
  return out;
}

function classifyIsp(text) {
  const s = String(text || "");
  if (!s) return null;
  if (/移动|cmcc|china\s*mobile|cmi/i.test(s)) return "CMCC";
  if (/联通|cucc|china\s*unicom|(?:^|[^a-z0-9])cu(?:$|[^a-z0-9])/i.test(s)) return "CU";
  if (/电信|ctcc|china\s*telecom|(?:^|[^a-z0-9])ct(?:$|[^a-z0-9])/i.test(s)) return "CT";
  return null;
}

function ispLabel(isp) {
  if (isp === "CMCC") return "移动 (CMCC)";
  if (isp === "CU") return "联通 (CU)";
  if (isp === "CT") return "电信 (CT)";
  return "未知";
}

async function detectLocalIsp() {
  const probes = [
    { url: "https://myip.ipip.net", name: "ipip.net" },
    { url: "http://ip-api.com/json/?lang=zh-CN", name: "ip-api" },
  ];
  for (const p of probes) {
    try {
      const { body } = await httpRequest("GET", {
        url: p.url,
        node: "DIRECT",
        timeout: ISP_TIMEOUT_MS,
      });
      const isp = classifyIsp(body);
      if (isp) {
        log(`本地直连运营商识别成功 (${p.name}): ${ispLabel(isp)}`);
        return isp;
      }
    } catch (e) {
      log(`运营商识别请求失败 (${p.name}): ${e}`);
    }
  }
  log(`未能识别本地运营商，将使用全部候选 IP`);
  return null;
}

function extractIpv4Entries(text) {
  if (!text) return [];
  const raw = String(text).trim();
  const seen = new Set();
  const out = [];
  const pushEntry = (ip, isp) => {
    if (isValidIpv4(ip) && !seen.has(ip)) {
      seen.add(ip);
      out.push({ ip, isp: isp || null });
    }
  };

  if (raw.startsWith("{") || raw.startsWith("[")) {
    try {
      const parsed = JSON.parse(raw);
      const walk = (node, inheritedIsp) => {
        if (!node) return;
        if (Array.isArray(node)) {
          node.forEach((item) => walk(item, inheritedIsp));
          return;
        }
        if (typeof node === "object") {
          let objIsp = inheritedIsp || null;
          for (const k of Object.keys(node)) {
            if (typeof node[k] === "string") {
              const detected = classifyIsp(node[k]);
              if (detected) objIsp = detected;
            }
          }
          for (const k of Object.keys(node)) {
            const v = node[k];
            if (typeof v === "string") {
              const ips = v.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
              ips.forEach((ip) => pushEntry(ip, objIsp));
            } else if (v && typeof v === "object") {
              walk(v, objIsp || classifyIsp(k));
            }
          }
        }
      };
      walk(parsed, null);
      if (out.length > 0) return out;
    } catch (_) {
      // Fall through to line-based parsing
    }
  }

  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
    const ips = trimmed.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g);
    if (!ips) continue;
    const lineIsp = classifyIsp(trimmed);
    for (const ip of ips) {
      pushEntry(ip, lineIsp);
    }
  }
  return out;
}

function interleaveLists(lists) {
  const out = [];
  const seen = new Set();
  let maxLen = 0;
  for (const l of lists) {
    if (l.length > maxLen) maxLen = l.length;
  }
  for (let i = 0; i < maxLen; i++) {
    for (const l of lists) {
      if (i < l.length && !seen.has(l[i])) {
        seen.add(l[i]);
        out.push(l[i]);
      }
    }
  }
  return out;
}

function splitList(text) {
  return String(text || "")
    .split(/[\s,，;；|]+/)
    .map((s) => s.trim().replace(/\.+$/, ""))
    .filter(Boolean);
}

function isHttpUrl(str) {
  return /^https?:\/\/\S+/i.test(String(str || "").trim());
}

function normalizeHostname(raw) {
  let s = String(raw || "").trim();
  if (!s || s.startsWith("#") || s.startsWith("//")) return "";
  s = s.split("#")[0].split(/\s+/)[0].trim();
  s = s.replace(/^https?:\/\//i, "");
  s = s.split("/")[0];
  s = s.replace(/:\d+$/, "");
  s = s.replace(/\.+$/, "").toLowerCase();
  return s;
}

function isValidHostname(host) {
  if (!host || host.length < 3 || host.length > 253) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host);
}

function extractDomainList(text) {
  if (!text) return [];
  const seen = new Set();
  const out = [];
  const lines = String(text).split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
    const parts = trimmed.split(/[,，;；|]+/);
    for (const part of parts) {
      const host = normalizeHostname(part);
      if (isValidHostname(host) && !seen.has(host)) {
        seen.add(host);
        out.push(host);
      }
    }
  }
  return out;
}

async function fetchCandidateCnames(cfg) {
  const entries = splitList(cfg.cname_target);
  const directDomains = [];
  const urlEntries = [];
  for (const entry of entries) {
    if (isHttpUrl(entry)) {
      urlEntries.push(entry);
    } else {
      const host = normalizeHostname(entry);
      if (isValidHostname(host)) directDomains.push(host);
    }
  }

  const fetchedBuckets = await Promise.all(
    urlEntries.map(async (url) => {
      log(`正在拉取优选域名列表: ${url}`);
      try {
        const { body } = await httpRequest("GET", {
          url,
          timeout: FETCH_TIMEOUT_MS,
        });
        const fetched = extractDomainList(body).slice(0, MAX_PER_SOURCE);
        log(`域名列表获取 (${url}): 纳入候选 ${fetched.length} 个`);
        return fetched;
      } catch (e) {
        log(`拉取优选域名列表失败 (${url}): ${e}`);
        return [];
      }
    })
  );

  const merged = interleaveLists([directDomains, ...fetchedBuckets]);
  const sliced = merged.slice(0, MAX_CNAME_FINAL);
  log(`候选 CNAME 汇总: ${sliced.length} 个`);
  return sliced;
}

function isTlsAlertReply(errStr) {
  const s = String(errStr || "").toLowerCase();
  return (
    s.includes("tls") ||
    s.includes("ssl") ||
    s.includes("handshake") ||
    s.includes("certificate") ||
    s.includes("lngcdasyncsockettlserror")
  );
}

function isHardFailure(errStr) {
  const s = String(errStr || "").toLowerCase();
  return (
    s.includes("timed out") ||
    s.includes("timeout") ||
    s.includes("refused") ||
    s.includes("unreachable") ||
    s.includes("reset") ||
    s.includes("closed") ||
    s.includes("cannot find host") ||
    s.includes("offline")
  );
}

function probeOnce(target, timeoutMs = PROBE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const start = Date.now();
    $httpClient.get(
      {
        url: `https://${target}/cdn-cgi/trace`,
        node: "DIRECT",
        timeout: timeoutMs,
      },
      (error, response, body) => {
        const latency = Date.now() - start;
        if (error) {
          if (isTlsAlertReply(error) && !isHardFailure(error)) {
            if (latency >= MIN_LATENCY_MS && latency <= MAX_LATENCY_MS) {
              resolve({ ok: true, latency });
              return;
            }
          }
          resolve({ ok: false, latency, reason: String(error) });
          return;
        }
        const text = String(body || "");
        if (text.includes("Error 1034") || text.includes("error code: 1034")) {
          resolve({ ok: false, latency, reason: "Error 1034" });
          return;
        }
        if (latency >= MIN_LATENCY_MS && latency <= MAX_LATENCY_MS) {
          resolve({ ok: true, latency });
        } else {
          resolve({ ok: false, latency, reason: "out-of-range" });
        }
      }
    );
  });
}

async function preScreenBatch(targets) {
  const pool = targets.slice(0, PRE_PROBE_MAX_POOL);
  log(`阶段 1 快速初筛 (仅 IP): 共 ${pool.length} 个候选（1 轮，超时 ${PRE_PROBE_TIMEOUT_MS}ms）...`);
  const results = [];
  for (let i = 0; i < pool.length; i += PRE_PROBE_CONCURRENCY) {
    const chunk = pool.slice(i, i + PRE_PROBE_CONCURRENCY);
    const chunkRes = await Promise.all(
      chunk.map(async (target) => {
        const res = await probeOnce(target, PRE_PROBE_TIMEOUT_MS);
        return { target, ...res };
      })
    );
    results.push(...chunkRes);
  }
  const passed = results.filter((r) => r.ok).sort((a, b) => a.latency - b.latency);
  const finalists = passed.slice(0, FINAL_CANDIDATES).map((r) => r.target);
  log(`初筛完成: 可用 ${passed.length}/${pool.length}，选出前 ${finalists.length} 个进入 6 轮精细测速`);
  return finalists;
}

async function probeTarget(target) {
  const measured = [];
  const totalMeasured = PROBE_ROUNDS - PROBE_WARMUP_ROUNDS;
  let lastReason = "";
  for (let i = 0; i < PROBE_ROUNDS; i++) {
    const res = await probeOnce(target, PROBE_TIMEOUT_MS);
    if (i < PROBE_WARMUP_ROUNDS) {
      if (!res.ok && res.reason) lastReason = res.reason;
      continue;
    }
    if (res.ok) {
      measured.push(res.latency);
    } else if (res.reason) {
      lastReason = res.reason;
    }
    const remaining = PROBE_ROUNDS - 1 - i;
    if (measured.length + remaining < MIN_VALID_SAMPLES) {
      log(`测速失败(提前跳过): ${target} (有效 ${measured.length}/${totalMeasured}${lastReason ? `, ${lastReason.slice(0, 60)}` : ""})`);
      return { target, ok: false, avg: Infinity, jitter: Infinity, score: Infinity };
    }
  }
  if (measured.length < MIN_VALID_SAMPLES) {
    log(`测速失败: ${target} (有效 ${measured.length}/${totalMeasured}${lastReason ? `, ${lastReason.slice(0, 60)}` : ""})`);
    return { target, ok: false, avg: Infinity, jitter: Infinity, score: Infinity };
  }
  const sorted = [...measured].sort((a, b) => a - b);
  const trimmed = sorted.slice(1, -1);
  const avg = Math.round(trimmed.reduce((sum, v) => sum + v, 0) / trimmed.length);
  const jitter = trimmed[trimmed.length - 1] - trimmed[0];
  const dropCount = totalMeasured - measured.length;
  const penalty = dropCount * DROP_PENALTY_MS;
  const score = Math.round((avg + jitter * 0.5 + penalty) * 10) / 10;
  log(
    `测速通过: ${target} | 均值 ${avg}ms | 抖动 ${jitter}ms${dropCount > 0 ? ` | 丢包 ${dropCount}` : ""} | 综合 ${score} | 后${totalMeasured}轮 [${sorted.join(",")}]`
  );
  return { target, ok: true, avg, jitter, score };
}

async function probeBatch(targets, allowPreScreen = true) {
  let finalists = targets;
  if (allowPreScreen && targets.length > FINAL_CANDIDATES) {
    finalists = await preScreenBatch(targets);
    if (finalists.length === 0) return [];
  }
  log(`阶段 2 精细测速: 共 ${finalists.length} 个候选（每项 ${PROBE_ROUNDS} 轮，去首轮与极值）...`);
  const results = [];
  for (let i = 0; i < finalists.length; i += PROBE_CONCURRENCY) {
    const chunk = finalists.slice(i, i + PROBE_CONCURRENCY);
    const chunkRes = await Promise.all(chunk.map((t) => probeTarget(t)));
    results.push(...chunkRes);
  }
  const passed = results.filter((r) => r.ok).sort((a, b) => a.score - b.score);
  log(`精细测速完成: 可用 ${passed.length}/${finalists.length}`);
  return passed;
}

function logTopRankings(ranked, typeMap) {
  const top = ranked.slice(0, 3);
  if (top.length === 0) return;
  const summary = top
    .map((r, idx) => {
      const t = typeMap ? `[${typeMap.get(r.target) || "A"}] ` : "";
      return `#${idx + 1} ${t}${r.target}(综合${r.score}/均${r.avg}ms/抖${r.jitter}ms)`;
    })
    .join(" | ");
  log(`综合排名前 ${top.length}: ${summary}`);
}

function resolveSourceUrl(url, localIsp) {
  let u = String(url || "").trim();
  const carrierMap = { CMCC: "cm", CU: "cu", CT: "ct" };
  const m = /^https?:\/\/ip\.v2too\.top(\/[^?#]*)?(\?[^#]*)?/i.exec(u);
  if (m) {
    const path = m[1] || "/";
    const query = m[2] || "";
    if (path === "/" || path === "") {
      u = `https://ip.v2too.top/api/nodes${query}`;
    }
    if (localIsp && carrierMap[localIsp] && !/[?&]carrier=/i.test(u)) {
      u += (u.includes("?") ? "&" : "?") + `carrier=${carrierMap[localIsp]}`;
    }
  }
  return u;
}

async function fetchCandidateIps(cfg, preDetectedIsp = undefined, includeManual = false) {
  const manual = includeManual ? parseManualIps(`${cfg.ct_manual_ips},${cfg.cmcc_manual_ips}`) : [];
  if (manual.length > 0) {
    log(`手动候选 IP: ${manual.length} 个`);
  }

  const urls = splitList(cfg.custom_api).filter(isHttpUrl);
  const localIsp =
    preDetectedIsp !== undefined
      ? preDetectedIsp
      : urls.length > 0
      ? await detectLocalIsp()
      : null;

  const sourceResults = await Promise.all(
    urls.map(async (rawUrl) => {
      const url = resolveSourceUrl(rawUrl, localIsp);
      const urlCarrierMatched = /[?&]carrier=(cm|cu|ct)(?:$|&)/i.test(url);
      log(`正在拉取优选 IP 接口: ${url}`);
      try {
        const { body } = await httpRequest("GET", {
          url,
          timeout: FETCH_TIMEOUT_MS,
        });
        const entries = extractIpv4Entries(body).map((item) => ({
          ip: item.ip,
          isp: item.isp || (urlCarrierMatched ? localIsp : null),
        }));
        const mList = [];
        const uList = [];
        const oList = [];
        for (const item of entries) {
          if (localIsp) {
            if (item.isp === localIsp) {
              if (mList.length < MAX_PER_SOURCE) mList.push(item.ip);
            } else if (!item.isp) {
              if (uList.length < MAX_PER_SOURCE) uList.push(item.ip);
            } else {
              if (oList.length < MAX_PER_SOURCE) oList.push(item.ip);
            }
          } else {
            if (uList.length < MAX_PER_SOURCE) uList.push(item.ip);
          }
        }
        if (localIsp) {
          log(`接口解析 ${entries.length} 个 IP: 匹配 ${localIsp} ${mList.length} 个，无标签通用 ${uList.length} 个，其他运营商 ${oList.length} 个`);
        } else {
          log(`接口解析 ${entries.length} 个 IP，纳入候选 ${uList.length} 个`);
        }
        return { mList, uList, oList };
      } catch (e) {
        log(`拉取优选 IP 接口失败 (${url}): ${e}`);
        return { mList: [], uList: [], oList: [] };
      }
    })
  );

  const matched = interleaveLists(sourceResults.map((r) => r.mList));
  const untagged = interleaveLists(sourceResults.map((r) => r.uList));
  const other = interleaveLists(sourceResults.map((r) => r.oList));

  const manualSet = new Set(manual);
  const dedupApi = (arr) => [...new Set(arr)].filter((ip) => !manualSet.has(ip));
  let apiCombined = dedupApi([...matched, ...untagged]);
  if (apiCombined.length === 0 && other.length > 0) {
    log(`当前运营商无匹配 IP，回退使用其他运营商候选 (${other.length} 个)`);
    apiCombined = dedupApi(other);
  }
  const apiIps = apiCombined.slice(0, PRE_PROBE_MAX_POOL);
  log(`候选 IP 汇总: 手动 ${manual.length} 个（直进精细测速）+ 接口 ${apiIps.length} 个`);
  return { manualIps: manual, apiIps };
}

function getStateKey(fqdn) {
  return `dnshe_optimal_state_${fqdn}`;
}

function loadRunState(fqdn) {
  const now = Date.now();
  const empty = { lastRunAt: 0, lastWinner: "", cooldowns: {}, isShortRerun: false };
  if (typeof $persistentStore === "undefined" || !$persistentStore.read) return empty;
  try {
    const raw = $persistentStore.read(getStateKey(fqdn));
    if (!raw) return empty;
    const parsed = JSON.parse(raw);
    const activeCooldowns = {};
    const src = parsed && parsed.cooldowns && typeof parsed.cooldowns === "object" ? parsed.cooldowns : {};
    for (const k of Object.keys(src)) {
      if (Number(src[k]) > now) activeCooldowns[k] = Number(src[k]);
    }
    const lastRunAt = Number(parsed.lastRunAt || 0);
    const isShortRerun = lastRunAt > 0 && now - lastRunAt <= SHORT_RERUN_WINDOW_MS;
    if (!isShortRerun) {
      return { lastRunAt, lastWinner: String(parsed.lastWinner || ""), cooldowns: {}, isShortRerun: false };
    }
    return {
      lastRunAt,
      lastWinner: String(parsed.lastWinner || ""),
      cooldowns: activeCooldowns,
      isShortRerun: true,
    };
  } catch (_) {
    return empty;
  }
}

function applyRerunCooldown(ranked, runState) {
  if (!runState || !runState.isShortRerun || ranked.length <= 1) return ranked;
  const now = Date.now();
  if (runState.lastWinner && !runState.cooldowns[runState.lastWinner]) {
    const firstAvailable = ranked.find((r) => !(runState.cooldowns[r.target] > now));
    if (firstAvailable && firstAvailable.target === runState.lastWinner) {
      runState.cooldowns[runState.lastWinner] = now + COOLDOWN_MS;
      log(`短时重复运行，可用 #1 仍为 ${runState.lastWinner}，已临时避让 30 分钟`);
    }
  }
  const filtered = ranked.filter((r) => !(runState.cooldowns[r.target] > now));
  const skippedCount = ranked.length - filtered.length;
  if (filtered.length > 0 && skippedCount > 0) {
    log(`避让生效: 跳过 ${skippedCount} 个近期已用节点，改从剩余 ${filtered.length} 个中选优`);
    return filtered;
  }
  if (filtered.length === 0) {
    log(`全部可用节点均在避让期内，本次回退保留原排名`);
  }
  return ranked;
}

function saveRunState(fqdn, runState, winnerTarget) {
  if (typeof $persistentStore === "undefined" || !$persistentStore.write) return;
  try {
    const data = {
      lastRunAt: Date.now(),
      lastWinner: String(winnerTarget || ""),
      cooldowns: (runState && runState.cooldowns) || {},
    };
    $persistentStore.write(JSON.stringify(data), getStateKey(fqdn));
  } catch (_) {
    // Ignore store errors
  }
}

async function resolveSubdomainId(cfg) {
  log(`正在查询 DNSHE 域名列表 (${cfg.domain})...`);
  const data = await dnsheApi(cfg, "subdomains", "list", "GET");
  const list = data.subdomains || data.data || [];
  const matched = list.find(
    (s) => String(s.full_domain || "").toLowerCase() === cfg.domain
  );
  if (!matched) {
    throw new Error(`未在 DNSHE 账号中找到域名: ${cfg.domain}`);
  }
  log(`匹配到域名 ${cfg.domain} (ID: ${matched.id})`);
  return matched.id;
}

function isTargetRecord(rec, recordName, domain) {
  const type = String(rec.type || "").toUpperCase();
  if (type !== "A" && type !== "CNAME") return false;
  const name = String(rec.name || "").trim().toLowerCase();
  return name === recordName || name === `${recordName}.${domain}`;
}

async function syncDnsheRecords(cfg, subdomainId, desiredType, desiredContents) {
  log(`正在查询当前 DNS 解析记录...`);
  const listRes = await dnsheApi(cfg, "dns_records", "list", "GET", {
    subdomain_id: subdomainId,
  });
  const allRecords = listRes.records || listRes.data || [];
  const existing = allRecords.filter((r) =>
    isTargetRecord(r, cfg.record_name, cfg.domain)
  );
  log(
    `当前 ${cfg.record_name} 匹配的 A/CNAME 记录 (${existing.length} 条): ` +
      (existing.length > 0
        ? existing.map((r) => `[${r.type}] ${r.content}`).join(", ")
        : "无")
  );

  const existingSameType = existing.filter(
    (r) => String(r.type || "").toUpperCase() === desiredType
  );
  const existingOtherType = existing.filter(
    (r) => String(r.type || "").toUpperCase() !== desiredType
  );

  const currentSet = existingSameType
    .map((r) => String(r.content || "").trim().replace(/\.+$/, "").toLowerCase())
    .sort()
    .join(",");
  const targetSet = desiredContents
    .map((c) => String(c).trim().replace(/\.+$/, "").toLowerCase())
    .sort()
    .join(",");

  if (existingOtherType.length === 0 && currentSet === targetSet) {
    log(`记录未发生变化，跳过 DNSHE 写入`);
    return { changed: false, summary: desiredContents.join(", ") };
  }

  for (const rec of existingOtherType) {
    const rid = Number(rec.id || rec.record_id);
    log(`删除旧类型记录 #${rid}: [${rec.type}] ${rec.content}`);
    await dnsheApi(cfg, "dns_records", "delete", "POST", { record_id: rid });
  }

  const reusable = [...existingSameType];
  for (let i = 0; i < desiredContents.length; i++) {
    const content = desiredContents[i];
    if (i < reusable.length) {
      const rec = reusable[i];
      const rid = Number(rec.id || rec.record_id);
      if (String(rec.content || "").trim().toLowerCase() !== content.toLowerCase()) {
        log(`更新记录 #${rid}: [${desiredType}] ${rec.content} -> ${content}`);
        await dnsheApi(cfg, "dns_records", "update", "POST", {
          record_id: rid,
          content,
          ttl: DEFAULT_TTL,
        });
      }
    } else {
      log(`新建记录: ${cfg.record_name} [${desiredType}] -> ${content}`);
      await dnsheApi(cfg, "dns_records", "create", "POST", {
        subdomain_id: Number(subdomainId),
        name: cfg.record_name,
        type: desiredType,
        content,
        ttl: DEFAULT_TTL,
      });
    }
  }

  for (let i = desiredContents.length; i < reusable.length; i++) {
    const rec = reusable[i];
    const rid = Number(rec.id || rec.record_id);
    log(`清理多余旧记录 #${rid}: [${rec.type}] ${rec.content}`);
    await dnsheApi(cfg, "dns_records", "delete", "POST", { record_id: rid });
  }

  return { changed: true, summary: desiredContents.join(", ") };
}

(async () => {
  const cfg = getArgs();
  const fqdn = `${cfg.record_name}.${cfg.domain}`;
  log(`任务启动 | 目标: ${fqdn} | 模式: ${cfg.mode} | 测速: ${cfg.enable_probe}`);
  try {
    if (!cfg.api_key || !cfg.api_secret) {
      throw new Error("请在插件参数中填写 DNSHE 的 api_key 和 api_secret");
    }

    const runState = loadRunState(fqdn);
    const subdomainId = await resolveSubdomainId(cfg);
    let desiredType = (cfg.mode === "A" || cfg.mode === "MANUAL") ? "A" : "CNAME";
    let desiredContents = [];
    let detailNote = "";
    let usedManual = false;

    if (cfg.mode === "AUTO") {
      const localIsp = await detectLocalIsp();
      let autoHandled = false;

      if (localIsp === "CT") {
        const manualIps = parseManualIps(cfg.ct_manual_ips);
        if (manualIps.length > 0) {
          log(`AUTO 检测到电信 (CT)，优先使用手动 IP（共 ${manualIps.length} 个）`);
          if (cfg.enable_probe) {
            const rankedManual = await probeBatch(manualIps, false);
            if (rankedManual.length > 0) {
              logTopRankings(rankedManual, null);
              const picked = rankedManual.slice(0, cfg.ip_count);
              usedManual = true;
              desiredType = "A";
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              log(`AUTO 电信手动 IP 可用，直接采用: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
              autoHandled = true;
            } else {
              log(`AUTO 电信手动 IP 均不可达，自动回退到 CNAME 与接口 IP 混合测速...`);
            }
          } else {
            desiredType = "A";
            desiredContents = manualIps.slice(0, cfg.ip_count);
            detailNote = "电信手动直写";
            usedManual = true;
            log(`AUTO 电信未测速直接采用手动 IP: [A] ${desiredContents.join(", ")}`);
            autoHandled = true;
          }
        } else {
          log(`AUTO 检测到电信 (CT)，但未填写手动 IP，将使用 CNAME 与接口 IP 混合测速`);
        }
      } else if (localIsp === "CMCC") {
        const cmccManualIps = parseManualIps(cfg.cmcc_manual_ips);
        if (cmccManualIps.length > 0) {
          log(`AUTO 检测到移动 (CMCC)，优先使用移动手动 IP（共 ${cmccManualIps.length} 个）`);
          if (cfg.enable_probe) {
            const rankedManual = await probeBatch(cmccManualIps, false);
            if (rankedManual.length > 0) {
              logTopRankings(rankedManual, null);
              const picked = rankedManual.slice(0, cfg.ip_count);
              usedManual = true;
              desiredType = "A";
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              log(`AUTO 移动手动 IP 可用，直接采用: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
              autoHandled = true;
            } else {
              log(`AUTO 移动手动 IP 均不可达，回退到优选域名...`);
            }
          } else {
            desiredType = "A";
            desiredContents = cmccManualIps.slice(0, cfg.ip_count);
            detailNote = "移动手动直写";
            usedManual = true;
            log(`AUTO 移动未测速直接采用手动 IP: [A] ${desiredContents.join(", ")}`);
            autoHandled = true;
          }
        } else {
          log(`AUTO 检测到移动 (CMCC)，未填写移动手动 IP，直接使用优选域名`);
        }

        if (!autoHandled) {
        const cnameList = await fetchCandidateCnames(cfg);
        if (cnameList.length > 0) {
          if (cfg.enable_probe) {
            const rankedCname = await probeBatch(cnameList, false);
            if (rankedCname.length > 0) {
              const effectiveCname = applyRerunCooldown(rankedCname, runState);
              logTopRankings(effectiveCname, null);
              const winner = effectiveCname[0];
              desiredType = "CNAME";
              desiredContents = [winner.target];
              detailNote = `均${winner.avg}ms/综${winner.score}`;
              log(`AUTO 移动优选域名可用，直接采用: [CNAME] ${winner.target} (${detailNote})`);
              autoHandled = true;
            } else {
              log(`AUTO 移动优选域名均不可达，自动回退到接口 IP 测速...`);
            }
          } else {
            desiredType = "CNAME";
            desiredContents = [cnameList[0]];
            detailNote = "移动域名直写";
            log(`AUTO 移动未测速直接采用优选域名: [CNAME] ${cnameList[0]}`);
            autoHandled = true;
          }
        } else {
          log(`AUTO 检测到移动 (CMCC)，但未填写优选域名，直接回退到接口 IP 测速...`);
        }

        if (!autoHandled) {
          const { apiIps } = await fetchCandidateIps(cfg, localIsp, false);
          if (apiIps.length === 0) {
            throw new Error("AUTO 移动回退接口 IP 失败：未获取到候选 IP");
          }
          if (cfg.enable_probe) {
            const rankedIps = await probeBatch(apiIps, true);
            if (rankedIps.length === 0) {
              throw new Error("AUTO 移动优选域名与接口 IP 探测均失败");
            }
            const effectiveIps = applyRerunCooldown(rankedIps, runState);
            logTopRankings(effectiveIps, null);
            const picked = effectiveIps.slice(0, cfg.ip_count);
            desiredType = "A";
            desiredContents = picked.map((p) => p.target);
            detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
            log(`AUTO 移动回退选用接口 IP: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
          } else {
            desiredType = "A";
            desiredContents = apiIps.slice(0, cfg.ip_count);
            detailNote = "移动回退IP直写";
            log(`AUTO 移动未测速回退选用 IP: [A] ${desiredContents.join(", ")}`);
          }
          autoHandled = true;
        }
        }
      } else if (localIsp === "CU") {
        log(`AUTO 检测到联通 (CU)，按规则不使用手动 IP，仅对 CNAME 与接口 IP 混合测速`);
      }

      if (!autoHandled) {
        const [cnameList, ipBundle] = await Promise.all([
          fetchCandidateCnames(cfg),
          fetchCandidateIps(cfg, localIsp, false),
        ]);
        const { apiIps } = ipBundle;
        const typeMap = new Map();
        cnameList.forEach((c) => typeMap.set(c, "CNAME"));
        apiIps.forEach((ip) => typeMap.set(ip, "A"));
        log(`AUTO 候选汇总: CNAME ${cnameList.length} 个（直进精细测速）+ 接口 IP ${apiIps.length} 个`);
        if (cnameList.length === 0 && apiIps.length === 0) {
          throw new Error("AUTO 模式下未提供任何候选 CNAME 或接口 IP");
        }
        if (cfg.enable_probe) {
          const screenedApiIps = apiIps.length > FINAL_CANDIDATES ? await preScreenBatch(apiIps) : apiIps;
          const finalTargets = [...new Set([...cnameList, ...screenedApiIps])];
          log(`进入最终 6 轮测速: CNAME ${cnameList.length} 个 + 筛后 IP ${screenedApiIps.length} 个 = 共 ${finalTargets.length} 个`);
          const ranked = await probeBatch(finalTargets, false);
          if (ranked.length === 0) {
            throw new Error("全部候选 CNAME 和接口 IP 本地 443 探测均失败");
          }
          const effectiveRanked = applyRerunCooldown(ranked, runState);
          logTopRankings(effectiveRanked, typeMap);
          const winner = effectiveRanked[0];
          desiredType = typeMap.get(winner.target) || "CNAME";
          if (desiredType === "CNAME") {
            desiredContents = [winner.target];
            detailNote = `均${winner.avg}ms/综${winner.score}`;
            log(`AUTO 最优胜出: [CNAME] ${winner.target} (${detailNote})`);
          } else {
            const topIps = effectiveRanked.filter((r) => typeMap.get(r.target) === "A").slice(0, cfg.ip_count);
            desiredContents = topIps.map((p) => p.target);
            detailNote = topIps.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
            log(`AUTO 最优胜出: [A] ${topIps.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
          }
        } else {
          const first = (cnameList.length > 0 ? cnameList : apiIps)[0];
          desiredType = typeMap.get(first) || "CNAME";
          desiredContents = [first];
          detailNote = "未测速";
          log(`AUTO 未测速直接选用: [${desiredType}] ${first}`);
        }
      }
    } else if (desiredType === "CNAME") {
      const candidates = await fetchCandidateCnames(cfg);
      log(`候选 CNAME (${candidates.length} 个): ${candidates.join(", ")}`);
      if (candidates.length === 0) {
        throw new Error("CNAME 模式下请至少填写一个优选域名或域名列表链接");
      }
      if (candidates.length > 1 && cfg.enable_probe) {
        const ranked = await probeBatch(candidates, false);
        if (ranked.length === 0) {
          throw new Error(`候选 CNAME 均不可达: ${candidates.join(", ")}`);
        }
        const effectiveRanked = applyRerunCooldown(ranked, runState);
        logTopRankings(effectiveRanked, null);
        desiredContents = [effectiveRanked[0].target];
        detailNote = `均${effectiveRanked[0].avg}ms/综${effectiveRanked[0].score}`;
        log(`最优 CNAME: ${effectiveRanked[0].target} (${detailNote})`);
      } else {
        desiredContents = [candidates[0]];
        detailNote = "直写";
        log(`直接选用 CNAME: ${candidates[0]}`);
      }
    } else if (cfg.mode === "MANUAL") {
      const localIsp = await detectLocalIsp();
      const ctIps = parseManualIps(cfg.ct_manual_ips);
      const cmccIps = parseManualIps(cfg.cmcc_manual_ips);
      let manualIps = [];
      if (localIsp === "CMCC") {
        manualIps = cmccIps.length > 0 ? cmccIps : ctIps;
      } else if (localIsp === "CT") {
        manualIps = ctIps.length > 0 ? ctIps : cmccIps;
      } else {
        manualIps = [...new Set([...cmccIps, ...ctIps])];
      }
      log(`MANUAL 仅手动 IP 模式 (${ispLabel(localIsp)})，共 ${manualIps.length} 个候选: ${manualIps.join(", ") || "无"}`);
      if (manualIps.length === 0) {
        throw new Error("MANUAL 模式下请在电信或移动手动 IP 中填写至少一个 IP 或 CIDR 网段");
      }
      if (manualIps.length > 1 && cfg.enable_probe) {
        const ranked = await probeBatch(manualIps, false);
        if (ranked.length === 0) {
          throw new Error("手动候选 IP 本地 443 探测全部失败");
        }
        logTopRankings(ranked, null);
        const picked = ranked.slice(0, cfg.ip_count);
        desiredContents = picked.map((p) => p.target);
        detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
        usedManual = true;
        log(`MANUAL 选出最优 IP: ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
      } else {
        desiredContents = manualIps.slice(0, cfg.ip_count);
        detailNote = "手动直写";
        usedManual = true;
        log(`MANUAL 直接选用 IP: ${desiredContents.join(", ")}`);
      }
    } else {
      const { apiIps } = await fetchCandidateIps(cfg, undefined, false);
      if (apiIps.length === 0) {
        throw new Error("A 模式下未获取到接口候选 IP，请检查 custom_api");
      }
      if (cfg.enable_probe) {
        const ranked = await probeBatch(apiIps, true);
        if (ranked.length === 0) {
          throw new Error("接口候选 IP 本地 443 探测全部失败");
        }
        const effectiveRanked = applyRerunCooldown(ranked, runState);
        logTopRankings(effectiveRanked, null);
        const picked = effectiveRanked.slice(0, cfg.ip_count);
        desiredContents = picked.map((p) => p.target);
        detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
        log(`选出最优 IP: ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
      } else {
        desiredContents = apiIps.slice(0, cfg.ip_count);
        detailNote = "未测速";
        log(`未测速直接选用 IP: ${desiredContents.join(", ")}`);
      }
    }

    const res = await syncDnsheRecords(cfg, subdomainId, desiredType, desiredContents);
    if (desiredContents.length > 0 && !usedManual) {
      saveRunState(fqdn, runState, desiredContents[0]);
    }
    const actionText = res.changed ? "已更新" : "无需变更";
    const msg = `${fqdn} [${desiredType}] -> ${res.summary} (${detailNote})`;
    log(`${actionText}: ${msg}`);
    $notification.post("DNSHE 优选 DNS", actionText, msg);
  } catch (err) {
    const errMsg = err && err.message ? err.message : String(err);
    log(`更新失败: ${errMsg}`);
    $notification.post("DNSHE 优选 DNS 失败", fqdn, errMsg);
  } finally {
    $done();
  }
})();