/**
 * DNSHE 优选 DNS 更新脚本 (适配 Loon 3.5.x + Cloudflare for SaaS)
 * 支持四模式：
 *   - AUTO 模式：按本地直连运营商（电信/移动/联通）严格分级执行：
 *       1) 优先级 1：当前运营商自测 IP/网段（参与短时重跑避让，全避让后顺延至优先级 2）
 *       2) 优先级 2：当前运营商优选池（先测域名 CNAME，域名全不通再测 IP）
 *       3) 三网通用兜底：仅在当前运营商 P1/P2 全部不可用（或未识别运营商）时生效（同样先测域名再测 IP，最后才回退 custom_api）
 *   - CNAME 模式：仅测当前运营商 P2 + 通用兜底中的域名
 *   - A 模式：仅测接口 IP（custom_api 留空时测当前运营商 P2 + 通用兜底中的 IP）
 *   - MANUAL 模式：仅测当前运营商 P1 自测 IP/网段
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

const DEFAULT_CT_P2 =
  "53.fs1.hubspotusercontent-na1.net,cfyx.aliyun.20237737.xyz,hfqek.cf.3666888.xyz,www.shopify.com,www.wto.org,162.159.60.59,104.18.39.78,104.18.32.213,172.64.153.226,104.18.40.77";
const DEFAULT_CMCC_P2 =
  "www.shopify.com,wppaunz.com,53.fs1.hubspotusercontent-na1.net,www.ntu.edu.sg,www.wto.org,104.18.32.213,162.159.60.59,172.64.153.226";
const DEFAULT_CU_P2 =
  "cfyx.aliyun.20237737.xyz,cf.777791.xyz,cmcc.vvvv.ee,chinwa.cf.090227.xyz,www.acces-maroc.ma,cf.vvhan.com,104.18.39.78,104.18.40.77";
const DEFAULT_FALLBACK =
  "cfyx.aliyun.20237737.xyz,53.fs1.hubspotusercontent-na1.net,www.shopify.com,cf.777791.xyz,104.18.32.213,162.159.60.59";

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

  const pickStr = (primary, legacy, defVal = "") => {
    if (primary !== undefined && primary !== null) return String(primary).trim();
    if (legacy !== undefined && legacy !== null) return String(legacy).trim();
    return defVal;
  };

  return {
    mode: String(parsed.mode || "AUTO").trim().toUpperCase(),
    ct_p1_ips: pickStr(parsed.ct_p1_ips, parsed.ct_manual_ips !== undefined ? parsed.ct_manual_ips : parsed.manual_ips, ""),
    ct_p2_targets: pickStr(parsed.ct_p2_targets, undefined, DEFAULT_CT_P2),
    cmcc_p1_ips: pickStr(parsed.cmcc_p1_ips, parsed.cmcc_manual_ips, ""),
    cmcc_p2_targets: pickStr(parsed.cmcc_p2_targets, undefined, DEFAULT_CMCC_P2),
    cu_p1_ips: pickStr(parsed.cu_p1_ips, parsed.cu_manual_ips, ""),
    cu_p2_targets: pickStr(parsed.cu_p2_targets, undefined, DEFAULT_CU_P2),
    fallback_targets: pickStr(parsed.fallback_targets, parsed.cname_target, DEFAULT_FALLBACK),
    custom_api: String(parsed.custom_api || "").trim(),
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

function getCarrierConfig(cfg, isp) {
  if (isp === "CT") {
    return { label: "电信 (CT)", p1Raw: cfg.ct_p1_ips, p2Raw: cfg.ct_p2_targets };
  }
  if (isp === "CMCC") {
    return { label: "移动 (CMCC)", p1Raw: cfg.cmcc_p1_ips, p2Raw: cfg.cmcc_p2_targets };
  }
  if (isp === "CU") {
    return { label: "联通 (CU)", p1Raw: cfg.cu_p1_ips, p2Raw: cfg.cu_p2_targets };
  }
  return null;
}

function getLocalWifiSsid() {
  try {
    if (typeof $network !== "undefined" && $network && $network.wifi && $network.wifi.ssid) {
      return String($network.wifi.ssid).trim();
    }
  } catch (_) {}
  return "";
}

async function detectLocalNetwork() {
  const ssid = getLocalWifiSsid();
  const netType = ssid ? `wifi:${ssid}` : "cell";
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
        const netSig = `${isp}|${netType}`;
        log(`本地直连运营商识别成功 (${p.name}): ${ispLabel(isp)}${ssid ? ` | Wi-Fi ${ssid}` : " | 蜂窝网络"}`);
        return { isp, ssid, networkSig: netSig };
      }
    } catch (e) {
      log(`运营商识别请求失败 (${p.name}): ${e}`);
    }
  }
  const fallbackSig = ssid ? `UNKNOWN|${netType}` : "";
  log(`未能识别本地运营商，将直接使用三网通用兜底`);
  return { isp: null, ssid, networkSig: fallbackSig };
}

async function detectLocalIsp() {
  const net = await detectLocalNetwork();
  return net.isp;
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

async function parseMixedTargets(text) {
  const entries = splitList(text);
  const directDomains = [];
  const domainSeen = new Set();
  const directIps = [];
  const ipSeen = new Set();
  const urlEntries = [];

  const addDomain = (host) => {
    if (isValidHostname(host) && !domainSeen.has(host)) {
      domainSeen.add(host);
      directDomains.push(host);
    }
  };
  const addIp = (ip) => {
    if (isValidIpv4(ip) && !ipSeen.has(ip)) {
      ipSeen.add(ip);
      directIps.push(ip);
    }
  };

  for (const entry of entries) {
    if (isHttpUrl(entry)) {
      urlEntries.push(entry);
      continue;
    }
    const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(entry);
    if (cidr) {
      const sampled = sampleCidrIps(cidr[1], cidr[2], MANUAL_CIDR_SAMPLE);
      if (sampled.length > 0) {
        log(`候选 IP 段 ${entry} 随机抽样 ${sampled.length} 个: ${sampled.join(", ")}`);
        sampled.forEach(addIp);
      }
      continue;
    }
    const ipMatch = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:#.*)?$/.exec(entry);
    if (ipMatch && isValidIpv4(ipMatch[1])) {
      addIp(ipMatch[1]);
      continue;
    }
    const host = normalizeHostname(entry);
    if (isValidHostname(host)) {
      addDomain(host);
    }
  }

  const fetchedDomainBuckets = [];
  const fetchedIpBuckets = [];
  if (urlEntries.length > 0) {
    await Promise.all(
      urlEntries.map(async (url) => {
        log(`正在拉取优选列表: ${url}`);
        try {
          const { body } = await httpRequest("GET", {
            url,
            timeout: FETCH_TIMEOUT_MS,
          });
          const dList = extractDomainList(body).slice(0, MAX_PER_SOURCE);
          const iList = extractIpv4List(body).slice(0, MAX_PER_SOURCE);
          log(`列表获取 (${url}): 域名 ${dList.length} 个, IP ${iList.length} 个`);
          if (dList.length > 0) fetchedDomainBuckets.push(dList);
          if (iList.length > 0) fetchedIpBuckets.push(iList);
        } catch (e) {
          log(`拉取优选列表失败 (${url}): ${e}`);
        }
      })
    );
  }

  const domains = interleaveLists([directDomains, ...fetchedDomainBuckets]).slice(0, MAX_CNAME_FINAL);
  const ips = interleaveLists([directIps, ...fetchedIpBuckets]).slice(0, PRE_PROBE_MAX_POOL);
  return { domains, ips };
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

async function fetchCandidateIps(cfg, preDetectedIsp = undefined) {
  const urls = splitList(cfg.custom_api).filter(isHttpUrl);
  if (urls.length === 0) return [];
  const localIsp =
    preDetectedIsp !== undefined ? preDetectedIsp : await detectLocalIsp();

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

  let apiCombined = [...new Set([...matched, ...untagged])];
  if (apiCombined.length === 0 && other.length > 0) {
    log(`当前运营商无匹配 IP，回退使用其他运营商候选 (${other.length} 个)`);
    apiCombined = [...new Set(other)];
  }
  const apiIps = apiCombined.slice(0, PRE_PROBE_MAX_POOL);
  log(`接口候选 IP 汇总: ${apiIps.length} 个`);
  return apiIps;
}

function getStateKey(fqdn) {
  return `dnshe_optimal_state_${fqdn}`;
}

function loadRunState(fqdn, currentNetSig = "") {
  const now = Date.now();
  const empty = { lastRunAt: 0, lastWinner: "", lastNetworkSig: "", lastSuccess: true, cooldowns: {}, prevCooldowns: {}, isShortRerun: false };
  if (typeof $persistentStore === "undefined" || !$persistentStore.read) return empty;
  try {
    const raw = $persistentStore.read(getStateKey(fqdn));
    if (!raw) return empty;
    const parsed = JSON.parse(raw);
    const lastRunAt = Number(parsed.lastRunAt || 0);
    const lastWinner = String(parsed.lastWinner || "");
    const lastNetworkSig = String(parsed.lastNetworkSig || "");
    const lastSuccess = parsed.lastSuccess !== false;

    if (currentNetSig && lastNetworkSig && currentNetSig !== lastNetworkSig) {
      log(`检测到网络已更换 (${lastNetworkSig} -> ${currentNetSig})，本次不触发短时避让，保留全部候选测速`);
      return { lastRunAt, lastWinner: "", lastNetworkSig: currentNetSig, lastSuccess: true, cooldowns: {}, prevCooldowns: {}, isShortRerun: false };
    }

    const prevCooldowns = {};
    const src = parsed && parsed.cooldowns && typeof parsed.cooldowns === "object" ? parsed.cooldowns : {};
    for (const k of Object.keys(src)) {
      if (Number(src[k]) > now) prevCooldowns[k] = Number(src[k]);
    }
    const isShortRerun = lastRunAt > 0 && now - lastRunAt <= SHORT_RERUN_WINDOW_MS;
    if (!isShortRerun) {
      return { lastRunAt, lastWinner, lastNetworkSig: currentNetSig || lastNetworkSig, lastSuccess: true, cooldowns: {}, prevCooldowns: {}, isShortRerun: false };
    }

    const activeCooldowns = { ...prevCooldowns };
    if (!lastSuccess) {
      const keptCount = Object.keys(activeCooldowns).length;
      if (keptCount > 0) {
        log(`上次运行失败，该次避让未生效，保留此前 ${keptCount} 个有效避让记录`);
      } else {
        log(`上次运行失败，该次避让未生效，保留全部候选测速`);
      }
      return {
        lastRunAt,
        lastWinner: "",
        lastNetworkSig: currentNetSig || lastNetworkSig,
        lastSuccess: false,
        cooldowns: activeCooldowns,
        prevCooldowns,
        isShortRerun: keptCount > 0,
      };
    }

    if (lastWinner && !(activeCooldowns[lastWinner] > now)) {
      activeCooldowns[lastWinner] = now + COOLDOWN_MS;
      log(`同网络短时重复运行，直接避让上一轮节点 ${lastWinner}（30 分钟内不再测速）`);
    }
    return {
      lastRunAt,
      lastWinner,
      lastNetworkSig: currentNetSig || lastNetworkSig,
      lastSuccess: true,
      cooldowns: activeCooldowns,
      prevCooldowns,
      isShortRerun: true,
    };
  } catch (_) {
    return empty;
  }
}

function filterOutCooldown(targets, runState, label, allowEmpty = true) {
  if (!runState || !runState.isShortRerun || targets.length === 0) return targets;
  const now = Date.now();
  const filtered = targets.filter((t) => !(runState.cooldowns[t] > now));
  const skippedCount = targets.length - filtered.length;
  if (skippedCount > 0) {
    if (filtered.length > 0) {
      log(`测速前避让(${label}): 已跳过 ${skippedCount} 个近期节点，剩余 ${filtered.length} 个`);
      return filtered;
    }
    if (allowEmpty) {
      log(`测速前避让(${label}): 候选全部在避让期内，顺延至下一优先级`);
      return [];
    }
    log(`测速前避让(${label}): 候选全部在避让期内，保留原列表兜底`);
  }
  return targets;
}

function saveRunState(fqdn, runState, winnerTarget, networkSig = "", success = true) {
  if (typeof $persistentStore === "undefined" || !$persistentStore.write) return;
  try {
    const now = Date.now();
    let preservedCooldowns = {};
    let prevNetworkSig = (runState && runState.lastNetworkSig) || "";
    if (success) {
      preservedCooldowns = (runState && runState.cooldowns) || {};
    } else if (runState && runState.prevCooldowns) {
      preservedCooldowns = runState.prevCooldowns;
    } else if ($persistentStore.read) {
      const raw = $persistentStore.read(getStateKey(fqdn));
      if (raw) {
        const parsed = JSON.parse(raw);
        if (!prevNetworkSig && parsed && parsed.lastNetworkSig) {
          prevNetworkSig = String(parsed.lastNetworkSig);
        }
        const src = parsed && parsed.cooldowns && typeof parsed.cooldowns === "object" ? parsed.cooldowns : {};
        for (const k of Object.keys(src)) {
          if (Number(src[k]) > now) preservedCooldowns[k] = Number(src[k]);
        }
      }
    }
    const data = {
      lastRunAt: now,
      lastWinner: success ? String(winnerTarget || "") : "",
      lastNetworkSig: String(networkSig || prevNetworkSig || ""),
      lastSuccess: Boolean(success),
      cooldowns: preservedCooldowns,
    };
    $persistentStore.write(JSON.stringify(data), getStateKey(fqdn));
  } catch (_) {
    // Ignore store errors
  }
}

async function trySelectDomainsThenIps(rawText, cfg, runState, stageLabel, allowEmptyCooldown = true) {
  const { domains, ips } = await parseMixedTargets(rawText);
  if (domains.length === 0 && ips.length === 0) {
    log(`${stageLabel}: 未配置候选域名或 IP，跳过`);
    return null;
  }

  const domainCandidates = filterOutCooldown(domains, runState, `${stageLabel} 域名`, allowEmptyCooldown);
  if (domainCandidates.length > 0) {
    log(`${stageLabel} 优先测速域名（共 ${domainCandidates.length} 个）`);
    if (cfg.enable_probe) {
      const rankedDomains = await probeBatch(domainCandidates, false);
      if (rankedDomains.length > 0) {
        logTopRankings(rankedDomains, null);
        const winner = rankedDomains[0];
        const detailNote = `均${winner.avg}ms/综${winner.score}`;
        log(`${stageLabel} 域名可用，直接采用: [CNAME] ${winner.target} (${detailNote})`);
        return { desiredType: "CNAME", desiredContents: [winner.target], detailNote };
      }
      log(`${stageLabel} 域名均不可达，继续测试同级 IP...`);
    } else {
      log(`${stageLabel} 未测速直接采用域名: [CNAME] ${domainCandidates[0]}`);
      return { desiredType: "CNAME", desiredContents: [domainCandidates[0]], detailNote: `${stageLabel}域名直写` };
    }
  }

  const ipCandidates = filterOutCooldown(ips, runState, `${stageLabel} IP`, allowEmptyCooldown);
  if (ipCandidates.length > 0) {
    log(`${stageLabel} 测速 IP（共 ${ipCandidates.length} 个）`);
    if (cfg.enable_probe) {
      const rankedIps = await probeBatch(ipCandidates, true);
      if (rankedIps.length > 0) {
        logTopRankings(rankedIps, null);
        const picked = rankedIps.slice(0, cfg.ip_count);
        const detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
        log(`${stageLabel} IP 可用，采用: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
        return { desiredType: "A", desiredContents: picked.map((p) => p.target), detailNote };
      }
      log(`${stageLabel} IP 均不可达`);
    } else {
      const pickedIps = ipCandidates.slice(0, cfg.ip_count);
      log(`${stageLabel} 未测速直接采用 IP: [A] ${pickedIps.join(", ")}`);
      return { desiredType: "A", desiredContents: pickedIps, detailNote: `${stageLabel}IP直写` };
    }
  }

  return null;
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
  let localNet = { isp: null, ssid: "", networkSig: "" };
  let runState = null;
  try {
    if (!cfg.api_key || !cfg.api_secret) {
      throw new Error("请在插件参数中填写 DNSHE 的 api_key 和 api_secret");
    }

    localNet = await detectLocalNetwork();
    const localIsp = localNet.isp;
    runState = loadRunState(fqdn, localNet.networkSig);
    const subdomainId = await resolveSubdomainId(cfg);
    let desiredType = (cfg.mode === "A" || cfg.mode === "MANUAL") ? "A" : "CNAME";
    let desiredContents = [];
    let detailNote = "";
    let usedManual = false;

    if (cfg.mode === "AUTO") {
      const carrier = getCarrierConfig(cfg, localIsp);
      let autoHandled = false;
      let rawP1Ips = [];

      if (carrier) {
        // 优先级 1：当前运营商自测 IP / 网段（参与短时避让，全避让后顺延至优先级 2）
        rawP1Ips = parseManualIps(carrier.p1Raw);
        if (rawP1Ips.length > 0) {
          const p1Ips = filterOutCooldown(rawP1Ips, runState, `AUTO ${carrier.label} 优先级 1`, true);
          if (p1Ips.length > 0) {
            log(`AUTO ${carrier.label} 优先级 1 (自测 IP/网段，共 ${p1Ips.length} 个)`);
            if (cfg.enable_probe) {
              const rankedP1 = await probeBatch(p1Ips, false);
              if (rankedP1.length > 0) {
                logTopRankings(rankedP1, null);
                const picked = rankedP1.slice(0, cfg.ip_count);
                desiredType = "A";
                desiredContents = picked.map((p) => p.target);
                detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
                log(`AUTO ${carrier.label} 优先级 1 可用，直接采用: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
                autoHandled = true;
              } else {
                log(`AUTO ${carrier.label} 优先级 1 均不可达，自动进入优先级 2...`);
              }
            } else {
              desiredType = "A";
              desiredContents = p1Ips.slice(0, cfg.ip_count);
              detailNote = `${carrier.label}P1直写`;
              log(`AUTO ${carrier.label} 未测速直接采用优先级 1: [A] ${desiredContents.join(", ")}`);
              autoHandled = true;
            }
          }
        } else {
          log(`AUTO ${carrier.label} 未填写优先级 1 自测 IP，直接进入优先级 2`);
        }

        // 优先级 2：当前运营商优选池（先测域名，域名全不通/全避让再测 IP）
        if (!autoHandled) {
          const p2Res = await trySelectDomainsThenIps(
            carrier.p2Raw,
            cfg,
            runState,
            `AUTO ${carrier.label} 优先级 2`,
            true
          );
          if (p2Res) {
            desiredType = p2Res.desiredType;
            desiredContents = p2Res.desiredContents;
            detailNote = p2Res.detailNote;
            autoHandled = true;
          } else {
            log(`AUTO ${carrier.label} 优先级 2 全部不可用或已在避让期，回退到三网通用兜底...`);
          }
        }
      }

      // 三网通用兜底：仅在当前运营商 P1+P2 全失效或全避让（或未识别运营商）时生效
      if (!autoHandled) {
        const fbRes = await trySelectDomainsThenIps(
          cfg.fallback_targets,
          cfg,
          runState,
          "AUTO 三网通用兜底",
          true
        );
        if (fbRes) {
          desiredType = fbRes.desiredType;
          desiredContents = fbRes.desiredContents;
          detailNote = fbRes.detailNote;
          autoHandled = true;
        }
      }

      // 额外优选 IP 接口（仅联通 CU 专属）
      if (!autoHandled && localIsp === "CU") {
        const apiIps = filterOutCooldown(await fetchCandidateIps(cfg, localIsp), runState, "联通额外接口 IP");
        if (apiIps.length > 0) {
          if (cfg.enable_probe) {
            const rankedApi = await probeBatch(apiIps, true);
            if (rankedApi.length > 0) {
              logTopRankings(rankedApi, null);
              const picked = rankedApi.slice(0, cfg.ip_count);
              desiredType = "A";
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              log(`AUTO 联通额外接口胜出: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
              autoHandled = true;
            }
          } else {
            desiredType = "A";
            desiredContents = apiIps.slice(0, cfg.ip_count);
            detailNote = "联通接口直写";
            log(`AUTO 未测速采用联通额外接口: [A] ${desiredContents.join(", ")}`);
            autoHandled = true;
          }
        }
      } else if (!autoHandled && cfg.custom_api) {
        log(`AUTO 当前为 ${ispLabel(localIsp)}，额外优选 IP 接口仅限联通 (CU) 使用，跳过`);
      }

      // 全部层级均被避让时的最终兜底（保留原列表重测，避免无节点可用）
      if (!autoHandled && runState.isShortRerun) {
        log(`AUTO 全部候选均在避让期内，取消避让限制重测兜底...`);
        if (carrier && rawP1Ips.length > 0) {
          if (cfg.enable_probe) {
            const rankedP1 = await probeBatch(rawP1Ips, false);
            if (rankedP1.length > 0) {
              logTopRankings(rankedP1, null);
              const picked = rankedP1.slice(0, cfg.ip_count);
              desiredType = "A";
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              log(`AUTO 取消避让兜底采用优先级 1: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
              autoHandled = true;
            }
          } else {
            desiredType = "A";
            desiredContents = rawP1Ips.slice(0, cfg.ip_count);
            detailNote = `${carrier.label}P1兜底直写`;
            autoHandled = true;
          }
        }
        if (!autoHandled) {
          const noCooldown = { ...runState, isShortRerun: false };
          const rawAll = carrier ? `${carrier.p2Raw},${cfg.fallback_targets}` : cfg.fallback_targets;
          const retryRes = await trySelectDomainsThenIps(rawAll, cfg, noCooldown, "AUTO 取消避让兜底", false);
          if (retryRes) {
            desiredType = retryRes.desiredType;
            desiredContents = retryRes.desiredContents;
            detailNote = retryRes.detailNote;
            autoHandled = true;
          }
        }
      }

      if (!autoHandled) {
        throw new Error("AUTO 模式下当前运营商 P1/P2 与三网通用兜底均不可达");
      }
    } else if (desiredType === "CNAME") {
      const carrier = getCarrierConfig(cfg, localIsp);
      let cnameHandled = false;
      let rawP2Domains = [];
      let rawFbDomains = [];

      const pickDomainList = async (list, label) => {
        if (list.length === 0) return false;
        log(`${label} (${list.length} 个): ${list.join(", ")}`);
        if (list.length > 1 && cfg.enable_probe) {
          const ranked = await probeBatch(list, false);
          if (ranked.length === 0) {
            log(`${label} 均不可达`);
            return false;
          }
          logTopRankings(ranked, null);
          desiredContents = [ranked[0].target];
          detailNote = `均${ranked[0].avg}ms/综${ranked[0].score}`;
          log(`最优 CNAME: ${ranked[0].target} (${detailNote})`);
          return true;
        }
        desiredContents = [list[0]];
        detailNote = "直写";
        log(`直接选用 CNAME: ${list[0]}`);
        return true;
      };

      if (carrier) {
        rawP2Domains = (await parseMixedTargets(carrier.p2Raw)).domains;
        const p2Domains = filterOutCooldown(rawP2Domains, runState, `CNAME ${carrier.label} P2 域名`, true);
        if (await pickDomainList(p2Domains, `CNAME ${carrier.label} P2 域名`)) {
          cnameHandled = true;
        }
      }

      if (!cnameHandled) {
        rawFbDomains = (await parseMixedTargets(cfg.fallback_targets)).domains;
        const fbDomains = filterOutCooldown(rawFbDomains, runState, "CNAME 三网通用兜底域名", true);
        if (await pickDomainList(fbDomains, "CNAME 三网通用兜底域名")) {
          cnameHandled = true;
        }
      }

      if (!cnameHandled && runState.isShortRerun) {
        const allDomains = [...new Set([...rawP2Domains, ...rawFbDomains])];
        if (allDomains.length > 0) {
          log(`CNAME 全部候选域名均在避让期内，取消避让限制重测兜底（共 ${allDomains.length} 个）...`);
          if (await pickDomainList(allDomains, "CNAME 取消避让兜底域名")) {
            cnameHandled = true;
          }
        }
      }

      if (!cnameHandled) {
        throw new Error("CNAME 模式下未找到可用优选域名，请检查 P2 或通用兜底配置");
      }
    } else if (cfg.mode === "MANUAL") {
      const ctIps = parseManualIps(cfg.ct_p1_ips);
      const cmccIps = parseManualIps(cfg.cmcc_p1_ips);
      const cuIps = parseManualIps(cfg.cu_p1_ips);
      const allP1 = [...new Set([...cmccIps, ...ctIps, ...cuIps])];
      let manualIps = [];
      if (localIsp === "CMCC") {
        manualIps = cmccIps.length > 0 ? cmccIps : allP1;
      } else if (localIsp === "CT") {
        manualIps = ctIps.length > 0 ? ctIps : allP1;
      } else if (localIsp === "CU") {
        manualIps = cuIps.length > 0 ? cuIps : allP1;
      } else {
        manualIps = allP1;
      }
      log(`MANUAL 仅 P1 自测 IP 模式 (${ispLabel(localIsp)})，共 ${manualIps.length} 个候选: ${manualIps.join(", ") || "无"}`);
      if (manualIps.length === 0) {
        throw new Error("MANUAL 模式下请在电信/移动/联通 P1 中填写至少一个 IP 或 CIDR 网段");
      }
      if (manualIps.length > 1 && cfg.enable_probe) {
        const ranked = await probeBatch(manualIps, false);
        if (ranked.length === 0) {
          throw new Error("P1 自测 IP 本地 443 探测全部失败");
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
      const carrier = getCarrierConfig(cfg, localIsp);
      let aHandled = false;
      let rawP2Ips = [];
      let rawFbIps = [];

      if (carrier) {
        const p2Parsed = await parseMixedTargets(carrier.p2Raw);
        rawP2Ips = p2Parsed.ips;
        const p2Ips = filterOutCooldown(rawP2Ips, runState, `A ${carrier.label} P2 IP`, true);
        if (p2Ips.length > 0) {
          log(`A 模式优先测速 ${carrier.label} P2 IP（共 ${p2Ips.length} 个）`);
          if (cfg.enable_probe) {
            const rankedP2 = await probeBatch(p2Ips, true);
            if (rankedP2.length > 0) {
              logTopRankings(rankedP2, null);
              const picked = rankedP2.slice(0, cfg.ip_count);
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              log(`A 模式 ${carrier.label} P2 IP 可用，采用: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
              aHandled = true;
            } else {
              log(`A 模式 ${carrier.label} P2 IP 均不可达，继续尝试通用兜底 IP...`);
            }
          } else {
            desiredContents = p2Ips.slice(0, cfg.ip_count);
            detailNote = `${carrier.label}P2直写`;
            log(`A 模式未测速采用 ${carrier.label} P2 IP: [A] ${desiredContents.join(", ")}`);
            aHandled = true;
          }
        }
      }

      if (!aHandled) {
        const fbParsed = await parseMixedTargets(cfg.fallback_targets);
        rawFbIps = fbParsed.ips;
        const fbIps = filterOutCooldown(rawFbIps, runState, "A 通用兜底 IP", true);
        if (fbIps.length > 0) {
          log(`A 模式测速三网通用兜底 IP（共 ${fbIps.length} 个）`);
          if (cfg.enable_probe) {
            const rankedFb = await probeBatch(fbIps, true);
            if (rankedFb.length > 0) {
              logTopRankings(rankedFb, null);
              const picked = rankedFb.slice(0, cfg.ip_count);
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              log(`A 模式通用兜底 IP 可用，采用: [A] ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
              aHandled = true;
            } else {
              log(`A 模式通用兜底 IP 均不可达`);
            }
          } else {
            desiredContents = fbIps.slice(0, cfg.ip_count);
            detailNote = "通用兜底IP直写";
            log(`A 模式未测速采用通用兜底 IP: [A] ${desiredContents.join(", ")}`);
            aHandled = true;
          }
        }
      }

      // 额外优选 IP 接口（仅联通 CU 专属）
      if (!aHandled && localIsp === "CU") {
        const apiIps = filterOutCooldown(await fetchCandidateIps(cfg, localIsp), runState, "A 联通额外接口 IP");
        if (apiIps.length > 0) {
          if (cfg.enable_probe) {
            const ranked = await probeBatch(apiIps, true);
            if (ranked.length > 0) {
              logTopRankings(ranked, null);
              const picked = ranked.slice(0, cfg.ip_count);
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              log(`A 模式联通额外接口选出最优 IP: ${picked.map((p) => `${p.target}(均${p.avg}ms/综${p.score})`).join(", ")}`);
              aHandled = true;
            }
          } else {
            desiredContents = apiIps.slice(0, cfg.ip_count);
            detailNote = "联通接口IP直写";
            log(`A 模式未测速选用联通额外接口 IP: ${desiredContents.join(", ")}`);
            aHandled = true;
          }
        }
      } else if (!aHandled && cfg.custom_api) {
        log(`A 模式当前为 ${ispLabel(localIsp)}，额外优选 IP 接口仅限联通 (CU) 使用，跳过`);
      }

      // 全部候选均在避让期时的最终兜底
      if (!aHandled && runState.isShortRerun) {
        const allIps = [...new Set([...rawP2Ips, ...rawFbIps])];
        if (allIps.length > 0) {
          log(`A 模式全部候选 IP 均在避让期内，取消避让限制重测兜底（共 ${allIps.length} 个）...`);
          if (cfg.enable_probe) {
            const ranked = await probeBatch(allIps, true);
            if (ranked.length > 0) {
              logTopRankings(ranked, null);
              const picked = ranked.slice(0, cfg.ip_count);
              desiredContents = picked.map((p) => p.target);
              detailNote = picked.map((p) => `均${p.avg}ms/综${p.score}`).join("/");
              aHandled = true;
            }
          } else {
            desiredContents = allIps.slice(0, cfg.ip_count);
            detailNote = "取消避让兜底直写";
            aHandled = true;
          }
        }
      }

      if (!aHandled) {
        throw new Error("A 模式下全部可用候选 IP 探测均失败");
      }
    }

    const res = await syncDnsheRecords(cfg, subdomainId, desiredType, desiredContents);
    if (desiredContents.length > 0) {
      if (usedManual) {
        saveRunState(fqdn, { cooldowns: {} }, "", localNet.networkSig, true);
      } else {
        saveRunState(fqdn, runState, desiredContents[0], localNet.networkSig, true);
      }
    }
    const actionText = res.changed ? "已更新" : "无需变更";
    const msg = `${fqdn} [${desiredType}] -> ${res.summary} (${detailNote})`;
    log(`${actionText}: ${msg}`);
    $notification.post("DNSHE 优选 DNS", actionText, msg);
  } catch (err) {
    saveRunState(fqdn, runState, "", localNet.networkSig, false);
    const errMsg = err && err.message ? err.message : String(err);
    log(`更新失败: ${errMsg}`);
    $notification.post("DNSHE 优选 DNS 失败", fqdn, errMsg);
  } finally {
    $done();
  }
})();