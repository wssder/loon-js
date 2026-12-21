/**
 * DNSHE 优选 DNS 更新脚本 (适配 Loon 3.5.x + Cloudflare for SaaS)
 * 支持三种模式：
 *   - AUTO 模式：同时拉取候选 CNAME 列表（支持域名或 .txt 链接）与反代/优选 IP 池，统一本地直连 443 测速，谁最优写谁（CNAME 与 A 自动互斥切换）
 *   - CNAME 模式：一键切换单个优选 CNAME，或对多个优选 CNAME / 域名列表链接本地直连测速后自动择优写入
 *   - A 模式：从手动反代 IP 或自定义 API 拉取候选 IPv4，本地直连 443 探测择优写入 A 记录
 * 安全保护：仅操作目标 record_name 的 A / CNAME 记录，绝不触碰 TXT 验证记录。
 */

const DNSHE_API_BASE = "https://api005.dnshe.com/index.php";
const DEFAULT_TTL = 600;
const MIN_LATENCY_MS = 5;
const MAX_LATENCY_MS = 1500;
const PROBE_ROUNDS = 3;
const PROBE_TIMEOUT_MS = 2500;
const API_TIMEOUT_MS = 15000;
const FETCH_TIMEOUT_MS = 12000;
const MAX_CANDIDATES = 25;
const PROBE_CONCURRENCY = 5;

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
    manual_ips: String(parsed.manual_ips || "").trim(),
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

function splitList(text) {
  return String(text || "")
    .split(/[\s,;|]+/)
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
    const parts = trimmed.split(/[,;|]+/);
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
  const domains = [];
  const seen = new Set();
  const addDomain = (host) => {
    if (isValidHostname(host) && !seen.has(host)) {
      seen.add(host);
      domains.push(host);
      return true;
    }
    return false;
  };

  for (const entry of entries) {
    if (isHttpUrl(entry)) {
      log(`正在拉取优选域名列表: ${entry}`);
      try {
        const { body } = await httpRequest("GET", {
          url: entry,
          timeout: FETCH_TIMEOUT_MS,
        });
        const fetched = extractDomainList(body);
        let added = 0;
        for (const host of fetched) {
          if (addDomain(host)) added++;
        }
        log(`域名列表获取: ${fetched.length} 个，去重后新增 ${added} 个`);
      } catch (e) {
        log(`拉取优选域名列表失败 (${entry}): ${e}`);
      }
    } else {
      addDomain(normalizeHostname(entry));
    }
  }

  const sliced = domains.slice(0, MAX_CANDIDATES);
  log(`最终待测候选 CNAME: ${sliced.length} 个`);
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

function probeOnce(target) {
  return new Promise((resolve) => {
    const start = Date.now();
    $httpClient.get(
      {
        url: `https://${target}/cdn-cgi/trace`,
        node: "DIRECT",
        timeout: PROBE_TIMEOUT_MS,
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

async function probeTarget(target) {
  const samples = [];
  let lastReason = "";
  for (let i = 0; i < PROBE_ROUNDS; i++) {
    const res = await probeOnce(target);
    if (res.ok) {
      samples.push(res.latency);
    } else if (res.reason) {
      lastReason = res.reason;
    }
  }
  if (samples.length < 2) {
    log(`测速失败: ${target} (成功 ${samples.length}/${PROBE_ROUNDS}${lastReason ? `, ${lastReason.slice(0, 60)}` : ""})`);
    return { target, ok: false, median: Infinity, jitter: Infinity };
  }
  samples.sort((a, b) => a - b);
  const median = samples[Math.floor(samples.length / 2)];
  const jitter = samples[samples.length - 1] - samples[0];
  const score = Math.round((median + jitter * 0.5) * 10) / 10;
  log(`测速通过: ${target} | 中位 ${median}ms | 抖动 ${jitter}ms | 样本 [${samples.join(",")}]`);
  return { target, ok: true, median, jitter, score };
}

async function probeBatch(targets) {
  log(`开始本地直连 443 测速，共 ${targets.length} 个候选（每项 ${PROBE_ROUNDS} 轮）...`);
  const results = [];
  for (let i = 0; i < targets.length; i += PROBE_CONCURRENCY) {
    const chunk = targets.slice(i, i + PROBE_CONCURRENCY);
    const chunkRes = await Promise.all(chunk.map((t) => probeTarget(t)));
    results.push(...chunkRes);
  }
  const passed = results.filter((r) => r.ok).sort((a, b) => a.score - b.score);
  log(`测速完成：可用 ${passed.length}/${targets.length}`);
  return passed;
}

async function fetchCandidateIps(cfg) {
  let ips = extractIpv4List(cfg.manual_ips);
  if (ips.length > 0) {
    log(`手动候选 IP: ${ips.length} 个`);
  }
  if (cfg.custom_api) {
    log(`正在拉取优选 IP 接口: ${cfg.custom_api}`);
    try {
      const { body } = await httpRequest("GET", {
        url: cfg.custom_api,
        timeout: FETCH_TIMEOUT_MS,
      });
      const apiIps = extractIpv4List(body);
      const seen = new Set(ips);
      let added = 0;
      for (const ip of apiIps) {
        if (!seen.has(ip)) {
          seen.add(ip);
          ips.push(ip);
          added++;
        }
      }
      log(`接口获取 IP: ${apiIps.length} 个，去重后新增 ${added} 个`);
    } catch (e) {
      log(`拉取 custom_api 失败: ${e}`);
    }
  }
  const sliced = ips.slice(0, MAX_CANDIDATES);
  log(`最终待测候选 IP: ${sliced.length} 个`);
  return sliced;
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

    const subdomainId = await resolveSubdomainId(cfg);
    let desiredType = cfg.mode === "A" ? "A" : "CNAME";
    let desiredContents = [];
    let detailNote = "";

    if (cfg.mode === "AUTO") {
      const cnameCandidates = await fetchCandidateCnames(cfg);
      const ipCandidates = await fetchCandidateIps(cfg);
      const typeMap = new Map();
      cnameCandidates.forEach((c) => typeMap.set(c, "CNAME"));
      ipCandidates.forEach((ip) => typeMap.set(ip, "A"));
      const allTargets = [...typeMap.keys()];
      log(`AUTO 混合候选: CNAME ${cnameCandidates.length} 个 + IP ${ipCandidates.length} 个`);
      if (allTargets.length === 0) {
        throw new Error("AUTO 模式下未提供任何候选 CNAME 或 IP");
      }
      if (cfg.enable_probe) {
        const ranked = await probeBatch(allTargets);
        if (ranked.length === 0) {
          throw new Error("全部候选 CNAME 和 IP 本地 443 探测均失败");
        }
        const winner = ranked[0];
        desiredType = typeMap.get(winner.target) || "CNAME";
        if (desiredType === "CNAME") {
          desiredContents = [winner.target];
          detailNote = `${winner.median}ms`;
          log(`AUTO 最优胜出: [CNAME] ${winner.target} (${detailNote})`);
        } else {
          const topIps = ranked.filter((r) => typeMap.get(r.target) === "A").slice(0, cfg.ip_count);
          desiredContents = topIps.map((p) => p.target);
          detailNote = topIps.map((p) => `${p.median}ms`).join("/");
          log(`AUTO 最优胜出: [A] ${topIps.map((p) => `${p.target}(${p.median}ms)`).join(", ")}`);
        }
      } else {
        const first = allTargets[0];
        desiredType = typeMap.get(first) || "CNAME";
        desiredContents = [first];
        detailNote = "未测速";
        log(`AUTO 未测速直接选用: [${desiredType}] ${first}`);
      }
    } else if (desiredType === "CNAME") {
      const candidates = await fetchCandidateCnames(cfg);
      log(`候选 CNAME (${candidates.length} 个): ${candidates.join(", ")}`);
      if (candidates.length === 0) {
        throw new Error("CNAME 模式下请至少填写一个优选域名或域名列表链接");
      }
      if (candidates.length > 1 && cfg.enable_probe) {
        const ranked = await probeBatch(candidates);
        if (ranked.length === 0) {
          throw new Error(`候选 CNAME 均不可达: ${candidates.join(", ")}`);
        }
        desiredContents = [ranked[0].target];
        detailNote = `${ranked[0].median}ms`;
        log(`最优 CNAME: ${ranked[0].target} (${detailNote})`);
      } else {
        desiredContents = [candidates[0]];
        detailNote = "直写";
        log(`直接选用 CNAME: ${candidates[0]}`);
      }
    } else {
      const candidates = await fetchCandidateIps(cfg);
      if (candidates.length === 0) {
        throw new Error("A 模式下未获取到候选 IP，请检查 custom_api 或 manual_ips");
      }
      if (cfg.enable_probe) {
        const ranked = await probeBatch(candidates);
        if (ranked.length === 0) {
          throw new Error("候选 IP 本地 443 探测全部失败");
        }
        const picked = ranked.slice(0, cfg.ip_count);
        desiredContents = picked.map((p) => p.target);
        detailNote = picked.map((p) => `${p.median}ms`).join("/");
        log(`选出最优 IP: ${picked.map((p) => `${p.target}(${p.median}ms)`).join(", ")}`);
      } else {
        desiredContents = candidates.slice(0, cfg.ip_count);
        detailNote = "未测速";
        log(`未测速直接选用 IP: ${desiredContents.join(", ")}`);
      }
    }

    const res = await syncDnsheRecords(cfg, subdomainId, desiredType, desiredContents);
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