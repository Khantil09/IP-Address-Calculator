/**
 * IPv4 Address and Subnet Calculator + Domain <-> IPv4/IPv6 Converter
 */

function intToIp(num) {
  const unsigned = num >>> 0;
  return [
    (unsigned >>> 24) & 255,
    (unsigned >>> 16) & 255,
    (unsigned >>> 8) & 255,
    unsigned & 255,
  ].join(".");
}

function octetsToInt(octets) {
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

function prefixToMaskInt(prefix) {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

function intToBinary32(num) {
  return (num >>> 0).toString(2).padStart(32, "0");
}

function formatNumber(value) {
  return value.toLocaleString("en-US");
}

function classifyIpScope(octets) {
  const [a, b] = octets;
  if (a === 10) return "Private (RFC 1918)";
  if (a === 172 && b >= 16 && b <= 31) return "Private (RFC 1918)";
  if (a === 192 && b === 168) return "Private (RFC 1918)";
  if (a === 127) return "Loopback";
  if (a === 169 && b === 254) return "Link-Local (APIPA)";
  if (a === 100 && b >= 64 && b <= 127) return "Shared / CGNAT (RFC 6598)";
  if (a === 0) return "This Network (0.0.0.0/8)";
  if (a >= 224 && a <= 239) return "Multicast (Class D)";
  if (a >= 240) return "Reserved (Class E)";
  return "Public IPv4";
}

function validateOctets(ipPart) {
  const octetStrings = ipPart.split(".");
  if (octetStrings.length !== 4) {
    return {
      valid: false,
      error: `IPv4 address "${ipPart}" must have exactly 4 octets separated by dots.`,
    };
  }

  const octets = [];
  for (let i = 0; i < octetStrings.length; i += 1) {
    const token = octetStrings[i];
    if (!/^\d+$/.test(token)) {
      return {
        valid: false,
        error: `Octet ${i + 1} ("${token}") is not a valid non-negative integer.`,
      };
    }
    if (token.length > 1 && token.startsWith("0")) {
      return {
        valid: false,
        error: `Octet ${i + 1} ("${token}") cannot have leading zeros.`,
      };
    }
    const num = Number(token);
    if (num < 0 || num > 255) {
      return {
        valid: false,
        error: `Octet ${i + 1} (${num}) is out of range. Each octet must be between 0 and 255.`,
      };
    }
    octets.push(num);
  }

  return { valid: true, octets };
}

function parseIpv4Only(rawIp) {
  if (typeof rawIp !== "string") {
    return { valid: false, error: "IPv4 address must be a string." };
  }
  const trimmed = rawIp.trim();
  if (!trimmed) {
    return { valid: false, error: "Please enter an IPv4 address (e.g. 192.168.1.50)." };
  }
  if (trimmed.includes("/")) {
    return { valid: false, error: "Enter a plain IPv4 address without '/CIDR' (e.g. 192.168.1.50)." };
  }
  return validateOctets(trimmed);
}

function parseHextetGroupList(tokens, allowIpv4Tail) {
  const hextets = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (!token) {
      return { valid: false, error: "Invalid IPv6 syntax: unexpected empty group." };
    }
    if (token.includes(".")) {
      if (!allowIpv4Tail || i !== tokens.length - 1) {
        return { valid: false, error: `Embedded IPv4 "${token}" can only appear at the end of an IPv6 address.` };
      }
      const ipv4Check = validateOctets(token);
      if (!ipv4Check.valid) {
        return { valid: false, error: `Invalid embedded IPv4 in IPv6: ${ipv4Check.error}` };
      }
      const [a, b, c, d] = ipv4Check.octets;
      hextets.push((a << 8) | b, (c << 8) | d);
      continue;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
      return {
        valid: false,
        error: `IPv6 group "${token}" must be 1 to 4 hexadecimal characters (0–9, a–f).`,
      };
    }
    hextets.push(parseInt(token, 16));
  }
  return { valid: true, hextets };
}

function parseIpv6Only(rawIp) {
  if (typeof rawIp !== "string") {
    return { valid: false, error: "IPv6 address must be a string." };
  }
  const trimmed = rawIp.trim();
  if (!trimmed) {
    return { valid: false, error: "Please enter an IPv6 address (e.g. 2001:4860:4860::8888)." };
  }
  if (/\s|\//.test(trimmed)) {
    return { valid: false, error: "Enter a plain IPv6 address without spaces or '/prefix'." };
  }
  if (!trimmed.includes(":")) {
    return { valid: false, error: `"${trimmed}" is not a valid IPv6 address.` };
  }

  const doubleColonParts = trimmed.split("::");
  if (doubleColonParts.length > 2) {
    return { valid: false, error: "IPv6 address can contain at most one '::' zero-compression." };
  }

  if (doubleColonParts.length === 2) {
    const [leftRaw, rightRaw] = doubleColonParts;
    const leftTokens = leftRaw === "" ? [] : leftRaw.split(":");
    const rightTokens = rightRaw === "" ? [] : rightRaw.split(":");

    const leftParsed = parseHextetGroupList(leftTokens, false);
    if (!leftParsed.valid) return leftParsed;

    const rightParsed = parseHextetGroupList(rightTokens, true);
    if (!rightParsed.valid) return rightParsed;

    const explicitCount = leftParsed.hextets.length + rightParsed.hextets.length;
    if (explicitCount >= 8) {
      return { valid: false, error: "Invalid IPv6 '::' compression: address already has 8 or more groups." };
    }

    const zerosNeeded = 8 - explicitCount;
    return {
      valid: true,
      hextets: [
        ...leftParsed.hextets,
        ...new Array(zerosNeeded).fill(0),
        ...rightParsed.hextets,
      ],
    };
  }

  const tokens = trimmed.split(":");
  const parsed = parseHextetGroupList(tokens, true);
  if (!parsed.valid) return parsed;
  if (parsed.hextets.length !== 8) {
    return {
      valid: false,
      error: `IPv6 address "${trimmed}" must have 8 groups (or use '::' for zero compression).`,
    };
  }
  return { valid: true, hextets: parsed.hextets };
}

function formatIpv6Expanded(hextets) {
  return hextets.map((h) => h.toString(16).padStart(4, "0")).join(":");
}

function formatIpv6Compressed(hextets) {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i += 1) {
    if (hextets[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  const hex = hextets.map((h) => h.toString(16));
  if (bestLen < 2) {
    return hex.join(":");
  }

  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

function ipv6ToArpa(hextets) {
  return `${formatIpv6Expanded(hextets).replace(/:/g, "").split("").reverse().join(".")}.ip6.arpa`;
}

function parseAndValidateCidr(rawInput) {
  if (typeof rawInput !== "string") {
    return { valid: false, error: "Input must be a string." };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      valid: false,
      error: "Please enter an IPv4 address and CIDR prefix (e.g. 192.168.1.10/26).",
    };
  }

  if (trimmed.includes(":")) {
    return {
      valid: false,
      error: "IPv6 is not supported in the IPv4 Subnet Calculator. Use an IPv4 CIDR address like 192.168.1.10/26.",
    };
  }

  const slashParts = trimmed.split("/");
  if (slashParts.length === 1) {
    return {
      valid: false,
      error: "Missing CIDR prefix. Include '/0' through '/32' (e.g. 192.168.1.10/26).",
    };
  }
  if (slashParts.length > 2) {
    return {
      valid: false,
      error: "Invalid format. Only one '/' separator is allowed (e.g. 192.168.1.10/26).",
    };
  }

  const [ipPart, cidrPart] = slashParts;
  if (!ipPart) {
    return { valid: false, error: "Missing IPv4 address before '/'." };
  }
  if (!cidrPart) {
    return { valid: false, error: "Missing CIDR prefix after '/' (expected 0–32)." };
  }

  const ipCheck = validateOctets(ipPart);
  if (!ipCheck.valid) {
    return ipCheck;
  }

  if (!/^\d+$/.test(cidrPart)) {
    return {
      valid: false,
      error: `CIDR prefix "/${cidrPart}" is invalid. Use an integer from 0 to 32.`,
    };
  }
  if (cidrPart.length > 1 && cidrPart.startsWith("0")) {
    return {
      valid: false,
      error: `CIDR prefix "/${cidrPart}" cannot have leading zeros.`,
    };
  }

  const prefix = Number(cidrPart);
  if (prefix < 0 || prefix > 32) {
    return {
      valid: false,
      error: `CIDR prefix "/${prefix}" is out of range. Prefix must be between 0 and 32.`,
    };
  }

  return {
    valid: true,
    octets: ipCheck.octets,
    prefix,
    normalized: `${ipCheck.octets.join(".")}/${prefix}`,
  };
}

function getAddressRole(ipInt, networkInt, broadcastInt, prefix) {
  if (prefix === 32) return "Host Route (/32)";
  if (prefix === 31) return "Point-to-Point Link (/31)";
  if (ipInt === networkInt) return "Network Address";
  if (ipInt === broadcastInt) return "Broadcast Address";
  return "Usable Host Address";
}

function formatRangeAndHosts(networkInt, broadcastInt, prefix) {
  const totalAddresses = 2 ** (32 - prefix);
  if (prefix === 32) {
    return {
      totalAddresses,
      usableHosts: 1,
      usableHostsDisplay: "1 (Single host /32)",
      usableRange: `${intToIp(networkInt)} (Single host)`,
    };
  }
  if (prefix === 31) {
    return {
      totalAddresses,
      usableHosts: 0,
      usableHostsDisplay: "0 (2 under RFC 3021)",
      usableRange: `None (RFC 3021: ${intToIp(networkInt)} – ${intToIp(broadcastInt)})`,
    };
  }
  const usableHosts = totalAddresses - 2;
  const firstUsableInt = (networkInt + 1) >>> 0;
  const lastUsableInt = (broadcastInt - 1) >>> 0;
  return {
    totalAddresses,
    usableHosts,
    usableHostsDisplay: formatNumber(usableHosts),
    usableRange: `${intToIp(firstUsableInt)} – ${intToIp(lastUsableInt)}`,
  };
}

function calculateSubnet(octets, prefix) {
  const ipInt = octetsToInt(octets);
  const maskInt = prefixToMaskInt(prefix);
  const wildcardInt = (~maskInt) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardInt) >>> 0;
  const hostStats = formatRangeAndHosts(networkInt, broadcastInt, prefix);

  return {
    input: `${octets.join(".")}/${prefix}`,
    ipAddress: intToIp(ipInt),
    prefix,
    ipInt,
    maskInt,
    wildcardInt,
    networkInt,
    broadcastInt,
    subnetMask: intToIp(maskInt),
    wildcardMask: intToIp(wildcardInt),
    networkAddress: intToIp(networkInt),
    broadcastAddress: intToIp(broadcastInt),
    usableRange: hostStats.usableRange,
    totalAddresses: hostStats.totalAddresses,
    totalAddressesDisplay: formatNumber(hostStats.totalAddresses),
    usableHosts: hostStats.usableHosts,
    usableHostsDisplay: hostStats.usableHostsDisplay,
    inputRole: getAddressRole(ipInt, networkInt, broadcastInt, prefix),
    scope: classifyIpScope(octets),
    binary: {
      ip: intToBinary32(ipInt),
      mask: intToBinary32(maskInt),
      network: intToBinary32(networkInt),
      broadcast: intToBinary32(broadcastInt),
    },
  };
}

function checkIpMembership(rawIp, subnetResult) {
  const parsed = parseIpv4Only(rawIp);
  if (!parsed.valid) {
    return { valid: false, error: parsed.error };
  }
  const candidateInt = octetsToInt(parsed.octets);
  const candidateNetInt = (candidateInt & subnetResult.maskInt) >>> 0;
  const inSubnet = candidateNetInt === subnetResult.networkInt;

  return {
    valid: true,
    inSubnet,
    ip: intToIp(candidateInt),
    role: getAddressRole(candidateInt, subnetResult.networkInt, subnetResult.broadcastInt, subnetResult.prefix),
    candidateSubnet: `${intToIp(candidateNetInt)}/${subnetResult.prefix}`,
  };
}

function getSiblingSubnets(networkInt, prefix) {
  const blockSize = 2 ** (32 - prefix);
  const rows = [];
  let subtitle = "";

  if (prefix === 0) {
    const stats = formatRangeAndHosts(0, 0xffffffff, 0);
    rows.push({
      cidr: "0.0.0.0/0",
      usableRange: stats.usableRange,
      broadcast: "255.255.255.255",
      usableHostsDisplay: stats.usableHostsDisplay,
      isActive: true,
    });
    subtitle = "Entire IPv4 address space";
    return { subtitle, rows };
  }

  let startNet = 0;
  let count = 1;

  if (prefix >= 25 && prefix <= 28) {
    const parentNet = (networkInt & 0xffffff00) >>> 0;
    count = 2 ** (prefix - 24);
    startNet = parentNet;
    subtitle = `All ${count} /${prefix} subnets inside ${intToIp(parentNet)}/24`;
  } else if (prefix >= 29) {
    const parentNet = (networkInt & 0xffffff00) >>> 0;
    const totalInParent = 2 ** (prefix - 24);
    const indexInParent = Math.floor((networkInt - parentNet) / blockSize);
    count = Math.min(8, totalInParent);
    const startIndex = Math.max(0, Math.min(totalInParent - count, indexInParent - 3));
    startNet = (parentNet + startIndex * blockSize) >>> 0;
    subtitle = `Showing ${count} adjacent /${prefix} subnets inside ${intToIp(parentNet)}/24`;
  } else {
    const totalBlocks = 2 ** prefix;
    const currentIndex = Math.floor(networkInt / blockSize);
    count = Math.min(4, totalBlocks);
    const startIndex = Math.max(0, Math.min(totalBlocks - count, currentIndex - 1));
    startNet = (startIndex * blockSize) >>> 0;
    subtitle = `Showing ${count} adjacent /${prefix} subnets`;
  }

  for (let i = 0; i < count; i += 1) {
    const net = (startNet + i * blockSize) >>> 0;
    const bcast = (net + blockSize - 1) >>> 0;
    const stats = formatRangeAndHosts(net, bcast, prefix);
    rows.push({
      cidr: `${intToIp(net)}/${prefix}`,
      usableRange: stats.usableRange,
      broadcast: intToIp(bcast),
      usableHostsDisplay: stats.usableHostsDisplay,
      isActive: net === networkInt,
    });
  }

  return { subtitle, rows };
}

function buildBinaryRow(label, bitString, prefix) {
  const row = document.createElement("div");
  row.className = "binary-row";

  const labelEl = document.createElement("span");
  labelEl.className = "binary-row-label";
  labelEl.textContent = label;

  const bitsEl = document.createElement("div");
  bitsEl.className = "binary-bits";

  for (let octetIdx = 0; octetIdx < 4; octetIdx += 1) {
    if (octetIdx > 0) {
      const dot = document.createElement("span");
      dot.className = "bit-dot";
      dot.textContent = ".";
      bitsEl.appendChild(dot);
    }

    const startBit = octetIdx * 8;
    const endBit = startBit + 8;

    if (prefix >= endBit) {
      const span = document.createElement("span");
      span.className = "bit-net";
      span.textContent = bitString.slice(startBit, endBit);
      bitsEl.appendChild(span);
    } else if (prefix <= startBit) {
      const span = document.createElement("span");
      span.className = "bit-host";
      span.textContent = bitString.slice(startBit, endBit);
      bitsEl.appendChild(span);
    } else {
      const netSlice = document.createElement("span");
      netSlice.className = "bit-net";
      netSlice.textContent = bitString.slice(startBit, prefix);
      bitsEl.appendChild(netSlice);

      const hostSlice = document.createElement("span");
      hostSlice.className = "bit-host";
      hostSlice.textContent = bitString.slice(prefix, endBit);
      bitsEl.appendChild(hostSlice);
    }
  }

  row.appendChild(labelEl);
  row.appendChild(bitsEl);
  return row;
}

function buildMathStep(parts) {
  const li = document.createElement("li");
  parts.forEach((part) => {
    if (typeof part === "string") {
      li.appendChild(document.createTextNode(part));
    } else {
      const el = document.createElement(part.tag);
      el.textContent = part.text;
      li.appendChild(el);
    }
  });
  return li;
}

function renderMathSteps(listEl, result) {
  const hostBits = 32 - result.prefix;
  let hostStep;
  if (result.prefix === 32) {
    hostStep = buildMathStep([
      { tag: "strong", text: "Usable Hosts: " },
      "A ",
      { tag: "code", text: "/32" },
      " prefix identifies a single host route (",
      { tag: "code", text: "1" },
      " host address).",
    ]);
  } else if (result.prefix === 31) {
    hostStep = buildMathStep([
      { tag: "strong", text: "Usable Hosts: " },
      "Traditional subnetting reserves network & broadcast (",
      { tag: "code", text: "2 - 2 = 0" },
      "), while RFC 3021 allows ",
      { tag: "code", text: "2" },
      " point-to-point endpoints.",
    ]);
  } else {
    hostStep = buildMathStep([
      { tag: "strong", text: "Usable Hosts: " },
      "Subtract 2 reserved addresses (network + broadcast): ",
      { tag: "code", text: `${result.totalAddressesDisplay} - 2 = ${result.usableHostsDisplay}` },
      ".",
    ]);
  }

  listEl.replaceChildren(
    buildMathStep([
      { tag: "strong", text: "Split 32 Bits: " },
      { tag: "code", text: `/${result.prefix}` },
      " uses ",
      { tag: "code", text: `${result.prefix}` },
      " network bits and ",
      { tag: "code", text: `${hostBits}` },
      " host bits (",
      { tag: "code", text: `Mask = ${result.subnetMask}` },
      ").",
    ]),
    buildMathStep([
      { tag: "strong", text: "Network Address: " },
      "Bitwise AND ",
      { tag: "code", text: `${result.ipAddress} & ${result.subnetMask}` },
      " = ",
      { tag: "code", text: result.networkAddress },
      ".",
    ]),
    buildMathStep([
      { tag: "strong", text: "Broadcast Address: " },
      "Bitwise OR with wildcard ",
      { tag: "code", text: `${result.networkAddress} | ${result.wildcardMask}` },
      " = ",
      { tag: "code", text: result.broadcastAddress },
      ".",
    ]),
    buildMathStep([
      { tag: "strong", text: "Total Addresses: " },
      { tag: "code", text: `2^${hostBits} = ${result.totalAddressesDisplay}` },
      ".",
    ]),
    hostStep
  );
}

function copyText(text) {
  if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
  }
  return fallbackCopy(text);
}

function fallbackCopy(text) {
  return new Promise((resolve) => {
    const previousFocus = document.activeElement;
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
    } catch (_) {
      // Ignore copy failure in restricted contexts
    }
    document.body.removeChild(area);
    if (window.getSelection) {
      const sel = window.getSelection();
      if (sel) sel.removeAllRanges();
    }
    if (previousFocus && typeof previousFocus.focus === "function") {
      previousFocus.focus({ preventScroll: true });
    }
    resolve();
  });
}

function initThemeToggle() {
  const THEME_KEY = "subnet-calc-theme";
  const toggleBtn = document.getElementById("theme-toggle");
  const themeIcon = document.getElementById("theme-icon");
  const themeLabel = document.getElementById("theme-label");
  if (!toggleBtn || !themeIcon || !themeLabel) return;

  function applyTheme(theme) {
    const isDark = theme === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    toggleBtn.setAttribute("aria-pressed", String(isDark));
    toggleBtn.setAttribute("aria-label", isDark ? "Switch to day mode" : "Switch to night mode");
    themeIcon.textContent = isDark ? "☀️" : "🌙";
    themeLabel.textContent = isDark ? "Day Mode" : "Night Mode";
  }

  const initialTheme = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  applyTheme(initialTheme);

  toggleBtn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    const next = current === "dark" ? "light" : "dark";
    applyTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch (_) {
      // Ignore storage errors in restricted browser contexts
    }
  });
}

function initApp() {
  initThemeToggle();

  const yearEl = document.getElementById("copyright-year");
  if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
  }

  const HISTORY_KEY = "subnet-calc-history";
  const MAX_HISTORY = 6;
  let currentResult = null;
  let historyItems = [];

  const form = document.getElementById("subnet-form");
  const input = document.getElementById("cidr-input");
  const clearBtn = document.getElementById("clear-btn");
  const slider = document.getElementById("cidr-slider");
  const sliderBadge = document.getElementById("slider-badge");
  const historyRow = document.getElementById("history-row");
  const historyChips = document.getElementById("history-chips");
  const clearHistoryBtn = document.getElementById("clear-history-btn");
  const errorBanner = document.getElementById("error-banner");
  const errorMessage = document.getElementById("error-message");
  const resultsPanel = document.getElementById("results-panel");
  const emptyPanel = document.getElementById("empty-panel");
  const binaryTable = document.getElementById("binary-table");
  const copySummaryBtn = document.getElementById("copy-summary-btn");
  const copyButtons = document.querySelectorAll(".copy-btn[data-copy-target]");
  const checkIpInput = document.getElementById("check-ip-input");
  const checkIpBtn = document.getElementById("check-ip-btn");
  const checkIpResult = document.getElementById("check-ip-result");
  const mathStepsEl = document.getElementById("math-steps");
  const siblingsSubtitle = document.getElementById("siblings-subtitle");
  const siblingsTbody = document.getElementById("siblings-tbody");
  const presetButtons = document.querySelectorAll(".chip[data-cidr]");

  const fields = {
    input: document.getElementById("res-input"),
    mask: document.getElementById("res-mask"),
    wildcard: document.getElementById("res-wildcard"),
    network: document.getElementById("res-network"),
    broadcast: document.getElementById("res-broadcast"),
    range: document.getElementById("res-range"),
    total: document.getElementById("res-total"),
    usable: document.getElementById("res-usable"),
    summary: document.getElementById("results-summary"),
    tag: document.getElementById("address-tag"),
    netBits: document.getElementById("net-bits-count"),
    hostBits: document.getElementById("host-bits-count"),
  };

  function loadHistory() {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      if (Array.isArray(parsed)) {
        historyItems = parsed.filter((item) => typeof item === "string" && parseAndValidateCidr(item).valid);
      }
    } catch (_) {
      historyItems = [];
    }
    renderHistory();
  }

  function saveHistory(cidr) {
    historyItems = [cidr, ...historyItems.filter((item) => item !== cidr)].slice(0, MAX_HISTORY);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(historyItems));
    } catch (_) {
      // Ignore storage errors
    }
    renderHistory();
  }

  function renderHistory() {
    if (!historyItems.length) {
      historyRow.hidden = true;
      historyChips.replaceChildren();
      return;
    }
    const buttons = historyItems.map((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip";
      btn.textContent = item;
      btn.addEventListener("click", () => {
        input.value = item;
        evaluateInput(item, { recordHistory: true });
      });
      return btn;
    });
    historyChips.replaceChildren(...buttons);
    historyRow.hidden = false;
  }

  function updateSliderUi(prefix) {
    slider.value = String(prefix);
    sliderBadge.textContent = `/${prefix} · ${intToIp(prefixToMaskInt(prefix))}`;
  }

  function syncUrl(cidr) {
    try {
      const url = new URL(window.location.href);
      if (cidr) {
        url.searchParams.set("cidr", cidr);
      } else {
        url.searchParams.delete("cidr");
      }
      window.history.replaceState(null, "", url.toString());
    } catch (_) {
      // Ignore history API issues on restricted schemes
    }
  }

  function showError(message) {
    currentResult = null;
    input.classList.add("is-invalid");
    input.setAttribute("aria-invalid", "true");
    errorMessage.textContent = message;
    errorBanner.hidden = false;
    resultsPanel.hidden = true;
    emptyPanel.hidden = true;
  }

  function clearError() {
    input.classList.remove("is-invalid");
    input.removeAttribute("aria-invalid");
    errorBanner.hidden = true;
    errorMessage.textContent = "";
  }

  function runIpCheck() {
    if (!currentResult) return;
    const raw = checkIpInput.value.trim();
    if (!raw) {
      checkIpResult.hidden = true;
      checkIpResult.className = "check-result";
      return;
    }
    const outcome = checkIpMembership(raw, currentResult);
    if (!outcome.valid) {
      checkIpResult.className = "check-result is-error";
      checkIpResult.textContent = outcome.error;
      checkIpResult.hidden = false;
      return;
    }
    if (outcome.inSubnet) {
      checkIpResult.className = "check-result is-match";
      checkIpResult.textContent = `Yes — ${outcome.ip} is inside ${currentResult.networkAddress}/${currentResult.prefix} (${outcome.role}).`;
    } else {
      checkIpResult.className = "check-result is-miss";
      checkIpResult.textContent = `No — ${outcome.ip} is outside ${currentResult.networkAddress}/${currentResult.prefix} (belongs to ${outcome.candidateSubnet}).`;
    }
    checkIpResult.hidden = false;
  }

  function renderSiblings(result) {
    const { subtitle, rows } = getSiblingSubnets(result.networkInt, result.prefix);
    siblingsSubtitle.textContent = subtitle;

    const trElements = rows.map((row) => {
      const tr = document.createElement("tr");
      if (row.isActive) {
        tr.className = "is-active";
      }

      const tdCidr = document.createElement("td");
      tdCidr.textContent = row.cidr;
      if (row.isActive) {
        const badge = document.createElement("span");
        badge.className = "active-pill";
        badge.textContent = "Current";
        tdCidr.appendChild(badge);
      }

      const tdRange = document.createElement("td");
      tdRange.textContent = row.usableRange;

      const tdBcast = document.createElement("td");
      tdBcast.textContent = row.broadcast;

      const tdHosts = document.createElement("td");
      tdHosts.textContent = row.usableHostsDisplay;

      tr.append(tdCidr, tdRange, tdBcast, tdHosts);
      tr.title = `Click to load ${row.cidr}`;
      tr.addEventListener("click", () => {
        input.value = row.cidr;
        evaluateInput(row.cidr, { recordHistory: true });
      });
      return tr;
    });

    siblingsTbody.replaceChildren(...trElements);
  }

  function renderResults(result) {
    currentResult = result;
    clearError();
    updateSliderUi(result.prefix);

    fields.input.textContent = result.input;
    fields.mask.textContent = result.subnetMask;
    fields.wildcard.textContent = result.wildcardMask;
    fields.network.textContent = result.networkAddress;
    fields.broadcast.textContent = result.broadcastAddress;
    fields.range.textContent = result.usableRange;
    fields.total.textContent = result.totalAddressesDisplay;
    fields.usable.textContent = result.usableHostsDisplay;
    fields.summary.textContent = `${result.ipAddress} is a ${result.inputRole} inside /${result.prefix}`;
    fields.tag.textContent = result.scope;
    fields.netBits.textContent = String(result.prefix);
    fields.hostBits.textContent = String(32 - result.prefix);

    binaryTable.replaceChildren(
      buildBinaryRow("IPv4 Address", result.binary.ip, result.prefix),
      buildBinaryRow("Subnet Mask", result.binary.mask, result.prefix),
      buildBinaryRow("Network Address", result.binary.network, result.prefix),
      buildBinaryRow("Broadcast Address", result.binary.broadcast, result.prefix)
    );

    renderMathSteps(mathStepsEl, result);
    renderSiblings(result);

    if (checkIpInput.value.trim()) {
      runIpCheck();
    } else {
      checkIpResult.hidden = true;
    }

    resultsPanel.hidden = false;
    emptyPanel.hidden = true;
  }

  function evaluateInput(rawValue, options = {}) {
    const { recordHistory = false } = options;
    const parsed = parseAndValidateCidr(rawValue);
    if (!parsed.valid) {
      showError(parsed.error);
      return;
    }
    const result = calculateSubnet(parsed.octets, parsed.prefix);
    renderResults(result);
    syncUrl(parsed.normalized);
    if (recordHistory) {
      saveHistory(parsed.normalized);
    }
  }

  function flashCopied(button, label, originalLabel) {
    button.textContent = label;
    button.classList.add("is-copied");
    window.setTimeout(() => {
      button.textContent = originalLabel;
      button.classList.remove("is-copied");
    }, 1400);
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    evaluateInput(input.value, { recordHistory: true });
  });

  clearBtn.addEventListener("click", () => {
    currentResult = null;
    input.value = "";
    clearError();
    syncUrl("");
    resultsPanel.hidden = true;
    emptyPanel.hidden = false;
    input.focus();
  });

  input.addEventListener("input", () => {
    if (!errorBanner.hidden) {
      clearError();
    }
  });

  slider.addEventListener("input", () => {
    const newPrefix = Number(slider.value);
    updateSliderUi(newPrefix);

    const trimmed = input.value.trim();
    const ipCandidate = trimmed.includes("/") ? trimmed.split("/")[0] : trimmed;
    const ipCheck = parseIpv4Only(ipCandidate);
    const baseIp = ipCheck.valid
      ? ipCheck.octets.join(".")
      : (currentResult ? currentResult.ipAddress : "192.168.1.10");

    const nextCidr = `${baseIp}/${newPrefix}`;
    input.value = nextCidr;
    evaluateInput(nextCidr, { recordHistory: false });
  });

  slider.addEventListener("change", () => {
    const parsed = parseAndValidateCidr(input.value);
    if (parsed.valid) {
      saveHistory(parsed.normalized);
    }
  });

  presetButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const sample = button.getAttribute("data-cidr") || "";
      input.value = sample;
      evaluateInput(sample, { recordHistory: true });
    });
  });

  clearHistoryBtn.addEventListener("click", () => {
    historyItems = [];
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch (_) {
      // Ignore storage errors
    }
    renderHistory();
  });

  copyButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const targetId = button.getAttribute("data-copy-target");
      const targetEl = targetId ? document.getElementById(targetId) : null;
      if (!targetEl) return;
      copyText(targetEl.textContent || "").then(() => {
        flashCopied(button, "Copied", "Copy");
      });
    });
  });

  copySummaryBtn.addEventListener("click", () => {
    if (!currentResult) return;
    const summaryText = [
      `IPv4 / CIDR: ${currentResult.input}`,
      `Subnet Mask: ${currentResult.subnetMask}`,
      `Wildcard Mask: ${currentResult.wildcardMask}`,
      `Network Address: ${currentResult.networkAddress}`,
      `Broadcast Address: ${currentResult.broadcastAddress}`,
      `Usable Host Range: ${currentResult.usableRange}`,
      `Total Addresses: ${currentResult.totalAddressesDisplay}`,
      `Usable Hosts: ${currentResult.usableHostsDisplay}`,
      `Scope: ${currentResult.scope}`,
    ].join("\n");
    copyText(summaryText).then(() => {
      flashCopied(copySummaryBtn, "Copied!", "Copy Summary");
    });
  });

  checkIpBtn.addEventListener("click", runIpCheck);
  checkIpInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      runIpCheck();
    }
  });

  loadHistory();

  let initialCidr = input.value;
  try {
    const urlCidr = new URLSearchParams(window.location.search).get("cidr");
    if (urlCidr && parseAndValidateCidr(urlCidr).valid) {
      initialCidr = urlCidr;
      input.value = urlCidr;
    }
  } catch (_) {
    // Ignore URLSearchParams issues
  }

  evaluateInput(initialCidr, { recordHistory: false });
  initDnsConverter({
    onUseIp(ipAddress) {
      const prefix = currentResult ? currentResult.prefix : 24;
      const nextCidr = `${ipAddress}/${prefix}`;
      input.value = nextCidr;
      evaluateInput(nextCidr, { recordHistory: true });
      form.scrollIntoView({ behavior: "smooth", block: "start" });
    },
  });
}

function parseDnsConverterInput(rawValue) {
  if (typeof rawValue !== "string") {
    return { valid: false, error: "Please enter a domain name, IPv4, or IPv6 address." };
  }

  let candidate = rawValue.trim();
  if (!candidate) {
    return {
      valid: false,
      error: "Please enter a domain name (e.g. google.com), IPv4 (8.8.8.8), or IPv6 (2001:4860:4860::8888).",
    };
  }

  if (/^https?:\/\//i.test(candidate)) {
    try {
      candidate = new URL(candidate).hostname.replace(/^\[|\]$/g, "");
    } catch (_) {
      return { valid: false, error: `Could not extract a valid hostname from "${candidate}".` };
    }
  }

  if (candidate.includes(":")) {
    const ipv6Check = parseIpv6Only(candidate);
    if (!ipv6Check.valid) return ipv6Check;
    return {
      valid: true,
      mode: "ipv6-to-domain",
      query: formatIpv6Compressed(ipv6Check.hextets),
      hextets: ipv6Check.hextets,
    };
  }

  candidate = candidate.replace(/\.+$/, "").toLowerCase();

  if (/^\d+(\.\d+)*$/.test(candidate)) {
    const ipCheck = parseIpv4Only(candidate);
    if (!ipCheck.valid) return ipCheck;
    return {
      valid: true,
      mode: "ipv4-to-domain",
      query: ipCheck.octets.join("."),
      octets: ipCheck.octets,
    };
  }

  if (candidate === "localhost") {
    return { valid: true, mode: "domain-to-ip", query: "localhost" };
  }

  if (candidate.length > 253 || /\s|\//.test(candidate) || !candidate.includes(".")) {
    return {
      valid: false,
      error: `"${candidate}" is not a valid domain name, IPv4 address, or IPv6 address.`,
    };
  }

  const labels = candidate.split(".");
  const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
  for (let i = 0; i < labels.length; i += 1) {
    if (!labelPattern.test(labels[i])) {
      return {
        valid: false,
        error: `Domain label "${labels[i]}" in "${candidate}" is invalid.`,
      };
    }
  }

  const tld = labels[labels.length - 1];
  if (!/[a-z]/i.test(tld)) {
    return {
      valid: false,
      error: `"${candidate}" is not a valid domain name, IPv4 address, or IPv6 address.`,
    };
  }

  return { valid: true, mode: "domain-to-ip", query: candidate };
}

async function queryDohJson(name, recordType) {
  const endpoints = [
    {
      provider: "Google Public DNS",
      url: `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(recordType)}`,
      options: {},
    },
    {
      provider: "Cloudflare DNS",
      url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(recordType)}`,
      options: { headers: { Accept: "application/dns-json" } },
    },
  ];

  let lastError = null;
  for (let i = 0; i < endpoints.length; i += 1) {
    const endpoint = endpoints[i];
    try {
      const response = await fetch(endpoint.url, endpoint.options);
      if (!response.ok) {
        throw new Error(`${endpoint.provider} returned HTTP ${response.status}`);
      }
      const data = await response.json();
      return { data, provider: endpoint.provider };
    } catch (err) {
      lastError = err;
    }
  }

  throw lastError || new Error("Unable to reach DNS-over-HTTPS resolvers.");
}

async function resolveDnsConversion(parsed) {
  if (parsed.mode === "domain-to-ip" && parsed.query === "localhost") {
    return {
      mode: "domain-to-ip",
      query: "localhost",
      provider: "Local Loopback",
      records: [
        { version: 4, label: "IPv4 · A", value: "127.0.0.1", ttl: null },
        { version: 6, label: "IPv6 · AAAA", value: "::1", ttl: null },
      ],
    };
  }

  if (parsed.mode === "ipv4-to-domain" && parsed.query === "127.0.0.1") {
    return {
      mode: "ipv4-to-domain",
      query: "127.0.0.1",
      provider: "Local Loopback",
      records: [{ version: null, label: "PTR", value: "localhost", ttl: null }],
    };
  }

  if (parsed.mode === "ipv6-to-domain" && parsed.query === "::1") {
    return {
      mode: "ipv6-to-domain",
      query: "::1",
      provider: "Local Loopback",
      records: [{ version: null, label: "PTR", value: "localhost", ttl: null }],
    };
  }

  if (parsed.mode === "domain-to-ip") {
    const [aOutcome, aaaaOutcome] = await Promise.allSettled([
      queryDohJson(parsed.query, "A"),
      queryDohJson(parsed.query, "AAAA"),
    ]);

    if (aOutcome.status === "rejected" && aaaaOutcome.status === "rejected") {
      throw aOutcome.reason || aaaaOutcome.reason;
    }

    const records = [];
    const providers = new Set();

    if (aOutcome.status === "fulfilled") {
      providers.add(aOutcome.value.provider);
      const answers = Array.isArray(aOutcome.value.data.Answer) ? aOutcome.value.data.Answer : [];
      answers
        .filter((item) => item.type === 1 && typeof item.data === "string")
        .forEach((item) => {
          records.push({ version: 4, label: "IPv4 · A", value: item.data, ttl: item.TTL });
        });
    }

    if (aaaaOutcome.status === "fulfilled") {
      providers.add(aaaaOutcome.value.provider);
      const answers = Array.isArray(aaaaOutcome.value.data.Answer) ? aaaaOutcome.value.data.Answer : [];
      answers
        .filter((item) => item.type === 28 && typeof item.data === "string")
        .forEach((item) => {
          records.push({ version: 6, label: "IPv6 · AAAA", value: item.data, ttl: item.TTL });
        });
    }

    return {
      mode: "domain-to-ip",
      query: parsed.query,
      provider: Array.from(providers).join(" / ") || "DNS-over-HTTPS",
      records,
    };
  }

  const ptrName =
    parsed.mode === "ipv6-to-domain"
      ? ipv6ToArpa(parsed.hextets)
      : `${parsed.octets.slice().reverse().join(".")}.in-addr.arpa`;

  const { data, provider } = await queryDohJson(ptrName, "PTR");
  const answers = Array.isArray(data.Answer) ? data.Answer : [];
  const records = answers
    .filter((item) => item.type === 12 && typeof item.data === "string")
    .map((item) => ({ version: null, label: "PTR", value: item.data.replace(/\.+$/, ""), ttl: item.TTL }));

  return {
    mode: parsed.mode,
    query: parsed.query,
    provider,
    records,
  };
}

function initDnsConverter({ onUseIp }) {
  const form = document.getElementById("dns-form");
  const input = document.getElementById("dns-input");
  const convertBtn = document.getElementById("dns-convert-btn");
  const clearBtn = document.getElementById("dns-clear-btn");
  const modeTag = document.getElementById("dns-mode-tag");
  const errorBanner = document.getElementById("dns-error-banner");
  const errorMessage = document.getElementById("dns-error-message");
  const resultBox = document.getElementById("dns-result");
  const resultDirection = document.getElementById("dns-result-direction");
  const resultMeta = document.getElementById("dns-result-meta");
  const recordsList = document.getElementById("dns-records-list");
  const chips = document.querySelectorAll(".dns-chip[data-dns]");

  if (!form || !input || !convertBtn) return;

  function showDnsError(message) {
    input.classList.add("is-invalid");
    input.setAttribute("aria-invalid", "true");
    errorMessage.textContent = message;
    errorBanner.hidden = false;
    resultBox.hidden = true;
  }

  function clearDnsError() {
    input.classList.remove("is-invalid");
    input.removeAttribute("aria-invalid");
    errorBanner.hidden = true;
    errorMessage.textContent = "";
  }

  function updateModeTag(raw) {
    const trimmed = raw.trim();
    if (!trimmed) {
      modeTag.textContent = "Auto-Detect";
      return;
    }
    const parsed = parseDnsConverterInput(trimmed);
    if (!parsed.valid) {
      if (trimmed.includes(":")) {
        modeTag.textContent = "IPv6 → Domain";
      } else if (/^\d+(\.\d+)*$/.test(trimmed)) {
        modeTag.textContent = "IPv4 → Domain";
      } else {
        modeTag.textContent = "Auto-Detect";
      }
      return;
    }
    if (parsed.mode === "ipv6-to-domain") {
      modeTag.textContent = "IPv6 → Domain";
    } else if (parsed.mode === "ipv4-to-domain") {
      modeTag.textContent = "IPv4 → Domain";
    } else {
      modeTag.textContent = "Domain → IPv4 & IPv6";
    }
  }

  function renderDnsResult(res) {
    clearDnsError();
    const isDomainToIp = res.mode === "domain-to-ip";
    if (isDomainToIp) {
      resultDirection.textContent = `Domain → IPv4 & IPv6 (${res.query})`;
    } else if (res.mode === "ipv6-to-domain") {
      resultDirection.textContent = `IPv6 → Domain (${res.query})`;
    } else {
      resultDirection.textContent = `IPv4 → Domain (${res.query})`;
    }
    resultMeta.textContent = `via ${res.provider}`;

    if (!res.records.length) {
      const hint = isDomainToIp
        ? `No IPv4 (A) or IPv6 (AAAA) records found for "${res.query}".`
        : `No reverse DNS (PTR) domain found for ${res.query} (many private or dynamic IPs have no public PTR record).`;
      showDnsError(hint);
      return;
    }

    const items = res.records.map((rec) => {
      const li = document.createElement("li");
      li.className = "dns-record-item";

      const main = document.createElement("div");
      main.className = "dns-record-main";

      if (rec.label) {
        const badge = document.createElement("span");
        badge.className = "dns-record-type";
        if (rec.version === 4) badge.classList.add("is-ipv4");
        if (rec.version === 6) badge.classList.add("is-ipv6");
        badge.textContent = rec.label;
        main.appendChild(badge);
      }

      const val = document.createElement("span");
      val.className = "dns-record-value";
      val.textContent = rec.value;
      main.appendChild(val);

      if (typeof rec.ttl === "number") {
        const ttl = document.createElement("span");
        ttl.className = "dns-record-ttl";
        ttl.textContent = `TTL ${rec.ttl}s`;
        main.appendChild(ttl);
      }

      const actions = document.createElement("div");
      actions.className = "dns-record-actions";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "copy-btn";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", () => {
        copyText(rec.value).then(() => {
          copyBtn.textContent = "Copied";
          copyBtn.classList.add("is-copied");
          window.setTimeout(() => {
            copyBtn.textContent = "Copy";
            copyBtn.classList.remove("is-copied");
          }, 1400);
        });
      });
      actions.appendChild(copyBtn);

      if (isDomainToIp && rec.version === 4 && typeof onUseIp === "function") {
        const useBtn = document.createElement("button");
        useBtn.type = "button";
        useBtn.className = "btn-use-ip";
        useBtn.textContent = "Use in Calculator";
        useBtn.addEventListener("click", () => onUseIp(rec.value));
        actions.appendChild(useBtn);
      }

      li.append(main, actions);
      return li;
    });

    recordsList.replaceChildren(...items);
    resultBox.hidden = false;
  }

  async function runConversion(rawValue) {
    const parsed = parseDnsConverterInput(rawValue);
    if (!parsed.valid) {
      showDnsError(parsed.error);
      return;
    }

    clearDnsError();
    updateModeTag(rawValue);
    convertBtn.disabled = true;
    convertBtn.textContent = "Converting...";

    try {
      const res = await resolveDnsConversion(parsed);
      renderDnsResult(res);
    } catch (_) {
      showDnsError(
        "DNS lookup failed. Ensure you have internet access so DNS-over-HTTPS (Google / Cloudflare) can be reached."
      );
    } finally {
      convertBtn.disabled = false;
      convertBtn.textContent = "Convert";
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runConversion(input.value);
  });

  clearBtn.addEventListener("click", () => {
    input.value = "";
    clearDnsError();
    resultBox.hidden = true;
    recordsList.replaceChildren();
    modeTag.textContent = "Auto-Detect";
    input.focus();
  });

  input.addEventListener("input", () => {
    if (!errorBanner.hidden) {
      clearDnsError();
    }
    updateModeTag(input.value);
  });

  chips.forEach((chip) => {
    chip.addEventListener("click", () => {
      const sample = chip.getAttribute("data-dns") || "";
      input.value = sample;
      runConversion(sample);
    });
  });
}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", initApp);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    intToIp,
    octetsToInt,
    prefixToMaskInt,
    intToBinary32,
    classifyIpScope,
    parseIpv4Only,
    parseIpv6Only,
    formatIpv6Expanded,
    formatIpv6Compressed,
    ipv6ToArpa,
    parseAndValidateCidr,
    calculateSubnet,
    checkIpMembership,
    getSiblingSubnets,
    parseDnsConverterInput,
  };
}
