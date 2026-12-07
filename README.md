# IPv4 Address & Subnet Calculator

A zero-dependency, client-side web application for calculating IPv4 CIDR subnets, inspecting 32-bit binary network/host boundaries, checking IP membership, and performing bidirectional **Domain ↔ IPv4 / IPv6** DNS lookups.

---

## Features

### 1. IPv4 / CIDR Subnet Calculator
- **Strict CIDR Validation**: Accepts `A.B.C.D/CIDR` (`0–255` per octet, `/0–/32` prefix, no leading zeros) with clear, field-specific error messages.
- **Interactive CIDR Slider**: Adjust the prefix from `/0` to `/32` in real time with a live subnet mask preview (`e.g., /26 · 255.255.255.192`).
- **Complete Subnet Metrics**:
  - Input IPv4 / CIDR and address role (`Network Address`, `Broadcast Address`, `Usable Host Address`, `Point-to-Point Link (/31)`, or `Host Route (/32)`)
  - Subnet Mask & Wildcard Mask
  - Network Address & Broadcast Address
  - Usable Host Range (including special handling for `/31` RFC 3021 and `/32` host routes)
  - Total Addresses & Usable Hosts
  - Address Scope classification (`Public IPv4`, `Private (RFC 1918)`, `Loopback`, `Link-Local (APIPA)`, `Shared / CGNAT (RFC 6598)`, `This Network (0.0.0.0/8)`, `Multicast (Class D)`, `Reserved (Class E)`)
- **One-Click Copy**: Copy any individual metric or click **Copy Summary** to copy the full subnet breakdown.
- **32-Bit Binary Breakdown**: Color-coded dotted binary display for the IPv4 address, subnet mask, network address, and broadcast address, separating **network bits** from **host bits**.
- **IP Membership Checker**: Test whether any plain IPv4 address belongs to the currently calculated subnet and view its role or owning subnet.
- **Step-by-Step Math Drawer**: Expand **How It's Calculated** to view the bit split, bitwise `AND` (network), bitwise `OR` with wildcard (broadcast), and host capacity formulas.
- **Sibling Subnets Table**: Browse adjacent subnets of the same prefix (or all subnets in the parent `/24` for `/25–/28`) and click any row to load it into the calculator.
- **Quick Examples, History & Shareable URLs**:
  - Preset valid/invalid test chips for quick testing
  - Recent calculation history (up to 6 entries stored in `localStorage`)
  - URL query string synchronization (`?cidr=192.168.1.10/26`)

### 2. Domain ↔ IPv4 / IPv6 Converter
- **Auto-Detected Lookup Direction**: Automatically detects domain names (including `http://` / `https://` URLs), IPv4 addresses, and IPv6 addresses (including `::` zero compression and embedded IPv4 tails).
- **Forward Lookup (`Domain → IPv4 & IPv6`)**: Concurrently queries `A` (IPv4) and `AAAA` (IPv6) records.
- **Reverse Lookup (`IPv4 / IPv6 → Domain`)**: Queries `PTR` records via `.in-addr.arpa` and `.ip6.arpa`.
- **DNS-over-HTTPS (DoH)**: Queries Google Public DNS (`https://dns.google/resolve`) with automatic fallback to Cloudflare DNS (`https://cloudflare-dns.com/dns-query`), plus built-in local loopback support for `localhost`, `127.0.0.1`, and `::1`.
- **Calculator Integration**: Copy resolved records or click **Use in Calculator** on any returned IPv4 `A` record to load it directly into the subnet calculator.

### 3. Theme & Responsive UI
- **Day / Night Mode**: Automatically detects `prefers-color-scheme` on first load and persists user preference in `localStorage`.
- **Responsive Layout**: Two-column sticky workspace on desktop that stacks cleanly on smaller viewports (`<= 960px` and `<= 600px`).

---

## Project Structure

```text
.
├── index.html   # Page structure, theme bootstrap script, and inline SVG favicon
├── styles.css   # Light/dark theme tokens, responsive grid, binary & table styling
└── script.js    # Subnet math, validation, DOM rendering, history, and DoH converter
```

---

## Getting Started

No build step or package installation is required.

1. Clone or download the project files (`index.html`, `styles.css`, `script.js`).
2. Open `index.html` directly in any modern web browser, or serve the folder with a local static server:
   ```bash
   npx serve .
   ```
   *(Or use Python: `python -m http.server 8080`)*

> **Note:** The subnet calculator works completely offline. The **Domain ↔ IPv4 / IPv6 Converter** requires internet access to reach the Google/Cloudflare DNS-over-HTTPS endpoints (except for `localhost`, `127.0.0.1`, and `::1`).

---

## URL Parameters & Local Storage

- **Query Parameter**: Pass `?cidr=10.0.0.5/30` in the URL to open the calculator pre-loaded with that subnet.
- **`localStorage` Keys**:
  - `subnet-calc-theme` — Stores `"light"` or `"dark"` theme preference.
  - `subnet-calc-history` — Stores up to 6 recent valid CIDR inputs as JSON.

---

## Exported JavaScript Helpers (Node.js / Testing)

When imported in a CommonJS environment, `script.js` exports its core parsing and calculation utilities:

- `intToIp`, `octetsToInt`, `prefixToMaskInt`, `intToBinary32`
- `classifyIpScope`, `parseIpv4Only`, `parseIpv6Only`
- `formatIpv6Expanded`, `formatIpv6Compressed`, `ipv6ToArpa`
- `parseAndValidateCidr`, `calculateSubnet`, `checkIpMembership`, `getSiblingSubnets`
- `parseDnsConverterInput`

---

## Author

© 2026 Khantil Patel. All rights reserved.
