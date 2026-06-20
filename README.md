# Jingle 🛰️

**Jingle** is an autonomous, concurrent, wildcard-based network discovery and ping utility written in Go.

Unlike standard `ping` tools that require explicit IP addresses or fixed hostnames, Jingle uses **joker patterns (wildcards)** like `*` and `?` to match and ping multiple network devices simultaneously. It features a self-learning discovery pipeline that automatically maps your local network without relying on static inventory files.

## Features

* **Wildcard ("Joker") Matching:** Target devices using patterns like `office-*`, `*-pc`, or a simple `*` to ping everything.
* **100% Autonomous Discovery:** Dynamically builds an internal device registry on launch by harvesting data from multiple sources:
  * Local `/etc/hosts` configurations.
  * Parallel Reverse DNS (`PTR`) lookups across the active subnet.
  * Local Linux Kernel ARP caches (`/proc/net/arp`) to catch silent devices (IP cameras, printers, smartphones) missing DNS records.
* **Automatic Subnet Detection:** Automatically identifies your active network interface and extrapolates the correct subnet CIDR block (e.g., `192.168.1.0/24`) on the fly.
* **Blazing Fast Concurrency:** Uses Go routines to send native ICMP Echo Requests in parallel. Scanning dozens of devices takes only a single second.
* **Inventory Inspection:** Use the `-list` flag to view your autonomously discovered network map without sending any pings.

---

## Installation

Ensure you have [Go](https://go.dev/) installed on your system, then clone this repository or save the file as `jingle.go`.

1. **Download dependencies:**
   ```bash
   go get github.com/prometheus-community/pro-bing
   go mod tidy
   ```

2. **Compile the binary:**
   ```bash
   go build -o jingle jingle.go
   ```

### Running Without Sudo (Recommended)

Because sending true ICMP network packets requires raw socket access, standard binaries require root privileges. You can give the `jingle` binary the specific permission it needs so you can run it as a normal user without typing `sudo`:

```bash
sudo setcap cap_net_raw=+ep ./jingle
```

> [!NOTE]
> You will need to rerun this command if you recompile or rebuild the binary.

---

## Usage

> [!IMPORTANT]
> Always wrap your wildcard patterns in quotes (e.g., `"*"` or `"office-*"`) so your terminal shell does not try to expand the asterisk into local filenames before passing it to Jingle.

1. **Ping all discovered devices:**
   ```bash
   ./jingle "*"
   ```

2. **Ping specific device groups matching a joker pattern:**
   ```bash
   ./jingle "office-*"
   ./jingle "*-printer"
   ```

3. **Display the entire discovered network map (Inventory mode):**
   ```bash
   ./jingle -list
   ```

4. **Override auto-subnet selection manually:**

   If you have multiple network interfaces (e.g., Wi-Fi and a VPN connection), you can manually point Jingle to a specific target network:
   ```bash
   ./jingle -subnet "10.0.0.0/24" "srv-*"
   ```

### Options Help

To see the built-in help menu, execute:

```bash
./jingle -h
```

```text
Usage: ./jingle [options] <joker-pattern>
Example: ./jingle "*-pc*"

Options:
  -list
    	Display all autonomously discovered devices and exit
  -subnet string
    	The local subnet CIDR to scan (default "auto-detected-subnet/24")
```

---

## Architecture

Jingle utilizes a simple two-phase lifecycle:

1. **Discovery Phase:** Loops through local hosts configurations, network interfaces, and kernel routing components concurrently to assemble an in-memory unique dictionary of `Hostname -> IP`. Devices without a formal DNS hostname are mapped safely using `unknown-<ip-with-hyphens>` (e.g., `unknown-192-168-1-12`).
2. **Execution Phase:** Evaluates the provided positional input against the parsed database using native Go `path/filepath.Match` and dispatches lightweight goroutines to fire native ICMP network metrics.