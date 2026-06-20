package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
)

// Don't forget to run this program with elevated privileges to allow raw socket operations for ICMP pinging.
// Otherwise, you can set the necessary capabilities on the binary after building it, e.g.:
// sudo setcap cap_net_raw=+ep ./jingle

// Device represents a discovered network node
type Device struct {
	IP       string
	Hostname string
	Source   string
}

// NetworkRegistry manages safe concurrent access to the discovered devices map
type NetworkRegistry struct {
	mu      sync.Mutex
	Devices map[string]Device // Key: Hostname
}

func NewNetworkRegistry() *NetworkRegistry {
	return &NetworkRegistry{
		Devices: make(map[string]Device),
	}
}

func (nr *NetworkRegistry) Add(hostname, ip, source string) {
	if hostname == "" || hostname == "localhost" {
		return
	}
	nr.mu.Lock()
	defer nr.mu.Unlock()

	hostname = strings.ToLower(hostname)
	if _, exists := nr.Devices[hostname]; !exists {
		nr.Devices[hostname] = Device{IP: ip, Hostname: hostname, Source: source}
	}
}

func (nr *NetworkRegistry) ParseHostsFile() {
	file, err := os.Open("/etc/hosts")
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			ip := fields[0]
			for _, hostname := range fields[1:] {
				nr.Add(hostname, ip, "/etc/hosts")
			}
		}
	}
}

func (nr *NetworkRegistry) ScanSubnetAndDNS(subnetCIDR string) {
	_, ipNet, err := net.ParseCIDR(subnetCIDR)
	if err != nil {
		fmt.Printf("❌ Invalid CIDR block: %v\n", err)
		return
	}

	ip := ipNet.IP.To4()
	if ip == nil {
		return
	}

	var wg sync.WaitGroup
	for i := 1; i < 255; i++ {
		targetIP := net.IPv4(ip[0], ip[1], ip[2], byte(i)).String()

		wg.Add(1)
		go func(ipAddr string) {
			defer wg.Done()

			names, err := net.LookupAddr(ipAddr)
			if err == nil && len(names) > 0 {
				cleanName := strings.TrimSuffix(names[0], ".")
				nr.Add(cleanName, ipAddr, "Local DNS (PTR)")
			}
		}(targetIP)
	}
	wg.Wait()
}

// ParseARPCache extracts live IPs seen by the operating system kernel
func (nr *NetworkRegistry) ParseARPCache() {
	file, err := os.Open("/proc/net/arp")
	if err != nil {
		// If not running on Linux, pass silently
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	// Skip header line (IP address HW type Flags HW address Mask Device)
	if scanner.Scan() {
		_ = scanner.Text()
	}

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}

		ip := fields[0]
		hwAddr := fields[3]

		// Skip incomplete entries (devices that dropped off the network)
		if hwAddr == "00:00:00:00:00:00" {
			continue
		}

		// Look if we already found this device via DNS.
		// If not, add it with a descriptive fallback hostname.
		found := false
		nr.mu.Lock()
		for _, dev := range nr.Devices {
			if dev.IP == ip {
				found = true
				break
			}
		}
		nr.mu.Unlock()

		if !found {
			// Generate a clean string matching your wildcard capabilities
			placeholderName := fmt.Sprintf("unknown-%s", strings.ReplaceAll(ip, ".", "-"))
			nr.Add(placeholderName, ip, "Kernel ARP Cache")
		}
	}
}

func getAutoSubnet() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if ipNet.IP.To4() != nil {
				return ipNet.String(), nil
			}
		}
	}
	return "", fmt.Errorf("no active interface")
}

func main() {
	detectedSubnet, err := getAutoSubnet()
	if err != nil {
		detectedSubnet = "192.168.1.0/24"
	}

	subnetFlag := flag.String("subnet", detectedSubnet, "The local subnet CIDR to scan")
	listFlag := flag.Bool("list", false, "Display all autonomously discovered devices and exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options] <joker-pattern>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Example: %s \"*-pc*\"\n\nOptions:\n", os.Args[0])
		flag.PrintDefaults()
	}

	flag.Parse()

	// Run full multi-source discovery pipeline
	registry := NewNetworkRegistry()
	registry.ParseHostsFile()
	registry.ScanSubnetAndDNS(*subnetFlag)
	registry.ParseARPCache() // Added harvesting step

	if *listFlag {
		fmt.Printf("📋 Discovered Inventory for Network %s:\n", *subnetFlag)
		fmt.Printf("%-30s %-15s %-20s\n", "HOSTNAME", "IP ADDRESS", "DISCOVERY SOURCE")
		fmt.Println(strings.Repeat("-", 70))
		for hostname, device := range registry.Devices {
			fmt.Printf("%-30s %-15s %-20s\n", hostname, device.IP, device.Source)
		}
		return
	}

	args := flag.Args()
	if len(args) < 1 {
		fmt.Println("❌ Error: Missing search pattern or the -list flag.")
		flag.Usage()
		os.Exit(1)
	}
	jokerPattern := strings.ToLower(args[0])

	fmt.Printf("🛰  Starting autonomous network discovery on %s...\n", *subnetFlag)
	fmt.Printf("🔍 Discovery complete. Found %d unique named devices.\n", len(registry.Devices))
	fmt.Println("------------------------------------------------------------------")
	fmt.Printf("Target pattern: '%s'\n\n", jokerPattern)

	var pingWg sync.WaitGroup
	matchCount := 0

	for hostname, device := range registry.Devices {
		match, _ := filepath.Match(jokerPattern, hostname)
		if match {
			matchCount++
			pingWg.Add(1)

			go func(d Device) {
				defer pingWg.Done()

				pinger, err := probing.NewPinger(d.IP)
				if err != nil {
					return
				}
				pinger.Count = 1
				pinger.Timeout = time.Second
				pinger.SetPrivileged(true)

				err = pinger.Run()
				if err != nil {
					fmt.Printf("❌ %-25s (%-15s) [Source: %s] - Host error\n", d.Hostname, d.IP, d.Source)
					return
				}

				stats := pinger.Statistics()
				if stats.PacketsRecv > 0 {
					fmt.Printf("✅ %-25s (%-15s) [Source: %s] - Up (RTT: %v)\n",
						d.Hostname, d.IP, d.Source, stats.AvgRtt.Round(time.Millisecond))
				} else {
					fmt.Printf("❌ %-25s (%-15s) [Source: %s] - Unreachable\n", d.Hostname, d.IP, d.Source)
				}
			}(device)
		}
	}

	if matchCount == 0 {
		fmt.Println("No recorded hostnames matched your wildcard query.")
	}

	pingWg.Wait()
}
