// Command build-adblock generates sing-box ad-blocking rule-sets from
// multiple upstream filter lists.
//
// Method: sources are tiered. High-tier sources (manually curated, low
// false-positive) admit a domain on their own; every other domain needs
// votes from multiple distinct sources (2 for the complete set, 3 for
// lite). @@ exception rules and the local allowlist are subtracted.
// Output is rule-set binary version 2 for compatibility with older
// sing-box clients (1.11+).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

const ruleSetVersion = C.RuleSetVersion2

type source struct {
	name string
	high bool
	url  string
}

var sources = []source{
	// High tier: single-source admission.
	{"awavenue", true, "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt"},
	{"oisd-small", true, "https://small.oisd.nl/"},

	// Voting sources.
	{"anti-ad", false, "https://anti-ad.net/adguard.txt"},
	{"adguard-chinese", false, "https://filters.adtidy.org/extension/chromium/filters/224.txt"},
	{"adguard-mobile", false, "https://filters.adtidy.org/extension/chromium/filters/11.txt"},
	{"easylist-china", false, "https://easylist-downloads.adblockplus.org/easylistchina.txt"},
	{"adguard-dns", false, "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"},
	{"hagezi-pro-mini", false, "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.mini.txt"},
	{"easylist", false, "https://easylist-downloads.adblockplus.org/easylist.txt"},
	{"easyprivacy", false, "https://easylist-downloads.adblockplus.org/easyprivacy.txt"},
	{"stevenblack", false, "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
	{"adrules", false, "https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt"},
}

var (
	domainRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	suffixRe    = regexp.MustCompile(`^\|\|([a-z0-9.-]+)\^(\$.*)?$`)
	exceptionRe = regexp.MustCompile(`^@@\|\|([a-z0-9.-]+)\^(\$.*)?$`)
	hostsRe     = regexp.MustCompile(`^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9.-]+)$`)
	modifierRe  = regexp.MustCompile(`^\$(important|badfilter)(,(important|badfilter))*$`)
)

type parsed struct {
	suffix    map[string]bool
	exact     map[string]bool
	exception map[string]bool
}

// parse extracts domain rules from an AdGuard/hosts/plain list, preserving
// granularity: ||domain^ becomes a suffix entry, hosts and plain lines stay
// exact. Rules with paths or scope-restricting modifiers are dropped rather
// than generalized to a whole domain.
func parse(content string) parsed {
	p := parsed{map[string]bool{}, map[string]bool{}, map[string]bool{}}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.ToLower(strings.TrimSpace(raw))
		if line == "" || strings.ContainsAny(line[:1], "!#[;") {
			continue
		}
		if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#$#") {
			continue
		}
		if m := exceptionRe.FindStringSubmatch(line); m != nil {
			if m[2] != "" && !modifierRe.MatchString(m[2]) {
				continue
			}
			if domainRe.MatchString(m[1]) {
				p.exception[m[1]] = true
			}
			continue
		}
		if m := suffixRe.FindStringSubmatch(line); m != nil {
			if m[2] != "" && !modifierRe.MatchString(m[2]) {
				continue
			}
			if domainRe.MatchString(m[1]) {
				p.suffix[m[1]] = true
			}
			continue
		}
		if m := hostsRe.FindStringSubmatch(line); m != nil {
			if domainRe.MatchString(m[1]) {
				p.exact[m[1]] = true
			}
			continue
		}
		if domainRe.MatchString(line) {
			p.exact[line] = true
		}
	}
	return p
}

func download(ctx context.Context, url string) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "sing-box-adblock/1.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("status %s", resp.Status)
			continue
		}
		if len(body) < 1024 {
			lastErr = fmt.Errorf("suspiciously small response: %d bytes", len(body))
			continue
		}
		return string(body), nil
	}
	return "", lastErr
}

// covered reports whether domain is equal to or under any suffix in pool.
func covered(domain string, pool map[string]bool) bool {
	for {
		if pool[domain] {
			return true
		}
		i := strings.Index(domain, ".")
		if i < 0 {
			return false
		}
		domain = domain[i+1:]
	}
}

func loadAllowlist(path string) (map[string]bool, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	allow := map[string]bool{}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		line = strings.ToLower(line)
		if line == "" {
			continue
		}
		if !domainRe.MatchString(line) {
			return nil, fmt.Errorf("invalid allowlist entry %q", line)
		}
		allow[line] = true
	}
	return allow, nil
}

// subtractAllowlist removes every entry that would block an allowlisted
// domain: entries equal to or under it, and suffix entries that are its
// parent (a parent suffix cannot express an exception for one subdomain).
func subtractAllowlist(suffix, exact, allow map[string]bool) (removed int) {
	for d := range suffix {
		if covered(d, allow) {
			delete(suffix, d)
			removed++
			continue
		}
		for a := range allow {
			if strings.HasSuffix(a, "."+d) {
				delete(suffix, d)
				removed++
				break
			}
		}
	}
	for d := range exact {
		if covered(d, allow) {
			delete(exact, d)
			removed++
		}
	}
	return removed
}

func buildSet(votes map[string]map[string]bool, high map[string]bool, threshold int) map[string]bool {
	out := map[string]bool{}
	for domain, srcs := range votes {
		if len(srcs) >= threshold {
			out[domain] = true
			continue
		}
		for name := range srcs {
			if high[name] {
				out[domain] = true
				break
			}
		}
	}
	return out
}

func pruneRedundant(suffix, exact map[string]bool) {
	for d := range suffix {
		parent := d
		for {
			i := strings.Index(parent, ".")
			if i < 0 {
				break
			}
			parent = parent[i+1:]
			if suffix[parent] {
				delete(suffix, d)
				break
			}
		}
	}
	for d := range exact {
		if covered(d, suffix) {
			delete(exact, d)
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeRuleSet(dir, tag string, suffix, exact map[string]bool) error {
	rule := option.DefaultHeadlessRule{
		DomainSuffix: sortedKeys(suffix),
	}
	if len(exact) > 0 {
		rule.Domain = sortedKeys(exact)
	}
	ruleSet := option.PlainRuleSet{Rules: []option.HeadlessRule{{
		Type:           C.RuleTypeDefault,
		DefaultOptions: rule,
	}}}

	srsFile, err := os.Create(filepath.Join(dir, tag+".srs"))
	if err != nil {
		return err
	}
	if err := srs.Write(srsFile, ruleSet, ruleSetVersion); err != nil {
		srsFile.Close()
		return err
	}
	if err := srsFile.Close(); err != nil {
		return err
	}

	jsonFile, err := os.Create(filepath.Join(dir, tag+".json"))
	if err != nil {
		return err
	}
	defer jsonFile.Close()
	encoder := json.NewEncoder(jsonFile)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(option.PlainRuleSetCompat{
		Version: ruleSetVersion,
		Options: ruleSet,
	})
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	allow, err := loadAllowlist("allowlist.txt")
	if err != nil {
		return err
	}
	fmt.Printf("allowlist: %d entries\n", len(allow))

	suffixVotes := map[string]map[string]bool{}
	exactVotes := map[string]map[string]bool{}
	exceptions := map[string]bool{}
	high := map[string]bool{}

	for _, src := range sources {
		content, err := download(ctx, src.url)
		if err != nil {
			return fmt.Errorf("download %s: %w", src.name, err)
		}
		p := parse(content)
		fmt.Printf("%-16s suffix=%d exact=%d exception=%d\n", src.name, len(p.suffix), len(p.exact), len(p.exception))
		if len(p.suffix)+len(p.exact) == 0 {
			return fmt.Errorf("source %s parsed to zero domains", src.name)
		}
		if src.high {
			high[src.name] = true
		}
		for d := range p.suffix {
			if suffixVotes[d] == nil {
				suffixVotes[d] = map[string]bool{}
			}
			suffixVotes[d][src.name] = true
		}
		for d := range p.exact {
			if exactVotes[d] == nil {
				exactVotes[d] = map[string]bool{}
			}
			exactVotes[d][src.name] = true
		}
		for d := range p.exception {
			exceptions[d] = true
		}
	}

	outDir := filepath.Join("dist", "rule-set")
	if err := os.RemoveAll("dist"); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	for _, variant := range []struct {
		tag       string
		threshold int
	}{
		{"sing-box-adblock", 2},
		{"sing-box-adblock-lite", 3},
	} {
		suffix := buildSet(suffixVotes, high, variant.threshold)
		exact := buildSet(exactVotes, high, variant.threshold)
		for d := range suffix {
			if exceptions[d] {
				delete(suffix, d)
			}
		}
		for d := range exact {
			if exceptions[d] {
				delete(exact, d)
			}
		}
		removed := subtractAllowlist(suffix, exact, allow)
		pruneRedundant(suffix, exact)
		fmt.Printf("%s: suffix=%d exact=%d allowlist-removed=%d\n",
			variant.tag, len(suffix), len(exact), removed)
		if err := writeRuleSet(outDir, variant.tag, suffix, exact); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
